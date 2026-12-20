#!/usr/bin/env python3
"""Validate the unsigned model-free IPA on macOS or Linux without extracting it."""

import hashlib
import plistlib
import re
import stat
import struct
import sys
import zipfile
from pathlib import Path

ROOT = "Payload/OuraApp.app/"


def require(ok, message):
    if not ok:
        raise ValueError(message)


def inspect_macho(data):
    magic, arch, _, kind, count, size = struct.unpack_from("<6I", data)
    require(
        (magic, arch, kind) == (0xFEEDFACF, 0x0100000C, 2), "expected arm64 MH_EXECUTE"
    )
    pos = 32
    ios = False
    linked = []
    for _ in range(count):
        cmd, length = struct.unpack_from("<II", data, pos)
        require(
            length >= 8 and pos + length <= 32 + size <= len(data), "bad load commands"
        )
        require(cmd != 0x1D, "unexpected code signature or signed entitlements")
        if cmd == 0x32:  # LC_BUILD_VERSION
            platform, minimum = struct.unpack_from("<II", data, pos + 8)
            ios = (platform, minimum) == (2, 17 << 16)
        if cmd in (0x21, 0x2C):
            require(struct.unpack_from("<I", data, pos + 16)[0] == 0, "encrypted IPA")
        if cmd in (0xC, 0x80000018, 0x8000001F, 0x80000023):
            start = struct.unpack_from("<I", data, pos + 8)[0]
            name = data[pos + start : pos + length].split(b"\0", 1)[0].decode()
            require(name.startswith(("/usr/lib/", "/System/Library/Frameworks/")), name)
            linked.append(name)
        pos += length
    require(ios and pos == 32 + size, "requires iPhoneOS 17.0 device target")
    for name in ("CoreBluetooth.framework", "libsqlite3.dylib"):
        require(any(name in lib for lib in linked), "missing " + name)


def language_asset(info):
    # Xcode trains the one App Shortcut phrase into per-language NLU resources.
    path = info.filename.removeprefix(ROOT + "Metadata.appintents/nlu/")
    if path == info.filename or len(path) > 240:
        return False
    if not path:
        return info.is_dir()
    if not re.fullmatch(r"(?:[a-zA-Z0-9_-]+/){0,4}(?:[.a-zA-Z0-9_-]+)?", path):
        return False
    if info.is_dir():
        return True
    return (
        path.endswith((".lzfse", ".version", ".yaml", ".json", ".plist"))
        and info.file_size < 2_000_000
        and not (info.external_attr >> 16) & 0o111
    )


def verify(path, bundle, build=None):
    with zipfile.ZipFile(path) as z:
        names = z.namelist()
        require(len(names) == len(set(names)), "duplicate paths")
        require(
            sum(info.file_size for info in z.infolist()) < 100_000_000,
            "unexpected size",
        )
        for name in names:
            if name.startswith(ROOT + "Metadata.appintents/"):
                print("App Intent resource:", name)
        for info in z.infolist():
            n = info.filename
            require(
                n in ("Payload/", ROOT)
                or language_asset(info)
                or n.startswith(ROOT)
                and n[len(ROOT) :]
                in {
                    "Info.plist",
                    "Metadata.appintents/",
                    "Metadata.appintents/root.ssu.yaml",
                    "Metadata.appintents/extract.actionsdata",
                    "Metadata.appintents/version.json",
                    "Metadata.appintents/shortcutTileData",
                    "Metadata.appintents/AssistantIntentsProviderSummary.plist",
                    "OuraApp",
                    "Assets.car",
                    "PkgInfo",
                    "ThirdPartyNotices.txt",
                    "AppIcon60x60@2x.png",
                    "AppIcon76x76@2x~ipad.png",
                },
                "unexpected IPA entry " + n,
            )
            require(not stat.S_ISLNK(info.external_attr >> 16), "symlink in IPA")
        if build and int(build) >= 1003:
            actions = ROOT + "Metadata.appintents/extract.actionsdata"
            require(actions in names and b"Sync Now in Background" in z.read(actions),
                    "missing background sync App Intent")
        require(z.testzip() is None, "CRC mismatch")
        p = plistlib.loads(z.read(ROOT + "Info.plist"))
        expected = {
            "CFBundleIdentifier": bundle,
            "CFBundlePackageType": "APPL",
            "CFBundleExecutable": "OuraApp",
            "UIDeviceFamily": [1],
            "DTPlatformName": "iphoneos",
            "CFBundleSupportedPlatforms": ["iPhoneOS"],
            "MinimumOSVersion": "17.0",
            "UIBackgroundModes": ["bluetooth-central"],
        }
        if build:
            expected.update(
                CFBundleVersion=str(build), CFBundleShortVersionString=f"0.1.{build}"
            )
            require(
                b"Thomas Marchand" in z.read(ROOT + "ThirdPartyNotices.txt"), "notices"
            )
        for key, value in expected.items():
            require(p.get(key) == value, f"{key} expected {value}, got {p.get(key)}")
        require(
            p.get("NSBluetoothAlwaysUsageDescription") and ROOT + "Assets.car" in names,
            "BLE/assets",
        )
        require(
            (z.getinfo(ROOT + "OuraApp").external_attr >> 16) & 0o111,
            "missing execute bit",
        )
        inspect_macho(z.read(ROOT + "OuraApp"))
        print(
            bundle,
            p["CFBundleShortVersionString"],
            p["CFBundleVersion"],
            "iPhoneOS 17.0+ arm64 unsigned, system frameworks only",
        )
        print(hashlib.sha256(Path(path).read_bytes()).hexdigest(), path)
        return p


if __name__ == "__main__":
    verify(*sys.argv[1:])
