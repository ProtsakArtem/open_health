"""Local regression tests. No network or real phone required."""

import hashlib
import io
import plistlib
import struct
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

import release
from verify import ROOT, verify


def fake_executable(platform=2, arch=0x0100000C, signed=False):
    libs = [
        b"/usr/lib/libsqlite3.dylib",
        b"/System/Library/Frameworks/CoreBluetooth.framework/CoreBluetooth",
    ]
    cmds = [struct.pack("<6I", 0x32, 24, platform, 17 << 16, 0, 0)]
    for lib in libs:
        n = (len(lib) + 8) & ~7
        cmds.append(struct.pack("<6I", 0xC, 24 + n, 24, 0, 0, 0) + lib.ljust(n, b"\0"))
    if signed:
        cmds.append(struct.pack("<4I", 0x1D, 16, 0, 0))
    body = b"".join(cmds)
    return struct.pack("<8I", 0xFEEDFACF, arch, 0, 2, len(cmds), len(body), 0, 0) + body


class Package(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "test.ipa"

    def bundle(self, extra=None, **mach):
        info = {
            "CFBundleIdentifier": release.BUNDLE,
            "CFBundlePackageType": "APPL",
            "CFBundleExecutable": "OuraApp",
            "UIDeviceFamily": [1],
            "CFBundleVersion": "1002",
            "DTPlatformName": "iphoneos",
            "CFBundleSupportedPlatforms": ["iPhoneOS"],
            "CFBundleShortVersionString": "0.1.1002",
            "MinimumOSVersion": "17.0",
            "UIBackgroundModes": ["bluetooth-central"],
            "NSBluetoothAlwaysUsageDescription": "BLE",
        }
        with zipfile.ZipFile(self.path, "w") as z:
            z.writestr(ROOT + "Info.plist", plistlib.dumps(info))
            z.writestr(ROOT + "ThirdPartyNotices.txt", "Thomas Marchand")
            z.writestr(ROOT + "Assets.car", b"assets")
            exe = zipfile.ZipInfo(ROOT + "OuraApp")
            exe.external_attr = 0o100755 << 16
            z.writestr(exe, fake_executable(**mach))
            if extra:
                z.writestr(ROOT + extra, b"unexpected")
        return info

    def test_rejects_other_targets_and_data(self):
        for changes in (
            {"arch": 0x01000007},
            {"platform": 7},
            {"signed": True},
            {"extra": "oura.db"},
            {"extra": "Metadata.appintents/oura.db"},
            {"extra": "Metadata.appintents/nlu/oura.db"},
            {"extra": "Metadata.appintents/nlu/../../outside.json"},
            {"extra": "embedded.mobileprovision"},
            {"extra": "Frameworks/lib.dylib"},
            {"extra": "../../outside"},
        ):
            with self.subTest(**changes), self.assertRaises(ValueError):
                self.bundle(**changes)
                verify(self.path, release.BUNDLE, 1002)

    def test_identifier_and_version(self):
        info = self.bundle()
        self.assertEqual(verify(self.path, release.BUNDLE, 1002), info)
        for bundle, version in (("other", 1002), (release.BUNDLE, 1003)):
            with self.assertRaises(ValueError):
                verify(self.path, bundle, version)

    def test_source_keeps_the_original_app_and_owner(self):
        feed = release.source({"head_sha": "a" * 40}, self.bundle(), "a" * 64, 12, "test", [])
        repo = "https://github.com/ProtsakArtem/open_health"
        self.assertEqual(feed["sourceURL"], repo + "/releases/latest/download/sidestore-source.json")
        (app,) = feed["apps"]
        self.assertEqual(app["bundleIdentifier"], "io.github.protsakartem.openhealth")
        self.assertEqual(app["versions"][0]["downloadURL"],
                         repo + "/releases/download/ios-0.1.1002/OpenHealth.ipa")

    def test_feed_and_rollback(self):
        p = self.bundle()
        run = {"head_sha": "a" * 40}
        digest = hashlib.sha256(self.path.read_bytes()).hexdigest()
        old = {
            "version": "0.1.1001",
            "downloadURL": release.BASE
            + "/releases/download/ios-0.1.1001/OpenHealth.ipa",
        }
        args = (run, p, digest, self.path.stat().st_size, "changes")
        feed = release.source(*args, [old])
        (app,) = feed["apps"]
        current, previous = app["versions"]
        self.assertEqual(previous, old)
        self.assertEqual(current["sha256"], digest)
        self.assertEqual(current["size"], self.path.stat().st_size)
        self.assertEqual(
            app["appPermissions"]["privacy"],
            {"NSBluetoothAlwaysUsageDescription": "BLE"},
        )
        self.assertNotIn("marketplaceID", app)
        self.assertNotIn("buildVersion", current)
        with self.assertRaises(ValueError):
            release.source(*args, [current])

    @patch("release.gh")
    @patch("release.api")
    def test_failed_and_untrusted_runs(self, api, gh):
        run = {
            "path": ".github/workflows/build-ipa.yml",
            "head_repository": {"full_name": release.REPO},
            "head_branch": release.BRANCH,
            "event": "push",
            "status": "completed",
            "conclusion": "success",
        }
        for change in (
            {"conclusion": "failure"},
            {"event": "pull_request"},
            {"head_branch": "dev"},
            {"head_repository": {"full_name": "other"}},
        ):
            api.return_value = {**run, **change}
            with self.assertRaises(ValueError):
                release.candidate(1, self.path.parent)
        gh.assert_not_called()

    @patch("release.gh")
    @patch("release.api")
    def test_artifact_integrity(self, api, gh):
        self.bundle()
        payload = self.path.read_bytes()
        digest = hashlib.sha256(payload).hexdigest()
        out = io.BytesIO()
        with zipfile.ZipFile(out, "w") as z:
            z.writestr(release.IPA, payload)
            z.writestr(release.IPA + ".sha256", f"{digest}  OpenHealth.ipa\n")
        gh.return_value = out.getvalue()
        run = {
            "path": ".github/workflows/build-ipa.yml",
            "head_repository": {"full_name": release.REPO},
            "head_branch": release.BRANCH,
            "event": "push",
            "status": "completed",
            "conclusion": "success",
            "run_number": 2,
        }
        item = {
            "id": 55,
            "name": "OpenHealth-iphone-2",
            "expired": False,
            "digest": "sha256:" + hashlib.sha256(out.getvalue()).hexdigest(),
        }
        api.side_effect = [run, {"artifacts": [item]}, run, {"artifacts": [item]}]
        self.assertEqual(release.candidate(2, self.path.parent)[2], digest)
        gh.return_value += b"x"
        with self.assertRaises(ValueError):
            release.candidate(2, self.path.parent)


if __name__ == "__main__":
    unittest.main()
