#!/usr/bin/env python3
"""Emit notices for the model-free iOS target. Run in the repository root."""

import json
import subprocess
from pathlib import Path


def cargo(*args):
    return subprocess.check_output(["cargo", *args], text=True)


def notice(package):
    name, version = package["name"], package["version"]
    license = package["license"] or ""
    root = Path(package["manifest_path"]).parent
    if license == "MPL-2.0" and name.startswith("uniffi"):
        return (
            f"Mozilla UniFFI {version} — MPL-2.0\n"
            f"Unmodified source: https://github.com/mozilla/uniffi-rs/tree/v{version}\n"
            "License: https://www.mozilla.org/MPL/2.0/"
        )
    if "MIT" not in license or " AND " in license:
        raise SystemExit(f"Review new license for {name} {version}: {license}")
    if name.startswith("oura-"):
        root = root.parent.parent
    for filename in (
        "LICENSE-MIT",
        "LICENSE-MIT.md",
        "LICENSE",
        "LICENSE.md",
        "COPYING",
    ):
        path = root / filename
        if path.is_file():
            text = path.read_text(encoding="utf-8").strip()
            if name == "siphasher" and filename == "COPYING":
                # Upstream ships a copyright notice and refers to the MIT terms.
                text += (
                    "\n\nPermission is hereby granted"
                    + Path("LICENSE")
                    .read_text(encoding="utf-8")
                    .split("Permission is hereby granted", 1)[1]
                )
            return text
    raise SystemExit(f"Missing license text for {name} {version}")


def main():
    target = "aarch64-apple-ios"
    tree = cargo(
        "tree",
        "--locked",
        "-p",
        "oura-core",
        "--target",
        target,
        "--edges",
        "normal,no-proc-macro",
        "--prefix",
        "none",
        "--format",
        "{p}",
    )
    wanted = {tuple(line.split()[:2]) for line in tree.splitlines()}
    packages = json.loads(
        cargo(
            "metadata", "--locked", "--filter-platform", target, "--format-version", "1"
        )
    )["packages"]
    groups = {}
    for p in packages:
        key = (p["name"], "v" + p["version"])
        if key in wanted:
            groups.setdefault(notice(p), []).append(" ".join(key))
            wanted.remove(key)
    if wanted:
        raise SystemExit(f"Cargo metadata incomplete: {sorted(wanted)}")
    print("Open Health / open_oura and Rust dependencies for iOS")
    print("Where MIT is an option, this build uses the MIT license.\n")
    for body, names in groups.items():
        print(", ".join(sorted(names)), body, "", sep="\n\n")


if __name__ == "__main__":
    main()
