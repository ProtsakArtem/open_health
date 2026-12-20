#!/usr/bin/env python3
"""Fetch a trusted build. Publish the exact tested IPA only with explicit approval."""

import argparse
import hashlib
import io
import json
import subprocess
import zipfile
from datetime import UTC, datetime
from pathlib import Path

from verify import require, verify

REPO = "ProtsakArtem/open_health"
BUNDLE = "io.github.protsakartem.openhealth"
BRANCH = "codex/sideload"
BASE = f"https://github.com/{REPO}"
FEED = "sidestore-source.json"
IPA = "OpenHealth.ipa"


def gh(*args):
    return subprocess.check_output(["gh", *args])


def api(path):
    return json.loads(gh("api", f"repos/{REPO}/{path}"))


def candidate(run_id, output, preview=False):
    run = api(f"actions/runs/{run_id}")
    require(
        run["path"] == ".github/workflows/build-ipa.yml"
        and run["head_repository"]["full_name"] == REPO
        and run["head_branch"] == BRANCH
        and run["event"] in ("push", "workflow_dispatch"),
        "unexpected workflow or ref",
    )
    require(
        run["conclusion"] == "success" or (preview and run["status"] == "in_progress"),
        "CI has not passed",
    )
    number = run["run_number"]
    assets = api(f"actions/runs/{run_id}/artifacts")["artifacts"]
    (artifact,) = [
        a
        for a in assets
        if a["name"] == f"OpenHealth-iphone-{number}" and not a["expired"]
    ]
    data = gh("api", f"repos/{REPO}/actions/artifacts/{artifact['id']}/zip")
    require(
        "sha256:" + hashlib.sha256(data).hexdigest() == artifact["digest"],
        "artifact SHA-256",
    )
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        require(sorted(z.namelist()) == [IPA, IPA + ".sha256"], "unexpected artifact")
        require(
            sum(i.file_size for i in z.infolist()) < 100_000_000,
            "unexpected artifact size",
        )
        payload = z.read(IPA)
        digest = hashlib.sha256(payload).hexdigest()
        checksum = f"{digest}  {IPA}\n"
        require(z.read(IPA + ".sha256").decode() == checksum, "IPA SHA-256")
    output.mkdir(parents=True, exist_ok=True)
    path = output / IPA
    require(
        not path.exists() or path.read_bytes() == payload,
        "choose a new output directory",
    )
    path.write_bytes(payload)
    path.with_suffix(".ipa.sha256").write_text(checksum)
    info = verify(path, BUNDLE, 1000 + number)
    return run, info, digest, len(payload)


def source(run, info, digest, size, notes, history):
    version = info["CFBundleShortVersionString"]
    tag = "ios-" + version
    icon = (
        f"https://raw.githubusercontent.com/{REPO}/{run['head_sha']}/"
        "apps/ios/OuraApp/Assets.xcassets/AppIcon.appiconset/icon-1024.png"
    )
    entry = {
        "version": version,
        "date": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "localizedDescription": notes,
        "downloadURL": f"{BASE}/releases/download/{tag}/{IPA}",
        "size": size,
        "minOSVersion": info["MinimumOSVersion"],
        "sha256": digest,
    }
    for old in history:
        require(
            tuple(map(int, old["version"].split(".")))
            < tuple(map(int, version.split("."))),
            "version must advance",
        )
        require(
            old["downloadURL"].startswith(BASE + "/releases/download/ios-"),
            "foreign URL",
        )
    permissions = {k: v for k, v in info.items() if k.endswith("UsageDescription")}
    app = {
        "name": "Open Health",
        "bundleIdentifier": BUNDLE,
        "developerName": "Open Health contributors",
        "iconURL": icon,
        "localizedDescription": "Unofficial model-free iPhone build. Local BLE sync "
        "and SQLite export. No HealthKit access in this build.",
        "versions": [entry, *history],
        "appPermissions": {"entitlements": [], "privacy": permissions},
    }
    return {
        "name": "Open Health for SideStore",
        "identifier": BUNDLE + ".source",
        "website": BASE,
        "sourceURL": f"{BASE}/releases/latest/download/{FEED}",
        "iconURL": icon,
        "apps": [app],
        "news": [],
    }


def previous_versions():
    # Distinguish a new repository from an API/network failure. Never reset history silently.
    rows = json.loads(
        gh("api", "--paginate", "--slurp", f"repos/{REPO}/releases?per_page=100")
    )
    stable = [
        r
        for page in rows
        for r in page
        if r["tag_name"].startswith("ios-") and not r["draft"] and not r["prerelease"]
    ]
    if not stable:
        return []
    latest = max(stable, key=lambda r: tuple(map(int, r["tag_name"][4:].split("."))))
    (asset,) = [a for a in latest["assets"] if a["name"] == FEED]
    raw = gh(
        "api",
        "-H",
        "Accept: application/octet-stream",
        f"repos/{REPO}/releases/assets/{asset['id']}",
    )
    require(
        "sha256:" + hashlib.sha256(raw).hexdigest() == asset["digest"],
        "source digest mismatch",
    )
    (app,) = json.loads(raw)["apps"]
    require(
        app["bundleIdentifier"] == BUNDLE
        and "ios-" + app["versions"][0]["version"] == latest["tag_name"],
        "unexpected release history",
    )
    return app["versions"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run", type=int)
    parser.add_argument("output", type=Path)
    parser.add_argument("--notes", default="")
    parser.add_argument("--preview-running", action="store_true")
    parser.add_argument("--publish-tested-sha256", metavar="DIGEST")
    args = parser.parse_args()
    publish = args.publish_tested_sha256
    require(
        publish is None or (not args.preview_running and args.notes.strip()),
        "provide release notes",
    )
    run, info, digest, size = candidate(args.run, args.output, args.preview_running)
    feed = source(
        run, info, digest, size, args.notes or "Local preview only", previous_versions()
    )
    path = args.output / FEED
    path.write_text(json.dumps(feed, indent=2, ensure_ascii=False) + "\n")
    if publish is None:
        print("Local candidate only. No release or source published.")
        return
    require(publish == digest, "tested IPA does not match this artifact")
    require(
        gh("api", "user", "--jq", ".login").decode().strip() == REPO.split("/")[0],
        "wrong GitHub account",
    )
    tag = "ios-" + info["CFBundleShortVersionString"]
    gh(
        "release",
        "create",
        tag,
        "--repo",
        REPO,
        "--target",
        run["head_sha"],
        "--title",
        "Open Health " + info["CFBundleShortVersionString"],
        "--latest",
        "--notes",
        args.notes + "\n\n" + run["html_url"] + "\n\nSHA-256 " + digest,
        str(args.output / IPA),
        str(args.output / (IPA + ".sha256")),
        str(path),
    )
    print(feed["sourceURL"])


if __name__ == "__main__":
    main()
