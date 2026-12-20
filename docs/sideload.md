# Open Health for SideStore

This fork builds the model-free iPhone app using the upstream Rust core, UniFFI and XcodeGen. It requires iOS 17 or later. The fork's build uses `io.github.protsakartem.openhealth`. Keep this identifier and the same Apple signing team across upgrades. The version is `0.1.<1000 + workflow run number>` and the build number is the last component.

## Build and inspect

[Run Open Health IPA](https://github.com/ProtsakArtem/open_health/actions/workflows/build-ipa.yml) on `codex/sideload`. A push changing app code or the build workflow also starts a run. The fork keeps `main` available as a clean base. The workflow uses a standard GitHub-hosted macOS runner with a read-only token. No Apple account, provisioning profile, personal database, ring key or model file belongs in the repository or CI.

The workflow compiles OuraCore for device and simulator, generates the project with `project-ci.yml`, archives for generic iOS and packages `Payload/OuraApp.app`. The core links statically. The verifier expects only system frameworks, an unsigned arm64 executable for the iOS device platform and a small set of known resources, including third-party notices. It rejects extra files, extensions, nested frameworks, signatures and encrypted executables. Review the allowlist if Xcode adds new resources.

The Actions artifact contains `OpenHealth.ipa` and `OpenHealth.ipa.sha256` and expires after 30 days. An artifact can appear before the simulator and Rust tests finish. Wait for the whole run to turn green before considering distribution. To download a passing candidate from Linux with Python 3.11+ and an authenticated GitHub CLI, use the numeric run ID from its URL.

```bash
python3 -m unittest discover -s tools/sideload
python3 tools/sideload/release.py "$RUN_ID" "../candidates/$RUN_ID"
(cd "../candidates/$RUN_ID" && sha256sum --check OpenHealth.ipa.sha256)
```

This invocation checks the GitHub artifact digest and the IPA checksum, validates the payload, and writes a local source preview. It does not create a release. A failed run cannot be published. The optional `--preview-running` permits a download before tests finish and disables publishing.

## Install and test

Use [SideStore's prerequisites](https://docs.sidestore.io/docs/installation/prerequisites) and [installation instructions](https://docs.sidestore.io/docs/installation/install). On Linux, install usbmuxd and the official iloader. Complete Apple sign-in locally. Do not share passwords, two-factor codes, device pairing files, ring keys, logs or database exports. Verify the developer profile on the phone and enable Developer Mode.

If LocalDevVPN is unavailable in the App Store, SideStore documents a [WireGuard alternative](https://docs.sidestore.io/docs/advanced/alternative). For [SideStore 0.7.0-alpha](https://github.com/SideStore/SideStore/blob/6032424a0e56c1c319762e786099bdd9186a238b/SideStore/Views/Settings/Advanced/UserCustomizations/UserCustomizationsView.swift#L333-L378) use these steps.

1. Install [WireGuard](https://apps.apple.com/app/wireguard/id1441195209). In SideStore → Settings → User Customizations, export the bundled WireGuard config to Files.
2. Enable EMProxy (WireGuard) Server in the same menu and restart SideStore.
3. Import the exported SideStore.conf in WireGuard. Review the local endpoint and single-host route, allow the VPN and enable the SideStore tunnel. This may disconnect another VPN.
4. With Wi-Fi and the tunnel active, sign in locally in SideStore with the same Apple account and refresh SideStore itself. Check that the signing period renews. This requires testing on the installed version.

Save the IPA in Files, open SideStore → My Apps → + and choose the IPA. Check the icon and launch the app before pairing.

The `SIDELOAD` compilation flag hides the Health import/export controls and the ring factory-reset action. The archive requests no signed entitlements. Standard builds retain their original capabilities. Bluetooth connectivity is independent of HealthKit. Local database reset and backup restore still replace or erase data. Use them only with a validated backup. The optional ML models and LibTorch are excluded.

Before pairing a used ring, confirm it was cleared by its previous owner. The pairing action installs a new key. A charging LED alone does not establish ownership or the absence of data. Keep other rings and clients away. Only pair a confirmed unpaired ring, then back up the key privately and sync in the foreground. Confirm the device, battery timestamp, firmware, advancing history and local persistence. Reopen the app and reboot the phone before recording a successful trial. The simulator cannot verify ring compatibility.

## Update and release

From a clean checkout on `codex/sideload`, use these commands to inspect and integrate an upstream revision. The first command fetches both remotes, checks the account and the merge, and prints the proposed revision. Inspect the diff including build scripts and workflows before applying it.

```bash
bash tools/sideload/update.sh
git diff HEAD...upstream/main
bash tools/sideload/update.sh --apply "$REVIEWED_SHA"
```

Keep the previous IPA and export SQLite before installing a new candidate over the old version. Keep a separate backup of the key and profile settings. Stop if an upgrade creates a second app or asks to delete the old one. Verify history, key, settings and another incremental sync after upgrading. Check SideStore refresh without USB. Re-signing an app and updating to a new version are separate operations.

After device acceptance and review of the changelog, the following explicit publication step uploads the **same tested bytes**. Supply the digest from your accepted copy and a public changelog with no personal details.

```bash
python3 tools/sideload/release.py "$RUN_ID" "../candidates/$RUN_ID" \
  --notes "$CHANGELOG" --publish-tested-sha256 "$TESTED_SHA256"
```

The script preserves previous versions and publishes the IPA, checksum and `sidestore-source.json` together under an `ios-` tag. The SideStore URL becomes available only after the first approved release.

```text
https://github.com/ProtsakArtem/open_health/releases/latest/download/sidestore-source.json
```

Keep the approved iOS release marked as latest. A different latest release without this asset breaks that URL. Previous releases retain their own tagged downloads. A rollback also requires a compatible database schema. Never uninstall to force a downgrade. Test restore on a separate copy before relying on it.
