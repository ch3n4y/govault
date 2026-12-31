# Building release packages

This repository builds and releases two targets: **macOS (Apple silicon)** `macos_arm64` and **Windows (x64)** `windows_x64`. `cmd/govault/nsgo.yaml`'s `build.targets` lists them, so a bare `scripts/build-release.sh` builds both.

Release packages carry the app and `gv`, its command-line client. Build them with the repository's script, which runs `nsgo build` with every flag it is given and gives `gv` the app's version:

```sh
scripts/build-release.sh -installers                                    # both targets in nsgo.yaml
NSGO_UPDATES_KEY="$(cat ~/.govault-updates.key)" scripts/build-release.sh -installers
scripts/build-release.sh -target macos_arm64 -installers -output /tmp/out
```

`nsgo.yaml` declares `gv` under `commands`, so `nsgo build` compiles it for each desktop target (`CGO_ENABLED=0`, the app's build tags, stripped and `-trimpath` for a release) and packages it with the app. The script passes `-ldflags "-X main.version=<nsgo.yaml's version>"`, which NSGo links into its commands (the app has no `main.version`); a plain `go tool nsgo build` or `go build ./cmd/gv` makes a `gv` that reports `0.0.0-dev`.

| Package | `gv` |
| --- | --- |
| macOS app and DMG | `GoVault.app/Contents/MacOS/gv`, signed with the app's identity and the identifier `com.ch3n4y.govault.gv` before the app, so the app's signature seals it |
| Windows installer | `gv.exe` in the installation folder; `windows.path` puts the folder on the user's Path when it is not there yet and records the folder it added (`NsgoPathAddedDir` in the uninstall key); an upgrade into another folder removes the recorded one first, and the uninstaller removes only the recorded folder, never an entry that was on Path before |

The AppStream metadata, `cmd/govault/linux/share/metainfo/com.ch3n4y.govault.metainfo.xml`, is kept for Linux packagers but no Linux package is built here; add each release to its `<releases>` when the version is bumped (`cmd/govault/linux_metadata_test.go` checks the newest release matches `nsgo.yaml`).

## Signing and updates

Builds from this repository are **ad hoc signed**: there is no Developer ID certificate (no notarization) and no Authenticode certificate in the release workflow. macOS users must right-click GoVault and choose **Open** the first time; Windows SmartScreen may ask for confirmation.

Updates are signed with the Ed25519 updates key in `nsgo.yaml`'s `updates.key` (key id `24aa4c6263d7b91e`). Its secret seed lives **outside the repository**: locally in `~/.govault-updates.key` and in the GitHub Actions secret `NSGO_UPDATES_KEY`. Keep both backups safe — without the seed a build still writes `nsgo-update.yaml`, but unsigned, and apps reject the update. To rotate the key: `go tool nsgo keygen`, put the public half in `nsgo.yaml`, store the secret half in both places above.

`nsgo build` writes, into `dist/releases/`, the installers and their `.sha256` files, `nsgo-update.yaml` (the signed update manifest the apps check at `https://github.com/ch3n4y/govault/releases/latest/download/nsgo-update.yaml`), `appcast-<target>.xml` for older apps, `install.sh` and `install.ps1`. Keep the filenames: the manifest lists packages by relative URL.

### Releasing

1. Bump the version in `cmd/govault/nsgo.yaml` and `CHANGELOG.md` (and the metainfo `<releases>`).
2. Commit as `chore(govault): release <version>`, then tag and push:

   ```sh
   git tag -a v0.10.5 -m "GoVault 0.10.5"
   git push origin master v0.10.5
   ```

3. The `Release` workflow (`.github/workflows/release.yml`) runs on a `v*` tag: it builds both targets with the `NSGO_UPDATES_KEY` secret and publishes the GitHub release (`govault-<version>-macos-arm64.dmg`, `govault-<version>-windows-x64-setup.exe`, their `.sha256`, `nsgo-update.yaml`, both appcasts and `install.sh`/`install.ps1`) as latest.

   The manual equivalent, from a clean `dist/`:

   ```sh
   NSGO_UPDATES_KEY="$(cat ~/.govault-updates.key)" scripts/build-release.sh -installers
   gh release create v0.10.5 --title "GoVault 0.10.5" --notes-file notes.md --latest \
     dist/releases/govault-0.10.5-macos-arm64.dmg{,.sha256} \
     dist/releases/govault-0.10.5-windows-x64-setup.exe{,.sha256} \
     dist/releases/nsgo-update.yaml{,.sha256} \
     dist/releases/appcast-macos_arm64.xml{,.sha256} \
     dist/releases/appcast-windows_x64.xml{,.sha256} \
     dist/releases/install.sh dist/releases/install.ps1
   ```

   If a release already exists for the tag, `gh release upload <tag> --clobber <files>` replaces its assets.

`go tool nsgo publish preflight updates -installers -previous-build <previous version> ./cmd/govault` checks the manifest against the built packages. It reports `macos_x64`, `linux_x64`, `linux_arm64` and `windows_arm64` as missing, because this repository does not build them — that is expected. `checksums.txt` and its SSH signature (which `scripts/install-linux.sh` verifies) are not produced here: there is no Linux release and the GoVault release SSH key is not available in this repository.

Keep `updates.legacy_appcasts` enabled (the default) while upgrades from GoVault 0.9.7 and earlier are supported: those apps fetch their target's XML, not the manifest.

## Package checks

```sh
codesign --verify --deep --strict dist/GoVault-<version>-macos_arm64/GoVault.app
codesign -dv dist/GoVault-<version>-macos_arm64/GoVault.app/Contents/MacOS/gv     # Identifier=com.ch3n4y.govault.gv
/usr/libexec/PlistBuddy -c 'Print :CFBundleIdentifier' dist/GoVault-<version>-macos_arm64/GoVault.app/Contents/Info.plist   # com.ch3n4y.govault
dist/GoVault-<version>-macos_arm64/GoVault.app/Contents/MacOS/gv --version        # nsgo.yaml's version
(cd dist/releases && shasum -a 256 -c *.sha256)
file dist/releases/govault-<version>-windows-x64-setup.exe                        # PE32+ executable (GUI) x86-64
```

Mount the DMG and check it carries the same app and `gv`:

```sh
hdiutil attach -nobrowse -readonly -noverify dist/releases/govault-<version>-macos-arm64.dmg
"/Volumes/GoVault/GoVault.app/Contents/MacOS/gv" --version
hdiutil detach "/Volumes/GoVault"
```

On Windows, upgrade an existing installation with the new `-setup.exe`. Check that `gv --version` works in a new shell and the install folder appears only once on Path.
