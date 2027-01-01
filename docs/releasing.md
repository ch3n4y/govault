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

## Signing and updates

### macOS signing identity

GoVault for macOS is signed with a **self-signed code signing certificate**, `GoVault Code Signing` (SHA-1 `25DD03D60C5F43151866FA296A43E60DEF9733A7`). It is not an Apple Developer ID, so builds are not notarized: macOS asks for confirmation the first time a downloaded copy opens (**System Settings → Privacy & Security → Open Anyway**). Windows has no Authenticode certificate either; SmartScreen may ask.

The certificate is what keeps the macOS Keychain working across updates. Keychain items GoVault creates trust the app that created them through its code signature's designated requirement. Ad hoc signing makes that requirement the binary's cdhash, which changes with every build, so each update asked for the login Keychain's password once per item (`refresh_token:<id>`, `access_token:<id>`, `device_key:<id>`, `userkey:<id>`, `signin:<id>`, `twofactor_remember:<id>`). Signed with the certificate, the requirement is `identifier "com.ch3n4y.govault" and certificate leaf = H"25dd…"`, which every later build meets: after one **Always Allow** the item is read without a prompt.

The identity lives outside the repository:

| Where | What |
| --- | --- |
| `~/.govault-signing/signer.p12` | certificate and private key; password in `~/.govault-signing/p12-password.txt` |
| `~/.govault-signing/cert.pem`, `key.pem` | the same in PEM, for backup |
| `~/Library/Keychains/govault-signing.keychain-db` | the keychain local builds sign from; password in `~/Library/Keychains/govault-signing.password` |
| GitHub secrets `MACOS_SIGN_P12`, `MACOS_SIGN_PASSWORD` | base64 of `signer.p12` and its password, for the Release workflow |

Back `~/.govault-signing` up. A build without the certificate is ad hoc signed again, and users are asked for the Keychain password after every update; replacing the certificate has the same one-off cost, because the items' ACLs name the old one.

`scripts/macos-signing.sh` imports the identity (`GOVAULT_SIGN_P12` and `GOVAULT_SIGN_P12_PASSWORD`; an existing keychain is unlocked from its password file, so on a Mac that already has it the script needs no variables). The Release workflow runs it, builds with `-sign "GoVault Code Signing"` and then checks that the built app's designated requirement names the certificate. Local release builds pass the identity too:

```sh
NSGO_UPDATES_KEY="$(cat ~/.govault-updates.key)" \
  scripts/build-release.sh -installers -sign "GoVault Code Signing"
```

Builds without `-sign`, which is how development builds run, stay ad hoc signed.

### Updates key

Updates are signed with the Ed25519 updates key in `nsgo.yaml`'s `updates.key` (key id `24aa4c6263d7b91e`). Its secret seed lives **outside the repository**: locally in `~/.govault-updates.key` and in the GitHub Actions secret `NSGO_UPDATES_KEY`. Keep both backups safe — without the seed a build still writes `nsgo-update.yaml`, but unsigned, and apps reject the update. To rotate the key: `go tool nsgo keygen`, put the public half in `nsgo.yaml`, store the secret half in both places above.

`nsgo build` writes, into `dist/releases/`, the installers and their `.sha256` files, `nsgo-update.yaml` (the signed update manifest the apps check at `https://github.com/ch3n4y/govault/releases/latest/download/nsgo-update.yaml`), `appcast-<target>.xml` for older apps, `install.sh` and `install.ps1`. Keep the filenames: the manifest lists packages by relative URL.

### Releasing

1. Bump the version in `cmd/govault/nsgo.yaml` and `CHANGELOG.md`.
2. Commit as `chore(govault): release <version>`, then tag and push:

   ```sh
   git tag -a v0.10.5 -m "GoVault 0.10.5"
   git push origin master v0.10.5
   ```

3. The `Release` workflow (`.github/workflows/release.yml`) runs on a `v*` tag: it imports the macOS signing identity from the `MACOS_SIGN_P12` and `MACOS_SIGN_PASSWORD` secrets, builds both targets with `-sign "GoVault Code Signing"` and the `NSGO_UPDATES_KEY` secret, checks the app's signature, and publishes the GitHub release (`govault-<version>-macos-arm64.dmg`, `govault-<version>-windows-x64-setup.exe`, their `.sha256`, `nsgo-update.yaml`, both appcasts and `install.sh`/`install.ps1`) as latest.

   The manual equivalent, from a clean `dist/`:

   ```sh
   NSGO_UPDATES_KEY="$(cat ~/.govault-updates.key)" scripts/build-release.sh -installers -sign "GoVault Code Signing"
   gh release create v0.10.5 --title "GoVault 0.10.5" --notes-file notes.md --latest \
     dist/releases/govault-0.10.5-macos-arm64.dmg{,.sha256} \
     dist/releases/govault-0.10.5-windows-x64-setup.exe{,.sha256} \
     dist/releases/nsgo-update.yaml{,.sha256} \
     dist/releases/appcast-macos_arm64.xml{,.sha256} \
     dist/releases/appcast-windows_x64.xml{,.sha256} \
     dist/releases/install.sh dist/releases/install.ps1
   ```

   If a release already exists for the tag, `gh release upload <tag> --clobber <files>` replaces its assets.

`go tool nsgo publish preflight updates -installers -previous-build <previous version> ./cmd/govault` checks the manifest against the built packages. It reports `macos_x64`, `linux_x64`, `linux_arm64` and `windows_arm64` as missing, because this repository builds only macOS (Apple silicon) and Windows (x64) — that is expected.

Keep `updates.legacy_appcasts` enabled (the default) while upgrades from GoVault 0.9.7 and earlier are supported: those apps fetch their target's XML, not the manifest.

## Package checks

```sh
codesign --verify --deep --strict dist/GoVault-<version>-macos_arm64/GoVault.app
codesign -d -r - dist/GoVault-<version>-macos_arm64/GoVault.app          # designated => identifier "com.ch3n4y.govault" and certificate leaf = H"25dd…"
codesign -dv dist/GoVault-<version>-macos_arm64/GoVault.app/Contents/MacOS/gv     # Identifier=com.ch3n4y.govault.gv, Authority=GoVault Code Signing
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
