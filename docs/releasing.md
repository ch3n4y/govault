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

The certificate gives the app a stable identity (so the keychain helper can recognise it, below), but it does **not** keep Keychain access across updates. A login-Keychain item checks its access list against the creating binary: ad hoc code's access-list requirement is its cdhash, while certificate-signed code's requirement is its designated requirement (identifier and certificate leaf) — but the item's `partition_id` access-control entry still names the creating binary's **cdhash** when the certificate has no team identifier, as GoVault's self-signed one does not. A new build has a new cdhash, so macOS treats it as a stranger to an earlier build's items: reading one asks for the login Keychain's password and deleting one fails with `errSecInvalidOwnerEdit` unless authorized. That meant one prompt per item (`refresh_token:<id>`, `access_token:<id>`, `device_key:<id>`, `userkey:<id>`, `signin:<id>`) after every update.

The identity lives outside the repository:

| Where | What |
| --- | --- |
| `~/.govault-signing/signer.p12` | certificate and private key; password in `~/.govault-signing/p12-password.txt` |
| `~/.govault-signing/cert.pem`, `key.pem` | the same in PEM, for backup |
| `~/Library/Keychains/govault-signing.keychain-db` | the keychain local builds sign from; password in `~/Library/Keychains/govault-signing.password` |
| GitHub secrets `MACOS_SIGN_P12`, `MACOS_SIGN_PASSWORD` | base64 of `signer.p12` and its password, for the Release workflow |

Back `~/.govault-signing` up. Only ad hoc development builds use the login Keychain directly. A certificate-signed build requires a working helper, including on first launch. Follow the rotation steps below when changing the signing identity.

`scripts/macos-signing.sh` imports the identity (`GOVAULT_SIGN_P12` and `GOVAULT_SIGN_P12_PASSWORD`; an existing keychain is unlocked from its password file, so on a Mac that already has it the script needs no variables). The Release workflow runs it, builds with `-sign "GoVault Code Signing"` and then checks that the built app's designated requirement names the certificate. Local release builds pass the identity too:

```sh
NSGO_UPDATES_KEY="$(cat ~/.govault-updates.key)" \
  scripts/build-release.sh -installers -sign "GoVault Code Signing"
```

Builds without `-sign`, which is how development builds run, stay ad hoc signed.

### macOS keychain helper

GoVault keeps its Keychain items in the **keychain helper**,
`cmd/keychainbroker`, built into `cmd/govault/assets/keychain-broker/govault-keychain`
and embedded in the app. The helper writes the items and reads them for
GoVault, so the items' access lists name the helper's cdhash, and the helper's
bytes never change: `scripts/build-keychain-broker.sh` builds it
reproducibly, and `TestKeychainBrokerIsUnchanged` fails if the embedded binary
stops having the recorded cdhash `e1f8ccc9fe5c983a6a701e85d9da0f24f4aadf7d`.
A new GoVault build therefore keeps reading the items without a prompt.

- The app stages the embedded helper in the destination directory, verifies its signature against `brokerCDHash` and installs it by atomic rename at
  `~/Library/Application Support/com.ch3n4y.govault/keychain-broker/govault-keychain`.
  It checks the installed bytes before each launch and the running process’s cdhash before sending a request. The helper accepts only a parent matching the certificate and identifier in `cmd/keychainbroker/main.go`. Startup requires a successful `ping`. Each request has a 30-second deadline.
- Startup runs on a worker. A signed build that cannot start the helper shows **Try Again**. Close other GoVault instances and unlock the login Keychain. If verification failed, quit GoVault and move only `govault-keychain` out of the directory. Reopen the signed app to install its verified copy. Preserve `migration.json` and the Keychain items.
- The helper owns `com.ch3n4y.govault.broker` and `GoVault Local Unlock.broker`. Existing destinations win. The journal records only hashed service/account pairs and migration or deletion status. Migration never prompts: it reads legacy items with Keychain prompts disabled (`SecKeychainSetUserInteractionAllowed(false)`), copies only what macOS hands over without a prompt, and records an item it cannot read as settled and leaves it untouched in the login Keychain. It never retries deleting a settled legacy item, because deleting an earlier build's item also needs the Keychain password. A failed copy from a non-authorization error is retried on demand or at next launch. Logout, disabling biometrics and deleting a persistent local unlock record remove the helper's item and attempt the legacy copy only when macOS allows it without a prompt. Users upgrading from a build that stored items under the plain service sign in once more with their master password; new items go to the helper. Only one signed instance can own the journal at a time.
- `gv` keeps its standalone Keychain items separate. When sharing is on (the default), the desktop app is the single source of truth: `gv` shares its sign-in, tokens, vault snapshot and lock/logout state through a user-private Unix socket (`cli-bridge.sock` in the app data directory, only the same user’s signed `gv` accepted), asks the app to unlock when needed, and publishes its own writes and syncs back to the app. The desktop app alone renews the shared refresh token; `gv` receives only short-lived access tokens. Turning off **Settings → Command Line → Share sign-in with gv** or setting `GOVAULT_CLI_INTEGRATION=0` revokes the shared cache and returns `gv` to its independent sign-in, which is kept separately and never overwritten.

#### Rotating the helper or signing certificate

1. For a certificate change, update the signing identity and its GitHub secrets, the certificate hash checked by the workflow, and the parent requirement in `cmd/keychainbroker/main.go`.
2. Add the outgoing `brokerCDHash` to `previousBrokerCDHashes` in `cmd/govault/keychain_broker_darwin.go`. Retain earlier supported hashes for users skipping releases. Run `scripts/build-keychain-broker.sh`, set `brokerCDHash` to its new output and commit the binary with the code. Keep the same service names and journal.
3. Test a signed upgrade with the previous helper installed. Only a valid, explicitly listed old signature permits replacement. The new helper must pass verification and ping before migration. Check access to existing items, token rotation, local unlock and logout after restarting. Mention the possible new Keychain prompts in the changelog because existing access lists name the earlier helper.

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
