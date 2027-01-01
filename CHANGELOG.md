# Changelog

## 0.10.15 — 2027-01-01

- **`gv` and GoVault are now fully synchronized.** With **Settings → Command Line → Share sign-in with gv** on (the default), the desktop app is the single source of truth: `gv` uses the desktop's sign-in, tokens, vault snapshot and lock/logout/account state, and keeps its shared cache in a separate profile (`GoVault CLI/desktop`). The independent CLI account, server setting and snapshot are no longer overwritten by shared sign-in; turning sharing off (`GOVAULT_CLI_INTEGRATION=0` or the setting) restores them unchanged, and `gv status`/`unlock --check` no longer replace the CLI account.
- **Shared sessions are revoked consistently.** Desktop lock, logout, account switch, normal exit, crash, failed status publication or turning sharing off invalidates the shared session on the next `gv` command, including `unlock --check`; legacy 0.10.14 desktop sessions left in the ordinary CLI profile are cleared. Multiple concurrent `gv` commands share the same desktop session without invalidating each other.
- **One token owner.** The desktop app alone renews the shared refresh token. `gv` receives short-lived access tokens through the bridge, stores no refresh token for the shared session, and uses a separate desktop credential type so standalone API-key logins and their client credentials stay intact.
- **Bidirectional vault updates.** `gv` writes and syncs are published to the desktop immediately, and an older desktop snapshot can no longer overwrite a newer CLI snapshot (including delayed and concurrent syncs).
- **Bridge and tool hardening.** The `gv` link accepts only pinned GoVault release certificate hashes (with rotation support). The bridge binds a connection to the peer process identity for its lifetime, validates private directory/socket/status attributes, limits request size and concurrent connections, applies read/write deadlines, and drains in-flight requests on close. `gv lock`/`logout` report desktop and local results separately with explicit partial-success messages, and wait for the desktop's keychain helper instead of timing out after 5 seconds.
- **Smaller fixes.** Desktop status publication no longer performs synchronous Keychain reads, waits for lock/UI cleanup first and writes on a serialized background task; the unlock waiter no longer misses state notifications; Keychain migration distinguishes interaction-required, temporarily unavailable and other system errors instead of silently settling them; the README and CLI guide document the shared default, switch, environment variable and session lifecycle.

## 0.10.14 — 2027-01-01

- **`gv` shares GoVault's sign-in and unlock.** On macOS, when the desktop app is logged in and unlocked, `gv` reuses that session instead of keeping a separate login. When the app is locked (or signed out), `gv` commands and `gv unlock` raise GoVault's unlock or sign-in window and continue once the vault opens; `gv unlock --raw` returns a session key as before. `gv status`, `gv lock` and `gv logout` follow the shared state, and locking or logging out in GoVault invalidates CLI sessions. The local bridge socket is private to the user and accepts only the same user's `gv` signed with GoVault's certificate. Turning off **Settings → Command Line → Share sign-in with gv** (or setting `GOVAULT_CLI_INTEGRATION=0`) returns `gv` to its own login; without the desktop app it falls back to the original CLI flow.
- **Installing the gv command works on self-signed releases again.** The Settings check no longer requires an Apple Developer ID team: it verifies the app and its bundled `gv` against the app's own signing identity and certificate (`GoVault Code Signing` or an Apple-issued certificate), so the Install button appears for release builds.

## 0.10.13 — 2027-01-01

- **No more Mac login-password prompts.** GoVault never asks for the login Keychain password to migrate items earlier builds stored under the plain service. Their access lists and partition IDs name the earlier build, so macOS would ask once per item to read them and again to delete them; 0.10.12 retried a failed deletion on every launch, which could repeat the prompts. GoVault now reads legacy items only with Keychain prompts disabled, records an item it cannot read without a prompt as settled, leaves the old item untouched, and never retries deleting it. If your saved sign-in came from a build before the keychain helper, sign in once more with your master password; new items go to the helper and stay prompt-free across updates. Existing helper items are kept.
- Logout and deleting credentials remove the helper's item and attempt the legacy copy only when macOS allows it without a prompt.

## 0.10.12 — 2027-01-01

- **Safer macOS Keychain migration.** GoVault verifies the installed helper and the running process before handing it a request. Signed builds show a recovery screen if the helper is unavailable. This release keeps the same helper identity.
- Restarting a partial migration preserves rotated tokens and local unlock attempts. GoVault retries cleanup without restoring deleted entries, including biometric keys and exhausted PIN records. Long account names now migrate in full.
- **Logging out** clears credentials from both Keychain services and reports incomplete cleanup so you can retry. Logging out also clears the remembered two-step verification token. Locking the vault still remembers the device.
- Secure storage opens in the background. The lock screen and account menus use cached server names, so reopening a menu no longer starts a helper per account.

## 0.10.11 — 2027-01-01

- **Updates stop asking for the Mac login password.** macOS records a Keychain item's access list as the *cdhash* of the binary that created it, so every new GoVault build was a stranger to its own Keychain items — the code-signing certificate in 0.10.7 did not change that (the password was asked again after every update). GoVault now keeps its Keychain items through a small **keychain helper** (`cmd/keychainbroker`) whose binary never changes: the items' access lists name the helper's cdhash, and every GoVault release keeps reading them without a prompt. The helper serves only GoVault signed with GoVault's certificate.
- On first launch GoVault moves the items earlier builds left in the login Keychain to the helper: **one last round of prompts** (one per item — choose **Always Allow**), then no more. Items that cannot be read (Deny) stay where they are and are tried again at the next launch.
- The keychain helper is built reproducibly by `scripts/build-keychain-broker.sh` and committed; `TestKeychainBrokerIsUnchanged` fails if the embedded binary loses its recorded cdhash.

## 0.10.10 — 2027-01-01

- A test release with no changes of its own, for trying the in-app update from 0.10.8 and 0.10.9: check for updates, watch the progress bar while the package downloads, and let GoVault restart into this version.

## 0.10.9 — 2027-01-01

- No changes of its own: this release exists so a copy already on 0.10.8 can check for updates and see GoVault's own update dialog — the spinner while checking, the progress bar with bytes and percentage while downloading, and the restart into this version. Copies on 0.10.7 or earlier still take NSGo's alert for this one update.

## 0.10.8 — 2027-01-01

- **Updates show their progress.** Checking, downloading and installing now appear in GoVault's own dialog: a spinner while GoVault checks and while the package installs, and a progress bar with the bytes and percentage while it downloads (`4.2 MB of 10.5 MB downloaded (42%)`). A new release offers its notes with **Update** and **Later**; a failed check, download or install says why and offers **Try Again**; a release this copy cannot install opens its release page. The dialog shows before sign-in too, and cannot be dismissed while downloading or installing.
- GoVault runs the daily check itself (`nsgo.yaml`'s `updates.automatic: false`): it checks when the last check is a day old, as the app starts and as the window comes back to the front, and opens the window when a new release is found — so every update takes the same dialog instead of NSGo's alert and a silent download.

## 0.10.7 — 2027-01-01

- **Updates stop asking for the Mac login password.** macOS builds are signed with GoVault's own code signing certificate (`GoVault Code Signing`) instead of ad hoc. Keychain items GoVault creates trust the app that created them through its code signature's designated requirement; an ad hoc signature ties that requirement to the binary's cdhash, which every build changes, so each update prompted for the login Keychain's password once per stored item (refresh token, access token, device key, user key, sign-in record, remembered two-factor). The certificate makes the requirement `identifier "com.ch3n4y.govault" and certificate leaf = H"25dd…"`, which every later build meets. Updating from 0.10.6 prompts once more, per item — choose **Always Allow**; updates after that read them without a prompt.
- The Release workflow imports the identity from the `MACOS_SIGN_P12` and `MACOS_SIGN_PASSWORD` secrets with `scripts/macos-signing.sh`, builds with `-sign "GoVault Code Signing"` and fails if the built app's requirement does not name the certificate. Builds are still not notarized by Apple: allow GoVault in System Settings → Privacy & Security the first time a downloaded copy opens.

## 0.10.6 — 2027-01-01

- **V2 encryption support**: accounts whose user key is an XAES-256-GCM COSE key now sign in, sync, read and write. Type 7 (`COSE_Encrypt0`) fields decrypt and encrypt with content-format and key-ID checks, and the account's V2 key material — the ML-DSA-44 signing key pair, the signed public key and the signed security state — is verified at sync before anything decrypts; missing, substituted or downgraded state refuses the vault. Writes under a COSE key carry `encryptedByKeyId`, and Windows Hello envelopes gain a v4 form for the longer V2 key while v3 still opens. V1 accounts are unchanged.
- Known limits: not yet checked against a real V2 account (needs a Vaultwarden 1.38+ or bitwarden.eu account); blob-encrypted items written by official clients at security version 2 are listed but stay unreadable, and ML-KEM organization items stay unreadable.

## 0.10.5 — 2027-01-01

- **Focused builds**: GoVault now targets macOS (Apple silicon) and Windows (x64) only. Linux support (Secret Service keyring, AppStream metadata, install scripts) is removed, and the shipped catalogs are English, Simplified Chinese and Traditional Chinese; a system or saved language without a catalog falls back to English.
- The demo vault moved behind the `dev` build tag (`-tags dev`): release builds carry neither the `-demo` flag nor the demo package.
- **Trusted Device Encryption**: the device approval screen has a **Remember this device** choice (ticked by default). Unticking keeps the device untrusted for later SSO sign-ins, unlocking with the master password trusts the device when ticked, and a device that still holds a device key the server has lost reports the trust loss (`POST /api/devices/lost-trust`).
- CI: macOS CI runs beside Windows CI, and pushing a `v*` tag builds both targets and publishes the GitHub release.

## 0.10.4 — 2026-12-31

- **SSO device approval**: an SSO sign-in with Trusted Device Encryption (Vaultwarden `sso_trusted_device_encryption` / Bitwarden TDE) now offers **Approve from your other device** alongside the master password. GoVault asks another of your devices with an auth request, shows the fingerprint phrase to compare there, unlocks as soon as it is approved, and registers this device's trusted-device keys so later SSO sign-ins unlock straight away. Ten locales, desktop app.
- **SSO sessions stay in sync**: the access token from an SSO sign-in is kept across unlocking, locking and restarts (and in the credential store until it expires) instead of forcing a renewal, which Vaultwarden answers with `invalid_grant` when its identity provider issued no refresh token. A refresh the server refuses now says the session expired and needs a new sign-in.
- The macOS and Linux **ssh-agent** socket moved to `~/.govault-ssh-agent.sock`.
- The app id is now `com.ch3n4y.govault`; existing data in the old app id's directory is not carried over.

## 0.10.1 — 2026-12-20

- Collapse **Categories** and **Tools** independently in the sidebar. Both start expanded, and GoVault remembers your choices between launches.
- Refreshed the README and screenshots for v0.10.0.

## 0.10.0 — 2026-12-20

- **Team vaults**: manage organization collections from the **Collections** button in the item header or the context submenu for one or more selected items (#30, inspired by @philippdormann’s #46).
- Choose the owner and writable collections when creating any of the eight item types. Dragging onto a collection only adds editable items from the same organization. The new controls are available in all 10 locales.
- Moving a personal item to an organization is irreversible. GoVault asks for confirmation, prompts again for the master password when required, and blocks transfers of items without an item key if any data or attachments would be lost.

## 0.9.12 — 2026-12-20

- Press Escape to dismiss a dropdown, clear search or return from an empty search to the list. Down or Enter selects the first result. These shortcuts leave IME composition alone.
- Delete acts only on visible items, Copy prefers selected text, and Back and Forward scroll the selection into view. Fixed dialog validation and focus in the editor and sign-in screen. Identity items now mask passport and driver's license numbers.
- NSGo v0.7.0 brings native save dialogs (`ChooseSaveDestination`) to macOS, Windows and Linux. Copied secrets expire automatically and stay out of Windows clipboard history (Win+V) and cloud sync. Linux asks managers such as KDE Klipper not to save them. macOS keeps the concealed, host-only pasteboard.
- Restricted access to encrypted vault cache snapshots with Windows DACLs. Split large UI and state files, consolidated 2FA, snapshot and UUID helpers, cleared all NSGo localization warnings and refreshed the docs.

## 0.9.11 — 2026-12-20

- Manage Bank Account, Driver's License and Passport items (Bitwarden types 6, 7 and 8) in the desktop app and `gv` CLI. All three round-trip through JSON backups (#34, #44).
- Spot expired cards in the item list and see a weak-password hint in login details (#43).

## 0.9.10 — 2026-12-20

- Find vault search above the item list, next to a new sort menu button. Keyboard navigation, accessibility labels and the layout in narrow panes are improved (#41, #36).
- Drag one item or a selection onto a sidebar folder to move it. Cancelling a drag leaves items in place, and touch scrolling no longer starts a drag (#42, #37).

## 0.9.9 — 2026-12-20

- Set match detection separately for each URI in the login editor (#48, #47).
- Review Bitwarden CSV imports in the desktop app. Strict CSV validation catches malformed input, and imports only create new items, never overwriting existing ones (#38, #39, #31).

## 0.9.8 — 2026-12-20

- Upgrade to NSGo v0.7.0. Its built-in signed updater replaces Sparkle and WinSparkle. GoVault 0.9.7 can still update automatically through the existing appcasts.
- Keep Lock available in dialogs. Save works in the vault editor and its password and username generators, but no longer saves a draft behind an unrelated dialog.
- Update the Linux AppStream metadata test to expect the MITNC-1.0 license.

## 0.9.7 — 2026-12-09

- Add localized hover tooltips and stateful accessibility labels to the item header favorite, archive/unarchive, and clone icon buttons across all 10 locales (#29).

## 0.9.6 — 2026-12-07

- Automatically prompt for biometric unlock when the SSH agent opens or raises a locked vault with Prompt automatically enabled, while keeping Master Password / App Password fallback available if biometrics are cancelled or fail (#28).

## 0.9.5 — 2026-12-05

- Upgrade the desktop UI to NSGo v0.5.0. Icons and vault panes retain their widths, and the password generator’s scroll area can shrink when space is limited.
