#!/bin/sh
# Imports GoVault's macOS signing identity into a keychain that codesign
# can use, so builds are signed with it instead of ad hoc.
#
#   GOVAULT_SIGN_P12           base64 of the signing identity PKCS#12 (.p12) file
#   GOVAULT_SIGN_P12_PASSWORD  the .p12 password
#                              (both needed only to create the keychain; an
#                              existing keychain is unlocked from its password
#                              file instead)
#   GOVAULT_SIGN_KEYCHAIN      keychain to use; default:
#                              $RUNNER_TEMP/govault-signing.keychain-db on CI,
#                              ~/Library/Keychains/govault-signing.keychain-db
#                              on a Mac
#
# The keychain password is random and kept in a file beside it, so the script
# runs without prompting and is safe to run again: an existing keychain is
# unlocked and kept, not replaced.
#
# Why the identity matters: macOS Keychain items GoVault creates trust the
# binary that created them through its code signature's designated
# requirement. An ad hoc signature's requirement is its cdhash, which every
# build changes, so each update asks for the login Keychain password once per
# item. Signed with a certificate, the requirement is the bundle id and that
# certificate, which every later build of GoVault meets.
set -eu

if [ -z "${GOVAULT_SIGN_KEYCHAIN:-}" ]; then
	base="${RUNNER_TEMP:-$HOME/Library/Keychains}"
	GOVAULT_SIGN_KEYCHAIN="${base}/govault-signing.keychain-db"
fi
keychain="$GOVAULT_SIGN_KEYCHAIN"
password_file="${keychain%.keychain-db}.password"

if [ ! -f "$password_file" ]; then
	umask 077
	openssl rand -base64 24 | tr -d '/+=' | cut -c1-24 > "$password_file"
fi
password="$(cat "$password_file")"

if [ ! -f "$keychain" ]; then
	: "${GOVAULT_SIGN_P12:?set GOVAULT_SIGN_P12 to the base64 of the signing identity p12 file}"
	: "${GOVAULT_SIGN_P12_PASSWORD:?set GOVAULT_SIGN_P12_PASSWORD to its password}"
	# security import tells a PKCS#12 from its .p12 extension, which mktemp cannot end a name with.
	work="$(mktemp -d "${TMPDIR:-/tmp}/govault-signing.XXXXXX")"
	p12="$work/signer.p12"
	trap 'rm -rf "$work"' EXIT
	printf '%s' "$GOVAULT_SIGN_P12" | openssl base64 -d -A > "$p12"
	security create-keychain -p "$password" "$keychain"
	security set-keychain-settings -lut 21600 "$keychain"
	security unlock-keychain -p "$password" "$keychain"
	security import "$p12" -k "$keychain" -P "$GOVAULT_SIGN_P12_PASSWORD" \
		-T /usr/bin/codesign -T /usr/bin/security > /dev/null
	# Lets codesign use the key without asking for the keychain password.
	security set-key-partition-list -S apple-tool:,apple:,codesign: -s -k "$password" "$keychain" > /dev/null
	rm -rf "$work"
	trap - EXIT
else
	security unlock-keychain -p "$password" "$keychain"
fi

# codesign finds identities in the keychains the user search list names.
existing="$(security list-keychains -d user | sed 's/^[[:space:]]*//; s/^"//; s/"$//')"
case "$existing" in
*"$keychain"*) ;;
*) security list-keychains -d user -s "$keychain" $existing ;;
esac

security find-identity -p codesigning "$keychain"
