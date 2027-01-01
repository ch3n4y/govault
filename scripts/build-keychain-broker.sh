#!/bin/sh
# Builds the keychain helper GoVault ships,
# cmd/govault/assets/keychain-broker/govault-keychain, from
# cmd/keychainbroker.
#
# The helper's bytes must never change between releases: the login Keychain's
# access lists name its code-signing hash, so a helper rebuilt differently
# would need the Keychain's password again. Run this only to make a new
# helper on purpose, and commit the binary with the source.
set -eu

root="$(cd "$(dirname "$0")/.." && pwd)"
out="$root/cmd/govault/assets/keychain-broker/govault-keychain"

mkdir -p "$(dirname "$out")"
cd "$root"
CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build \
	-trimpath -buildvcs=false -ldflags="-s -w -buildid=" \
	-o "$out" ./cmd/keychainbroker
chmod 755 "$out"
/usr/bin/codesign --display --verbose=4 "$out" 2>&1 | grep -E "^Identifier|^CDHash"
