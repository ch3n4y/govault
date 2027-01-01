//go:build !darwin

package main

import (
	"github.com/ch3n4y/govault/internal/vaultcore/keyring"
	"github.com/ch3n4y/govault/internal/vaultcore/store"
	"github.com/nsgo-dev/nsgo/core"
)

// platformSecrets is the pair of stores GoVault keeps its secrets in: its
// own credential store and the system keyring, which only macOS moves behind
// the keychain helper (keychain_broker_darwin.go).
func platformSecrets(app *core.Scope, dataDir string) (store.SecretStore, func() (keyring.Store, error)) {
	return app.Secrets(), keyring.System
}
