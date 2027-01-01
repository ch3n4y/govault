//go:build !darwin

package main

import (
	"context"

	"github.com/ch3n4y/govault/internal/vaultcore/keyring"
	"github.com/nsgo-dev/nsgo/core"
)

func platformSecrets(_ context.Context, own core.Secrets, _ string) (credentialStores, error) {
	return credentialStores{secrets: own, ring: keyring.System}, nil
}
