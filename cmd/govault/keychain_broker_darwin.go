//go:build darwin

package main

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/ch3n4y/govault/internal/vaultcore/keyring"
	"github.com/ch3n4y/govault/internal/vaultcore/state"
	"github.com/ch3n4y/govault/internal/vaultcore/store"
	"github.com/nsgo-dev/nsgo/core"
)

// keychainBrokerBinary is the keychain helper GoVault ships. Its bytes never
// change between releases: the login Keychain's access lists name the helper
// by its code-signing hash (its cdhash), and every GoVault build makes a new
// hash of its own. An item the helper creates therefore stays readable to it
// across updates, without the password prompt a new GoVault build would get.
//
//go:embed assets/keychain-broker/govault-keychain
var keychainBrokerBinary []byte

// brokerCDHash is the helper's code-signing hash, which the items it owns
// name. TestKeychainBrokerIsUnchanged checks the embedded binary still has it.
const brokerCDHash = "e1f8ccc9fe5c983a6a701e85d9da0f24f4aadf7d"

// installKeychainBroker writes the helper beside GoVault's data unless it is
// already there — an existing helper is the one that owns the items, so it is
// never replaced — and checks that it serves this process. A build the helper
// does not serve, such as a development build signed with no certificate,
// gets an error and keeps using the login Keychain directly.
func installKeychainBroker(dataDir string) (*keychainBroker, error) {
	dir := filepath.Join(dataDir, "keychain-broker")
	path := filepath.Join(dir, "govault-keychain")
	if _, err := os.Stat(path); err != nil {
		if !os.IsNotExist(err) {
			return nil, err
		}
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, err
		}
		if err := os.WriteFile(path, keychainBrokerBinary, 0o700); err != nil {
			return nil, err
		}
	}
	b := &keychainBroker{path: path}
	b.request = b.run
	if _, err := b.request(brokerRequest{Op: "ping"}); err != nil {
		return nil, err
	}
	return b, nil
}

// run starts the helper with one request and reads its answer.
func (b *keychainBroker) run(req brokerRequest) (brokerResponse, error) {
	var resp brokerResponse
	line, err := json.Marshal(req)
	if err != nil {
		return resp, err
	}
	cmd := exec.Command(b.path)
	cmd.Stdin = bytes.NewReader(append(line, '\n'))
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(errOut.String())
		if msg == "" {
			msg = err.Error()
		}
		return resp, errors.New("keychain helper: " + msg)
	}
	if err := json.Unmarshal(bytes.TrimSpace(out.Bytes()), &resp); err != nil {
		return resp, fmt.Errorf("keychain helper: %w", err)
	}
	return resp, nil
}

// platformSecrets is the pair of stores GoVault keeps its secrets in. On
// macOS both go through the keychain helper, whose code never changes, so
// Keychain items survive GoVault updates without a password prompt; where
// the helper cannot serve this build, as in a development build, they use
// the login Keychain directly, which asks for the password after each update.
func platformSecrets(app *core.Scope, dataDir string) (store.SecretStore, func() (keyring.Store, error)) {
	own := app.Secrets()
	legacy, err := keyring.System()
	if err != nil {
		return own, keyring.System
	}
	broker, err := installKeychainBroker(dataDir)
	if err != nil {
		return own, keyring.System
	}
	migrateKeychainToBroker(legacy, keyring.Accounts, broker, []string{own.Service, state.LocalUnlockServiceName})
	return brokerSecrets{broker: broker, service: own.Service}, func() (keyring.Store, error) {
		return brokerKeyring{broker: broker}, nil
	}
}
