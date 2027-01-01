package main

import (
	"encoding/base64"
	"errors"
	"fmt"

	"github.com/ch3n4y/govault/internal/vaultcore/keyring"
)

// brokerSuffix marks the items the keychain helper owns: they keep the
// service and account names older builds used, under a service of their own,
// so that the items a previous build left in the login Keychain are told
// apart and migrated.
const brokerSuffix = ".broker"

var errBrokerUnavailable = errors.New("Keychain helper unavailable")

// brokerRequest is one request to the helper: get, set or delete the item of
// Service and Account, or ping. Value is the secret in base64.
type brokerRequest struct {
	Op      string `json:"op"`
	Service string `json:"service,omitempty"`
	Account string `json:"account,omitempty"`
	Value   string `json:"value,omitempty"`
}

// brokerResponse is the helper's answer: OK with Value for a get, or Error,
// "not-found" for a missing item.
type brokerResponse struct {
	OK    bool   `json:"ok"`
	Value string `json:"value,omitempty"`
	Error string `json:"error,omitempty"`
}

// keychainBroker asks the keychain helper that owns GoVault's Keychain items
// (cmd/keychainbroker).
type keychainBroker struct {
	// path is the helper on macOS.
	path      string
	migration *migration
	// request asks the helper; tests replace it.
	request func(brokerRequest) (brokerResponse, error)
}

// get is the secret of service and account, or keyring.ErrNotFound.
func (b *keychainBroker) get(service, account string) ([]byte, error) {
	resp, err := b.request(brokerRequest{Op: "get", Service: service, Account: account})
	if err != nil {
		return nil, err
	}
	switch {
	case resp.OK:
		return base64.StdEncoding.DecodeString(resp.Value)
	case resp.Error == "not-found":
		return nil, keyring.ErrNotFound
	default:
		return nil, fmt.Errorf("keychain helper: %s", resp.Error)
	}
}

// set stores secret as the item of service and account.
func (b *keychainBroker) set(service, account string, secret []byte) error {
	resp, err := b.request(brokerRequest{Op: "set", Service: service, Account: account, Value: base64.StdEncoding.EncodeToString(secret)})
	if err != nil {
		return err
	}
	if !resp.OK {
		return fmt.Errorf("keychain helper: %s", resp.Error)
	}
	return nil
}

// delete removes the item of service and account; a missing item is not an
// error.
func (b *keychainBroker) delete(service, account string) error {
	resp, err := b.request(brokerRequest{Op: "delete", Service: service, Account: account})
	if err != nil {
		return err
	}
	if !resp.OK && resp.Error != "not-found" {
		return fmt.Errorf("keychain helper: %s", resp.Error)
	}
	return nil
}

// brokerKeyring is the helper as a keyring.Store, keeping the items of
// service under service + brokerSuffix.
type brokerKeyring struct{ broker *keychainBroker }

func (k brokerKeyring) Name() string { return "macos-keychain-helper" }

func (k brokerKeyring) Get(service, account string) ([]byte, error) {
	b := k.broker
	if m := b.migration; m != nil {
		m.mu.Lock()
		defer m.mu.Unlock()
		id := itemID(service, account)
		if m.items[id] == deleting {
			return nil, keyring.ErrNotFound
		}
		// A failed enumeration must not turn a still-present credential
		// into a silent miss. Retry the transfer, never use a legacy value
		// directly or supersede a newer destination.
		if m.incomplete && m.items[id] == "" {
			if err := b.migrateItem(service, account); err != nil && m.items[id] != owned {
				return nil, err
			}
		}
	}
	return b.get(service+brokerSuffix, account)
}

func (k brokerKeyring) Set(service, account string, secret []byte) error {
	b := k.broker
	if m := b.migration; m != nil {
		m.mu.Lock()
		defer m.mu.Unlock()
		id := itemID(service, account)
		if m.items[id] == deleting {
			// A new sign-in may supersede a failed legacy cleanup. Remove
			// the old destination before making the slot readable again.
			if err := b.delete(service+brokerSuffix, account); err != nil {
				return err
			}
			if err := m.mark(id, owned); err != nil {
				return err
			}
		}
	}
	return b.set(service+brokerSuffix, account, secret)
}

func (k brokerKeyring) Delete(service, account string) error {
	if m := k.broker.migration; m != nil {
		m.mu.Lock()
		defer m.mu.Unlock()
		return k.broker.removeBoth(service, account)
	}
	return k.broker.delete(service+brokerSuffix, account)
}

// brokerSecrets is the helper as the store.SecretStore GoVault keeps its
// own secrets in: refresh and access tokens, device keys, the sign-in record
// and the user key.
type brokerSecrets struct {
	broker  *keychainBroker
	service string
}

func (s brokerSecrets) Get(account string) (string, bool, error) {
	data, err := brokerKeyring{s.broker}.Get(s.service, account)
	switch {
	case errors.Is(err, keyring.ErrNotFound):
		return "", false, nil
	case err != nil:
		return "", false, err
	}
	return string(data), true, nil
}

func (s brokerSecrets) Set(account, value string) error {
	return brokerKeyring{s.broker}.Set(s.service, account, []byte(value))
}

func (s brokerSecrets) Delete(account string) error {
	return brokerKeyring{s.broker}.Delete(s.service, account)
}
