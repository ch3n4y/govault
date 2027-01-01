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
	path string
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
	return k.broker.get(service+brokerSuffix, account)
}

func (k brokerKeyring) Set(service, account string, secret []byte) error {
	return k.broker.set(service+brokerSuffix, account, secret)
}

func (k brokerKeyring) Delete(service, account string) error {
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
	data, err := s.broker.get(s.service+brokerSuffix, account)
	switch {
	case errors.Is(err, keyring.ErrNotFound):
		return "", false, nil
	case err != nil:
		return "", false, err
	}
	return string(data), true, nil
}

func (s brokerSecrets) Set(account, value string) error {
	return s.broker.set(s.service+brokerSuffix, account, []byte(value))
}

func (s brokerSecrets) Delete(account string) error {
	return s.broker.delete(s.service+brokerSuffix, account)
}

// migrateKeychainToBroker moves the items earlier builds left in the login
// Keychain under services to the helper, which takes them under
// service + brokerSuffix. Each item is read once — which asks for the login
// Keychain's password one last time, where Always Allow grants this build
// access to that item — then written through the helper and removed. An item
// that cannot be read or written stays where it is and is tried again at the
// next launch.
func migrateKeychainToBroker(legacy keyring.Store, list func(service string) ([]string, error), broker *keychainBroker, services []string) {
	for _, service := range services {
		accounts, err := list(service)
		if err != nil {
			continue
		}
		for _, account := range accounts {
			data, err := legacy.Get(service, account)
			if err != nil {
				continue
			}
			if err := broker.set(service+brokerSuffix, account, data); err != nil {
				continue
			}
			_ = legacy.Delete(service, account)
		}
	}
}
