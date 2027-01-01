package main

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"github.com/ch3n4y/govault/internal/vaultcore/keyring"
)

// Only digests of service/account pairs go to disk. Account names can
// themselves contain email addresses and server URLs.
type migrationState string

const (
	owned    migrationState = "owned"    // never import the legacy value again
	deleting migrationState = "deleting" // hide both copies until removal succeeds
)

type migration struct {
	mu         sync.Mutex
	legacy     keyring.Store
	path       string
	items      map[string]migrationState
	incomplete bool // retry missing items on demand if enumeration or copying failed
}

func itemID(service, account string) string {
	return fmt.Sprintf("%x", sha256.Sum256([]byte(service+"\x00"+account)))
}

func openMigration(path string, legacy keyring.Store) (*migration, error) {
	m := &migration{legacy: legacy, path: path, items: make(map[string]migrationState)}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return m, m.save()
	}
	if err != nil {
		return nil, err
	}
	if json.Unmarshal(data, &m.items) != nil || m.items == nil {
		return nil, errors.New("invalid Keychain migration journal")
	}
	for id, state := range m.items {
		if len(id) != 64 || (state != owned && state != deleting) {
			return nil, errors.New("invalid Keychain migration entry")
		}
	}
	return m, nil
}

func (m *migration) save() error {
	data, err := json.Marshal(m.items)
	if err != nil {
		return err
	}
	return atomicInstall(m.path, data, 0600, nil)
}

func (m *migration) mark(id string, state migrationState) error {
	prev := m.items[id]
	if prev == state {
		return nil
	}
	m.items[id] = state
	if err := m.save(); err != nil {
		if prev == "" {
			delete(m.items, id)
		} else {
			m.items[id] = prev
		}
		return fmt.Errorf("save Keychain migration: %w", err)
	}
	return nil
}

// Stage in the same directory. Never expose a partial journal or executable.
func atomicInstall(path string, data []byte, mode os.FileMode, verify func(string) error) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".install-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(data)
	if err == nil {
		err = f.Chmod(mode)
	}
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if verify != nil {
		if err := verify(f.Name()); err != nil {
			return err
		}
	}
	return os.Rename(f.Name(), path)
}

// The journal and the broker agree on what can be read even if the process
// stops between operations. Existing destinations always win, including
// items copied by 0.10.11 before there was a journal.
//
// Legacy items were created by an earlier build whose cdhash their access
// list names, so reading one usually needs the login Keychain's password.
// Migration never asks: it reads only what macOS allows without a prompt,
// and records an item it cannot read as settled so it is never tried again.
// The old item stays where it is; deleting it would prompt too.
func (b *keychainBroker) migrateItem(service, account string) error {
	m := b.migration
	id := itemID(service, account)
	if m.items[id] == deleting {
		return b.removeBoth(service, account)
	}
	if m.items[id] == owned {
		return nil
	}
	existing, err := b.get(service+brokerSuffix, account)
	clear(existing)
	switch {
	case err == nil:
		if err := m.mark(id, owned); err != nil {
			return err
		}
		return removeLegacySilently(m.legacy, service, account)
	case !errors.Is(err, keyring.ErrNotFound):
		return err
	}

	var data []byte
	err = keyring.NonInteractive(func() error {
		var getErr error
		data, getErr = m.legacy.Get(service, account)
		return getErr
	})
	switch {
	case errors.Is(err, keyring.ErrNotFound):
		return m.mark(id, owned)
	case errors.Is(err, keyring.ErrAuthorizationRequired):
		// The old item belongs to an earlier build and needs a prompt this
		// session forbids. Leave it untouched and never prompt for it; the
		// user signs in again and new items go to the helper.
		return m.mark(id, owned)
	case errors.Is(err, keyring.ErrTemporarilyUnavailable):
		return fmt.Errorf("read legacy Keychain (temporarily unavailable): %w", err)
	case err != nil:
		return fmt.Errorf("read legacy Keychain: %w", err)
	}
	defer clear(data)
	if err := b.set(service+brokerSuffix, account, data); err != nil {
		return err
	}
	if err := m.mark(id, owned); err != nil {
		return err
	}
	return removeLegacySilently(m.legacy, service, account)
}

// removeLegacySilently removes the old copy only if macOS allows it without
// a prompt. A prompt the session forbids is left alone silently; temporary
// unavailability and other system errors are reported with their diagnostic
// while the broker item stays authoritative.
func removeLegacySilently(legacy keyring.Store, service, account string) error {
	err := keyring.NonInteractive(func() error {
		return legacy.Delete(service, account)
	})
	switch {
	case err == nil, errors.Is(err, keyring.ErrNotFound), errors.Is(err, keyring.ErrAuthorizationRequired):
		return nil
	case errors.Is(err, keyring.ErrTemporarilyUnavailable):
		return fmt.Errorf("legacy Keychain cleanup temporarily unavailable: %w", err)
	default:
		return fmt.Errorf("legacy Keychain cleanup: %w", err)
	}
}

// Publish the deletion intent before either delete. If the journal cannot
// be written, keep the destination in place so a restart cannot reimport.
func (b *keychainBroker) removeBoth(service, account string) error {
	m := b.migration
	id := itemID(service, account)
	if err := m.mark(id, deleting); err != nil {
		return err
	}
	if err := b.delete(service+brokerSuffix, account); err != nil {
		return err
	}
	if err := m.mark(id, owned); err != nil {
		return err
	}
	return removeLegacySilently(m.legacy, service, account)
}

// Run before publishing the stores. A legacy item the Keychain will not
// hand over without a prompt is settled without asking, and logout can
// still retire it even if the legacy enumeration failed.
func migrateKeychainToBroker(list func(string) ([]string, error), b *keychainBroker, services []string) error {
	m := b.migration
	var errs []error
	recoverDeletes := false
	for _, state := range m.items {
		if state == deleting {
			recoverDeletes = true
			break
		}
	}
	for _, service := range services {
		accounts, err := list(service)
		if err != nil {
			errs = append(errs, fmt.Errorf("list legacy Keychain: %w", err))
		}
		if recoverDeletes {
			names, err := list(service + brokerSuffix)
			if err != nil {
				errs = append(errs, fmt.Errorf("list pending deletions: %w", err))
			}
			for _, name := range names {
				if m.items[itemID(service, name)] == deleting {
					accounts = append(accounts, name)
				}
			}
		}
		for _, account := range accounts {
			if err := b.migrateItem(service, account); err != nil {
				if errors.Is(err, errBrokerUnavailable) {
					return err
				}
				errs = append(errs, err)
			}
		}
	}
	m.incomplete = len(errs) != 0
	return errors.Join(errs...)
}
