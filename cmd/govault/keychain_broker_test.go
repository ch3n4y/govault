package main

import (
	"encoding/base64"
	"errors"
	"fmt"
	"testing"

	"github.com/ch3n4y/govault/internal/vaultcore/keyring"
)

// fakeBroker is a keychain helper in memory: it records the requests it got
// and answers from items, keyed by service and account.
type fakeBroker struct {
	items    map[[2]string][]byte
	requests []brokerRequest
	// fail makes every request fail with err.
	fail error
}

func newFakeBroker() *fakeBroker {
	return &fakeBroker{items: map[[2]string][]byte{}}
}

func (f *fakeBroker) broker() *keychainBroker {
	return &keychainBroker{request: func(req brokerRequest) (brokerResponse, error) {
		f.requests = append(f.requests, req)
		if f.fail != nil {
			return brokerResponse{}, f.fail
		}
		key := [2]string{req.Service, req.Account}
		switch req.Op {
		case "get":
			v, ok := f.items[key]
			if !ok {
				return brokerResponse{Error: "not-found"}, nil
			}
			return brokerResponse{OK: true, Value: base64.StdEncoding.EncodeToString(v)}, nil
		case "set":
			v, err := base64.StdEncoding.DecodeString(req.Value)
			if err != nil {
				return brokerResponse{Error: "bad-request"}, nil
			}
			f.items[key] = v
			return brokerResponse{OK: true}, nil
		case "delete":
			delete(f.items, key)
			return brokerResponse{OK: true}, nil
		}
		return brokerResponse{Error: "bad-request"}, nil
	}}
}

// The helper keeps GoVault's items under the service name with the broker
// suffix, so the items a previous build left in the plain service stay apart
// and can be migrated.
func TestBrokerKeyringUsesBrokerService(t *testing.T) {
	fake := newFakeBroker()
	store := brokerKeyring{broker: fake.broker()}
	if got := store.Name(); got == "" {
		t.Fatal("the store has no name")
	}
	if err := store.Set("GoVault Local Unlock", "slot", []byte("record")); err != nil {
		t.Fatalf("Set: %v", err)
	}
	if _, ok := fake.items[[2]string{"GoVault Local Unlock" + brokerSuffix, "slot"}]; !ok {
		t.Fatalf("the item was not kept under the broker service: %v", fake.items)
	}
	data, err := store.Get("GoVault Local Unlock", "slot")
	if err != nil || string(data) != "record" {
		t.Fatalf("Get = %q, %v, want record", data, err)
	}
	if err := store.Delete("GoVault Local Unlock", "slot"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, err := store.Get("GoVault Local Unlock", "slot"); !errors.Is(err, keyring.ErrNotFound) {
		t.Fatalf("Get after Delete = %v, want ErrNotFound", err)
	}
}

// The secrets store reads and writes through the helper, and a missing item
// is (\"\", false, nil) as store.SecretStore says.
func TestBrokerSecretsRoundTrip(t *testing.T) {
	fake := newFakeBroker()
	secrets := brokerSecrets{broker: fake.broker(), service: "com.ch3n4y.govault"}

	if v, ok, err := secrets.Get("refresh_token:1"); err != nil || ok || v != "" {
		t.Fatalf("Get missing = %q, %v, %v, want empty and not found", v, ok, err)
	}
	if err := secrets.Set("refresh_token:1", "token"); err != nil {
		t.Fatalf("Set: %v", err)
	}
	v, ok, err := secrets.Get("refresh_token:1")
	if err != nil || !ok || v != "token" {
		t.Fatalf("Get = %q, %v, %v, want token", v, ok, err)
	}
	if _, ok := fake.items[[2]string{"com.ch3n4y.govault" + brokerSuffix, "refresh_token:1"}]; !ok {
		t.Fatalf("the secret was not kept under the broker service: %v", fake.items)
	}
	if err := secrets.Delete("refresh_token:1"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	fake.fail = errors.New("keychain helper: denied")
	if _, _, err := secrets.Get("refresh_token:1"); err == nil {
		t.Fatal("Get with a failing helper returned no error")
	}
}

// Migration moves each item of the legacy services to the helper under the
// broker service and removes the legacy copy; an item whose legacy copy
// cannot be read stays where it is.
func TestMigrateKeychainToBroker(t *testing.T) {
	legacy := keyring.NewMemory()
	_ = legacy.Set("com.ch3n4y.govault", "refresh_token:1", []byte("refresh"))
	_ = legacy.Set("com.ch3n4y.govault", "denied", []byte("locked"))
	_ = legacy.Set("GoVault Local Unlock", "slot", []byte("record"))
	fake := newFakeBroker()
	broker := fake.broker()
	// The legacy store refuses one item, as the Keychain does when the user
	// does not allow access.
	refusing := refusingStore{Store: legacy, denied: map[[2]string]bool{{"com.ch3n4y.govault", "denied"}: true}}

	accounts := map[string][]string{
		"com.ch3n4y.govault":     {"refresh_token:1", "denied"},
		"GoVault Local Unlock":   {"slot"},
		"com.ch3n4y.govault.bad": nil,
	}
	broker.migration = testMigration(t, t.TempDir(), refusing)
	if err := migrateKeychainToBroker(func(service string) ([]string, error) { return accounts[service], nil }, broker, []string{"com.ch3n4y.govault", "GoVault Local Unlock"}); err == nil {
		t.Fatal("missing migration warning")
	}

	if got := string(fake.items[[2]string{"com.ch3n4y.govault" + brokerSuffix, "refresh_token:1"}]); got != "refresh" {
		t.Errorf("migrated refresh token = %q, want refresh", got)
	}
	if got := string(fake.items[[2]string{"GoVault Local Unlock" + brokerSuffix, "slot"}]); got != "record" {
		t.Errorf("migrated local unlock record = %q, want record", got)
	}
	if _, ok := legacy.Get("com.ch3n4y.govault", "refresh_token:1"); !errors.Is(ok, keyring.ErrNotFound) {
		t.Errorf("the legacy refresh token is still there: %v", ok)
	}
	if _, ok := legacy.Get("GoVault Local Unlock", "slot"); !errors.Is(ok, keyring.ErrNotFound) {
		t.Errorf("the legacy local unlock record is still there: %v", ok)
	}
	if _, ok := legacy.Get("com.ch3n4y.govault", "denied"); ok != nil {
		t.Errorf("the refused legacy item was removed, want it kept")
	}
	if _, ok := fake.items[[2]string{"com.ch3n4y.govault" + brokerSuffix, "denied"}]; ok {
		t.Errorf("the refused item was migrated, want it kept for the next launch")
	}
}

// refusingStore is a legacy store whose Get fails for the named items, as
// the Keychain does when access is not granted.
type refusingStore struct {
	keyring.Store
	denied map[[2]string]bool
}

func (s refusingStore) Get(service, account string) ([]byte, error) {
	if s.denied[[2]string{service, account}] {
		return nil, errors.New("keyring: access to the macOS Keychain was denied")
	}
	return s.Store.Get(service, account)
}

func testMigration(t *testing.T, dir string, legacy keyring.Store) *migration {
	t.Helper()
	m, err := openMigration(dir+"/migration.json", legacy)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

type blockedCleanup struct {
	keyring.Store
	err error
}

func (s *blockedCleanup) Delete(service, account string) error {
	if s.err != nil {
		return s.err
	}
	return s.Store.Delete(service, account)
}

func TestMigrationRestartPreservesRotatedTokenAndAttemptLimit(t *testing.T) {
	dir := t.TempDir()
	denied := errors.New("cleanup denied")
	legacy := &blockedCleanup{Store: keyring.NewMemory(), err: denied}
	const service, local, token, slot = "GoVault", "GoVault Local Unlock", "refresh_token:1", "slot"
	_ = legacy.Set(service, token, []byte("old"))
	_ = legacy.Set(local, slot, []byte(`{"attempts":0}`))
	list := func(s string) ([]string, error) {
		switch s {
		case service:
			return []string{token}, nil
		case local:
			return []string{slot}, nil
		}
		return nil, nil
	}
	fake := newFakeBroker()
	launch := func(want error) *keychainBroker {
		b := fake.broker()
		b.migration = testMigration(t, dir, legacy)
		err := migrateKeychainToBroker(list, b, []string{service, local})
		if !errors.Is(err, want) {
			t.Fatalf("migration = %v, want %v", err, want)
		}
		return b
	}
	b := launch(denied)
	if err := (brokerSecrets{b, service}).Set(token, "rotated"); err != nil {
		t.Fatal(err)
	}
	for attempt := 1; attempt <= 5; attempt++ {
		want := fmt.Sprintf(`{"attempts":%d}`, attempt)
		if err := (brokerKeyring{b}).Set(local, slot, []byte(want)); err != nil {
			t.Fatal(err)
		}
		b = launch(denied)
		if got, err := (brokerKeyring{b}).Get(local, slot); err != nil || string(got) != want {
			t.Fatalf("attempt %d refunded: %v", attempt, err)
		}
	}
	if err := (brokerKeyring{b}).Delete(local, slot); !errors.Is(err, denied) {
		t.Fatalf("cutoff: %v", err)
	}
	b = launch(denied)
	legacy.err = nil
	b = launch(nil)
	if _, err := (brokerKeyring{b}).Get(local, slot); !errors.Is(err, keyring.ErrNotFound) {
		t.Fatal("exhausted slot resurrected")
	}
	if got, ok, err := (brokerSecrets{b, service}).Get(token); err != nil || !ok || got != "rotated" {
		t.Fatal("token rolled back")
	}
	if _, err := legacy.Get(service, token); !errors.Is(err, keyring.ErrNotFound) {
		t.Fatal("cleanup was not retried")
	}
}

func TestMigrationInterruptedAfterWrite(t *testing.T) {
	legacy := keyring.NewMemory()
	_ = legacy.Set("s", "a", []byte("stale"))
	fake := newFakeBroker()
	fake.items[[2]string{"s.broker", "a"}] = []byte("new")
	b := fake.broker()
	b.migration = testMigration(t, t.TempDir(), refusingStore{legacy, map[[2]string]bool{{"s", "a"}: true}})
	if err := b.migrateItem("s", "a"); err != nil {
		t.Fatal(err)
	}
	if legacy.Len() != 0 || len(fake.requests) != 1 || fake.requests[0].Op != "get" {
		t.Fatal("existing destination was not authoritative")
	}
}

func TestDeletionAfterPartialMigration(t *testing.T) {
	for _, failure := range []string{"list", "read", "write"} {
		t.Run(failure, func(t *testing.T) {
			dir := t.TempDir()
			const service, account = "s", "userkey:1"
			denied := errors.New("denied")
			legacy := &blockedCleanup{Store: keyring.NewMemory(), err: denied}
			_ = legacy.Set(service, account, []byte("old"))
			fake := newFakeBroker()
			b := fake.broker()
			b.migration = testMigration(t, dir, refusingStore{legacy, map[[2]string]bool{{service, account}: failure == "read"}})
			request := b.request
			b.request = func(req brokerRequest) (brokerResponse, error) {
				if failure == "write" && req.Op == "set" {
					return brokerResponse{}, denied
				}
				return request(req)
			}
			err := migrateKeychainToBroker(func(string) ([]string, error) {
				if failure == "list" {
					return nil, denied
				}
				return []string{account}, nil
			}, b, []string{service})
			if err == nil {
				t.Fatal("missing migration error")
			}
			if err := (brokerSecrets{b, service}).Delete(account); !errors.Is(err, denied) {
				t.Fatal("missing legacy error")
			}
			b = fake.broker()
			b.migration = testMigration(t, dir, legacy)
			legacy.err = nil
			if err := b.migrateItem(service, account); err != nil {
				t.Fatal(err)
			}
			if len(fake.items) != 0 {
				t.Fatal("deleted credential reimported")
			}
			if _, err := legacy.Get(service, account); !errors.Is(err, keyring.ErrNotFound) {
				t.Fatal("legacy copy retained")
			}
		})
	}
}

func TestPendingBrokerDeleteSurvivesRestart(t *testing.T) {
	dir := t.TempDir()
	legacy := keyring.NewMemory()
	_ = legacy.Set("s", "a", []byte("old"))
	fake := newFakeBroker()
	fake.items[[2]string{"s.broker", "a"}] = []byte("new")
	b := fake.broker()
	b.migration = testMigration(t, dir, legacy)
	fake.fail = errors.New("offline")
	if err := (brokerSecrets{b, "s"}).Delete("a"); err == nil || legacy.Len() != 0 {
		t.Fatal("did not attempt both deletes")
	}
	fake.fail = nil
	b = fake.broker()
	b.migration = testMigration(t, dir, legacy)
	if _, ok, err := (brokerSecrets{b, "s"}).Get("a"); err != nil || ok {
		t.Fatal("pending deletion visible")
	}
	err := migrateKeychainToBroker(func(s string) ([]string, error) {
		if s == "s.broker" {
			return []string{"a"}, nil
		}
		return nil, nil
	}, b, []string{"s"})
	if err != nil || len(fake.items) != 0 {
		t.Fatal("broker deletion was not retried")
	}
}

func TestHelperFailureStopsMigration(t *testing.T) {
	fake := newFakeBroker()
	fake.fail = errBrokerUnavailable
	b := fake.broker()
	b.migration = testMigration(t, t.TempDir(), keyring.NewMemory())
	err := migrateKeychainToBroker(func(string) ([]string, error) { return []string{"a", "b"}, nil }, b, []string{"s"})
	if !errors.Is(err, errBrokerUnavailable) || len(fake.requests) != 1 {
		t.Fatalf("continued after helper failure: %v", err)
	}
}

func TestMigrationListFailureRetriesOnDemand(t *testing.T) {
	legacy := keyring.NewMemory()
	_ = legacy.Set("s", "a", []byte("token"))
	b := newFakeBroker().broker()
	b.migration = testMigration(t, t.TempDir(), legacy)
	err := migrateKeychainToBroker(func(string) ([]string, error) { return nil, errors.New("unavailable") }, b, []string{"s"})
	if err == nil {
		t.Fatal("missing enumeration warning")
	}
	got, ok, err := (brokerSecrets{b, "s"}).Get("a")
	if err != nil || !ok || got != "token" || legacy.Len() != 0 {
		t.Fatal("on-demand recovery failed")
	}
}
