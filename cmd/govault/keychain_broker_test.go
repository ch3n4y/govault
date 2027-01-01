package main

import (
	"encoding/base64"
	"errors"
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
	migrateKeychainToBroker(refusing, func(service string) ([]string, error) { return accounts[service], nil }, broker, []string{"com.ch3n4y.govault", "GoVault Local Unlock"})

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
