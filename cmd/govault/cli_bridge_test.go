package main

import (
	"errors"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ch3n4y/govault/internal/vaultcore/desktopbridge"
	"github.com/ch3n4y/govault/internal/vaultcore/state"
	"github.com/ch3n4y/govault/internal/vaultcore/store"
)

type countingSecrets struct {
	mu   sync.Mutex
	m    map[string]string
	fail bool
	gets int
}

func (s *countingSecrets) Get(account string) (string, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.gets++
	if s.fail {
		return "", false, errors.New("must not read the credential store")
	}
	v, ok := s.m[account]
	return v, ok, nil
}

func (s *countingSecrets) Set(account, value string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m[account] = value
	return nil
}

func (s *countingSecrets) Delete(account string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.m, account)
	return nil
}

func newBridgeTestService(t *testing.T, secrets store.SecretStore) (*state.Service, *DesktopShell, string) {
	t.Helper()
	dir, err := os.MkdirTemp("", "gvb")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	st := store.NewFileStore(dir)
	snap := &store.Snapshot{SchemaVersion: store.CurrentSchemaVersion, AccountID: "acct", Email: "a@example.com", ServerURL: "https://example.com"}
	if err := st.SaveSnapshot(snap); err != nil {
		t.Fatal(err)
	}
	svc, err := state.NewService(state.ServiceConfig{Store: st, Secrets: secrets, AccountID: "acct"})
	if err != nil {
		t.Fatal(err)
	}
	shell := &DesktopShell{service: svc, dataDir: dir}
	return svc, shell, dir
}

func TestCLIBridgeStatusUsesCachedServerWithoutSecretReads(t *testing.T) {
	secrets := &countingSecrets{m: map[string]string{
		"signin:acct": `{"server":"https://example.com","account":"acct"}`,
	}}
	svc, shell, _ := newBridgeTestService(t, secrets)
	if err := svc.LoadTrustedServer("acct"); err != nil {
		t.Fatal(err)
	}
	secrets.mu.Lock()
	secrets.fail = true
	before := secrets.gets
	secrets.mu.Unlock()
	b := newCLIBridge(shell, shell.dataDir)
	st := b.Status()
	if st.ServerURL != "https://example.com" || st.Email != "a@example.com" || st.AccountID != "acct" {
		t.Fatalf("status = %+v", st)
	}
	secrets.mu.Lock()
	after := secrets.gets
	secrets.mu.Unlock()
	if after != before {
		t.Fatalf("status read the credential store %d times", after-before)
	}
}

func TestCLIBridgeStartPublishAndShutdown(t *testing.T) {
	secrets := &countingSecrets{m: map[string]string{
		"signin:acct": `{"server":"https://example.com","account":"acct"}`,
	}}
	svc, shell, dir := newBridgeTestService(t, secrets)
	if err := svc.LoadTrustedServer("acct"); err != nil {
		t.Fatal(err)
	}
	b := newCLIBridge(shell, dir)
	b.Start(true)
	st, err := desktopbridge.ReadStatus(desktopbridge.StatusPath(dir))
	if err != nil || !st.Enabled || st.State != desktopbridge.StateLocked || st.AccountID != "acct" || st.ServerURL != "https://example.com" {
		t.Fatalf("initial status = %+v, %v", st, err)
	}
	gen := st.Generation
	b.SetEnabled(false)
	b.flushPublish(time.Second)
	st, err = desktopbridge.ReadStatus(desktopbridge.StatusPath(dir))
	if err != nil || st.Enabled || st.Generation <= gen {
		t.Fatalf("disabled status = %+v, %v (was generation %d)", st, err, gen)
	}
	b.Shutdown()
	st, err = desktopbridge.ReadStatus(desktopbridge.StatusPath(dir))
	if err != nil || st.State != desktopbridge.StateLocked || st.Generation <= gen+1 {
		t.Fatalf("shutdown status = %+v, %v", st, err)
	}
}

func TestCLIBridgeWaitUntilDoesNotMissStateChanges(t *testing.T) {
	b := &cliBridge{changed: make(chan struct{}), done: make(chan struct{})}
	var state atomic.Bool
	for i := 0; i < 200; i++ {
		state.Store(false)
		go func() {
			b.mu.Lock()
			state.Store(true)
			b.signalLocked()
			b.mu.Unlock()
		}()
		if !b.waitUntil(func() bool { return state.Load() }, time.Second) {
			t.Fatalf("iteration %d missed the state change", i)
		}
	}
}
