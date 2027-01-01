package state

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/ch3n4y/govault/internal/vaultcore/store"
)

type blockingSecrets struct {
	*memSecretStore
	mu      sync.Mutex
	prefix  string
	entered chan struct{}
	release chan struct{}
}

func (s *blockingSecrets) arm(prefix string) {
	s.mu.Lock()
	s.prefix = prefix
	s.entered = make(chan struct{})
	s.release = make(chan struct{})
	s.mu.Unlock()
}

func (s *blockingSecrets) Get(account string) (string, bool, error) {
	s.mu.Lock()
	block := s.prefix != "" && strings.HasPrefix(account, s.prefix)
	if block {
		s.prefix = ""
		entered, release := s.entered, s.release
		s.mu.Unlock()
		close(entered)
		<-release
	} else {
		s.mu.Unlock()
	}
	return s.memSecretStore.Get(account)
}

func TestExportCLISessionReconfirmsSessionAfterSlowSecretRead(t *testing.T) {
	env := newVaultTestEnv(t)
	secrets := &blockingSecrets{memSecretStore: newMemSecretStore()}
	svc, err := NewService(ServiceConfig{
		Store: store.NewFileStore(t.TempDir()), Secrets: secrets, HTTPClient: env.server.Client(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.Login(context.Background(), LoginRequest{ServerURL: env.server.URL, Email: env.email, MasterPassword: env.password}); err != nil {
		t.Fatal(err)
	}
	svc.mu.Lock()
	svc.accessToken = ""
	svc.mu.Unlock()
	secrets.arm("access_token:")
	done := make(chan error, 1)
	go func() {
		sess, err := svc.ExportCLISession()
		if sess != nil {
			clear(sess.UserKey)
		}
		done <- err
	}()
	<-secrets.entered
	svc.Lock()
	close(secrets.release)
	if err := <-done; !errors.Is(err, ErrLocked) {
		t.Fatalf("export across a lock = %v, want ErrLocked", err)
	}
}

func TestExportCLISessionAndAccessToken(t *testing.T) {
	env := newVaultTestEnv(t)
	svc := loggedInTestService(t, env)
	sess, err := svc.ExportCLISession()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(sess.UserKey)
	if len(sess.UserKey) == 0 || sess.Snapshot.AccountID == "" {
		t.Fatalf("exported session = %+v", sess)
	}
	tok1, _, err := svc.ExportAccessToken(context.Background(), "")
	if err != nil || tok1 == "" {
		t.Fatalf("token = %q, %v", tok1, err)
	}
	tok2, _, err := svc.ExportAccessToken(context.Background(), tok1)
	if err != nil || tok2 == "" || tok2 == tok1 {
		t.Fatalf("refreshed token = %q (was %q), %v", tok2, tok1, err)
	}
}
