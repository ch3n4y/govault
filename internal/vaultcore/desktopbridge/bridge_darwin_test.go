//go:build darwin

package desktopbridge

import (
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func socketDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "gvb")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

type fakeHandler struct {
	mu        sync.Mutex
	status    Status
	session   *Session
	unlockReq []bool
	locked    int
	loggedOut int
	wait      chan struct{}
}

func (f *fakeHandler) Status() Status {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.status
}

func (f *fakeHandler) Session(unlock bool) (*Session, error) {
	f.mu.Lock()
	f.unlockReq = append(f.unlockReq, unlock)
	st := f.status
	wait := f.wait
	sess := f.session
	f.mu.Unlock()
	if st.State != StateUnlocked {
		if !unlock {
			if st.State == StateLocked {
				return nil, ErrLocked
			}
			return nil, ErrLoggedOut
		}
		if wait != nil {
			<-wait
		}
		f.mu.Lock()
		if f.status.State != StateUnlocked {
			f.mu.Unlock()
			return nil, ErrLoggedOut
		}
		f.status.Generation++
		sess = f.session
		f.mu.Unlock()
	}
	return sess, nil
}

func (f *fakeHandler) Lock() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.locked++
	if f.status.State == StateUnlocked {
		f.status.State = StateLocked
		f.status.Generation++
	}
	return nil
}

func (f *fakeHandler) Logout() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.loggedOut++
	f.status.State = StateLoggedOut
	f.status.AccountID, f.status.Email, f.status.ServerURL = "", "", ""
	f.status.Generation++
	return nil
}

func startTestBridge(t *testing.T, h Handler) (string, *Server) {
	t.Helper()
	dir := socketDir(t)
	path := SocketPath(dir)
	allow := func(int) error { return nil }
	srv, err := StartServer(path, h, ServerOptions{VerifyPeer: allow, VerifySignedPeer: allow})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	return dir, srv
}

func TestBridgeRoundTrip(t *testing.T) {
	dir := socketDir(t)
	path := SocketPath(dir)
	h := &fakeHandler{
		status:  Status{Enabled: true, State: StateLocked, AccountID: "acct", Email: "a@example.com", Generation: 3},
		session: &Session{RefreshToken: "r", UserKey: []byte("secret")},
	}
	allow := func(int) error { return nil }
	srv, err := StartServer(path, h, ServerOptions{VerifyPeer: allow, VerifySignedPeer: allow})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	c := &Client{Path: path, VerifyServer: allow}

	st, err := c.Status()
	if err != nil || st.State != StateLocked || st.Generation != 3 {
		t.Fatalf("status = %+v, %v", st, err)
	}
	if _, err := c.Do(Request{Op: "session"}, 2*time.Second); !errors.Is(err, ErrLocked) {
		t.Fatalf("locked session = %v", err)
	}
	if len(h.unlockReq) != 1 || h.unlockReq[0] {
		t.Fatalf("unlock requests = %v", h.unlockReq)
	}
	if _, err := c.Do(Request{Op: "session", Unlock: true}, 2*time.Second); !errors.Is(err, ErrLoggedOut) {
		t.Fatalf("unlock without sign-in = %v", err)
	}

	// The user unlocks while the request waits.
	h.mu.Lock()
	h.status.State = StateUnlocked
	h.wait = make(chan struct{})
	close(h.wait)
	h.mu.Unlock()
	resp, err := c.Do(Request{Op: "session"}, 2*time.Second)
	if err != nil || resp.Session == nil || string(resp.Session.UserKey) != "secret" {
		t.Fatalf("unlocked session = %+v, %v", resp, err)
	}

	if _, err := c.Do(Request{Op: "lock"}, 2*time.Second); err != nil || h.locked != 1 {
		t.Fatalf("lock = %v, calls %d", err, h.locked)
	}
	if _, err := c.Do(Request{Op: "logout"}, 2*time.Second); err != nil || h.loggedOut != 1 {
		t.Fatalf("logout = %v, calls %d", err, h.loggedOut)
	}
}

func TestBridgeUnlockWaitsForUser(t *testing.T) {
	dir := socketDir(t)
	path := SocketPath(dir)
	h := &fakeHandler{
		status:  Status{Enabled: true, State: StateLocked, AccountID: "acct", Email: "a@example.com"},
		session: &Session{UserKey: []byte("key")},
		wait:    make(chan struct{}),
	}
	allow := func(int) error { return nil }
	srv, err := StartServer(path, h, ServerOptions{VerifyPeer: allow, VerifySignedPeer: allow})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	c := &Client{Path: path, VerifyServer: allow}
	done := make(chan Response, 1)
	go func() {
		resp, err := c.Do(Request{Op: "session", Unlock: true}, 5*time.Second)
		if err != nil {
			t.Errorf("session: %v", err)
		}
		done <- resp
	}()
	time.Sleep(50 * time.Millisecond)
	h.mu.Lock()
	h.status.State = StateUnlocked
	close(h.wait)
	h.mu.Unlock()
	select {
	case resp := <-done:
		if resp.Session == nil {
			t.Fatalf("no session: %+v", resp)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("session did not return after unlock")
	}
}

func TestBridgeDisabledAndDenied(t *testing.T) {
	dir := socketDir(t)
	path := SocketPath(dir)
	h := &fakeHandler{status: Status{Enabled: false, State: StateUnlocked}}
	srv, err := StartServer(path, h, ServerOptions{VerifyPeer: func(int) error { return nil }, VerifySignedPeer: func(int) error { return nil }})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	c := &Client{Path: path, VerifyServer: func(int) error { return nil }}
	st, err := c.Status()
	if err != nil || st.Enabled {
		t.Fatalf("disabled status = %+v, %v", st, err)
	}
	if _, err := c.Do(Request{Op: "session"}, time.Second); !errors.Is(err, ErrDisabled) {
		t.Fatalf("disabled session = %v", err)
	}
	// A server that denies peers refuses both status and session.
	srv.Close()
	deny := func(int) error { return ErrDenied }
	srv2, err := StartServer(path, h, ServerOptions{VerifyPeer: deny, VerifySignedPeer: deny})
	if err != nil {
		t.Fatal(err)
	}
	defer srv2.Close()
	if _, err := c.Do(Request{Op: "status"}, time.Second); !errors.Is(err, ErrDenied) {
		t.Fatalf("denied status = %v", err)
	}
}

func TestBridgeRejectsSecondListenerAndStaleSocket(t *testing.T) {
	dir := socketDir(t)
	path := SocketPath(dir)
	h := &fakeHandler{status: Status{Enabled: true, State: StateLoggedOut}}
	allow := func(int) error { return nil }
	srv, err := StartServer(path, h, ServerOptions{VerifyPeer: allow, VerifySignedPeer: allow})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := StartServer(path, h, ServerOptions{VerifyPeer: allow, VerifySignedPeer: allow}); err == nil {
		t.Fatal("second listener started")
	}
	srv.Close()
	// After close the socket is gone; a fresh listener starts.
	srv2, err := StartServer(path, h, ServerOptions{VerifyPeer: allow, VerifySignedPeer: allow})
	if err != nil {
		t.Fatal(err)
	}
	srv2.Close()
}

func TestStatusFileRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cli-bridge.json")
	in := Status{Enabled: true, State: StateLocked, AccountID: "a", Email: "e", Generation: 7}
	if err := WriteStatus(path, in); err != nil {
		t.Fatal(err)
	}
	out, err := ReadStatus(path)
	if err != nil || out.State != in.State || out.Generation != in.Generation || out.AccountID != in.AccountID {
		t.Fatalf("status = %+v, %v", out, err)
	}
	if _, err := ReadStatus(filepath.Join(t.TempDir(), "missing.json")); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("missing status = %v", err)
	}
}
