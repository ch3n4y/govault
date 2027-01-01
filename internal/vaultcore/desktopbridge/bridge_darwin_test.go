//go:build darwin

package desktopbridge

import (
	"encoding/json"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/ch3n4y/govault/internal/vaultcore/store"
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
	mu         sync.Mutex
	status     Status
	session    *Session
	unlockReq  []bool
	locked     int
	loggedOut  int
	wait       chan struct{}
	token      string
	tokenStale []string
	applied    []store.Snapshot
	applyErr   error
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

func (f *fakeHandler) Token(stale string) (string, time.Time, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.tokenStale = append(f.tokenStale, stale)
	if f.status.State != StateUnlocked {
		return "", time.Time{}, ErrLocked
	}
	return f.token, time.Now().Add(time.Hour), nil
}

func (f *fakeHandler) ApplySnapshot(snapshot *store.Snapshot) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.applyErr != nil {
		return f.applyErr
	}
	if f.status.State != StateUnlocked {
		return ErrLocked
	}
	f.applied = append(f.applied, *snapshot)
	f.session = &Session{Snapshot: *snapshot, UserKey: f.session.UserKey}
	return nil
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
		session: &Session{UserKey: []byte("secret")},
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

func TestBridgeTokenAndApply(t *testing.T) {
	dir := socketDir(t)
	path := SocketPath(dir)
	h := &fakeHandler{
		status:  Status{Enabled: true, State: StateUnlocked, AccountID: "acct", Generation: 4},
		session: &Session{UserKey: []byte("key")},
		token:   "access-1",
	}
	allow := func(int) error { return nil }
	srv, err := StartServer(path, h, ServerOptions{VerifyPeer: allow, VerifySignedPeer: allow})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	c := &Client{Path: path, VerifyServer: allow}
	tok, expiry, err := c.Token("old", 2*time.Second)
	if err != nil || tok != "access-1" || expiry.IsZero() {
		t.Fatalf("token = %q, %v, %v", tok, expiry, err)
	}
	h.mu.Lock()
	stale := append([]string(nil), h.tokenStale...)
	h.mu.Unlock()
	if len(stale) != 1 || stale[0] != "old" {
		t.Fatalf("stale tokens = %v", stale)
	}
	snap := &store.Snapshot{SchemaVersion: 1, AccountID: "acct", Email: "a@example.com"}
	if err := c.ApplySnapshot(snap, 2*time.Second); err != nil {
		t.Fatal(err)
	}
	h.mu.Lock()
	applied := len(h.applied)
	h.mu.Unlock()
	if applied != 1 {
		t.Fatalf("applied snapshots = %d", applied)
	}
}

func TestBridgeChecksDirectoryAndSocketAttributes(t *testing.T) {
	dir := socketDir(t)
	path := SocketPath(dir)
	h := &fakeHandler{status: Status{Enabled: true, State: StateLoggedOut}}
	allow := func(int) error { return nil }
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	if _, err := StartServer(path, h, ServerOptions{VerifyPeer: allow, VerifySignedPeer: allow}); err == nil {
		t.Fatal("server started in a world-writable directory")
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	// A non-socket at the socket path is refused and left untouched.
	if err := os.WriteFile(path, []byte("not a socket"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := StartServer(path, h, ServerOptions{VerifyPeer: allow, VerifySignedPeer: allow}); err == nil {
		t.Fatal("server replaced a non-socket file")
	}
	if raw, err := os.ReadFile(path); err != nil || string(raw) != "not a socket" {
		t.Fatalf("non-socket file changed: %q, %v", raw, err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	srv, err := StartServer(path, h, ServerOptions{VerifyPeer: allow, VerifySignedPeer: allow})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	fi, err := os.Lstat(path)
	if err != nil || fi.Mode()&os.ModeSocket == 0 || fi.Mode().Perm() != 0o600 {
		t.Fatalf("socket mode = %v, %v", fi, err)
	}

	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := WriteStatus(filepath.Join(dir, "cli-bridge.json"), Status{Enabled: true}); err == nil {
		t.Fatal("wrote status into a world-writable directory")
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
}

func TestBridgeRejectsOversizedRequest(t *testing.T) {
	dir := socketDir(t)
	path := SocketPath(dir)
	h := &fakeHandler{status: Status{Enabled: true, State: StateUnlocked}}
	allow := func(int) error { return nil }
	srv, err := StartServer(path, h, ServerOptions{VerifyPeer: allow, VerifySignedPeer: allow, MaxRequestBytes: 32})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	conn, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	big := make([]byte, 256)
	for i := range big {
		big[i] = 'x'
	}
	if _, err := conn.Write(append([]byte(`{"v":1,"op":"status","padding":"`), append(big, []byte(`"}`)...)...)); err != nil {
		t.Fatal(err)
	}
	var resp Response
	if err := json.NewDecoder(conn).Decode(&resp); err != nil {
		t.Fatal(err)
	}
	if resp.Error != ErrCodeBad {
		t.Fatalf("oversized request response = %+v", resp)
	}
}

func TestBridgeSignedPeerHelper(t *testing.T) {
	path := os.Getenv("GOVAULT_BRIDGE_HELPER_SOCKET")
	if path == "" {
		return
	}
	conn, err := net.Dial("unix", path)
	if err != nil {
		t.Fatalf("helper dial: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if err := json.NewEncoder(conn).Encode(Request{Version: ProtocolVersion, Op: "session"}); err != nil {
		t.Fatalf("helper write: %v", err)
	}
	var resp Response
	if err := json.NewDecoder(conn).Decode(&resp); err != nil {
		t.Fatalf("helper read: %v", err)
	}
	want := os.Getenv("GOVAULT_BRIDGE_HELPER_EXPECT")
	if resp.Error != want {
		t.Fatalf("helper response error = %q, want %q", resp.Error, want)
	}
}

func TestBridgeRealSignedProcessIdentity(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Skip(err)
	}
	if _, err := os.Stat("/usr/bin/codesign"); err != nil {
		t.Skip("codesign is unavailable")
	}
	sign := func(identifier string) string {
		t.Helper()
		raw, err := os.ReadFile(exe)
		if err != nil {
			t.Fatal(err)
		}
		dst := filepath.Join(t.TempDir(), "helper")
		if err := os.WriteFile(dst, raw, 0o755); err != nil {
			t.Fatal(err)
		}
		if out, err := exec.Command("/usr/bin/codesign", "--force", "--sign", "-", "--identifier", identifier, dst).CombinedOutput(); err != nil {
			t.Skipf("cannot ad hoc sign helper: %v %s", err, out)
		}
		return dst
	}
	run := func(bin, path, want string) {
		t.Helper()
		cmd := exec.Command(bin, "-test.run=^TestBridgeSignedPeerHelper$")
		cmd.Env = append(os.Environ(),
			"GOVAULT_BRIDGE_HELPER_SOCKET="+path,
			"GOVAULT_BRIDGE_HELPER_EXPECT="+want)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("signed helper (want %q): %v\n%s", want, err, out)
		}
	}
	dir := socketDir(t)
	path := SocketPath(dir)
	h := &fakeHandler{status: Status{Enabled: true, State: StateUnlocked, AccountID: "a"}, session: &Session{UserKey: []byte("k")}}
	requirement := `identifier "com.ch3n4y.govault.gv"`
	verify := func(fd int) error {
		p, err := newBoundPeer(fd)
		if err != nil {
			return err
		}
		defer p.close()
		if err := p.verifySameUser(); err != nil {
			return err
		}
		return checkRequirementCode(p.code, p.pid, requirement)
	}
	srv, err := StartServer(path, h, ServerOptions{VerifyPeer: verify, VerifySignedPeer: verify})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	trusted := sign("com.ch3n4y.govault.gv")
	run(trusted, path, "")
	untrusted := sign("com.example.other")
	run(untrusted, path, ErrCodeDenied)
}
