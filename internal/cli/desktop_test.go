//go:build darwin

package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ch3n4y/govault/internal/fakeserver"
	"github.com/ch3n4y/govault/internal/vaultcore/crypto"
	"github.com/ch3n4y/govault/internal/vaultcore/desktopbridge"
	"github.com/ch3n4y/govault/internal/vaultcore/store"
)

func newFakeDesktop(t *testing.T, st desktopbridge.Status, sess desktopbridge.Session) *fakeDesktop {
	t.Helper()
	dir, err := os.MkdirTemp("", "gvd")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	fd := &fakeDesktop{dir: dir, path: desktopbridge.SocketPath(dir), status: st, session: sess}
	fd.startServer(t)
	t.Cleanup(func() {
		if fd.server != nil {
			_ = fd.server.Close()
		}
	})
	return fd
}

func (f *fakeDesktop) startServer(t *testing.T) {
	t.Helper()
	allow := func(int) error { return nil }
	srv, err := desktopbridge.StartServer(f.path, f, desktopbridge.ServerOptions{VerifyPeer: allow, VerifySignedPeer: allow})
	if err != nil {
		t.Fatal(err)
	}
	f.server = srv
}

// desktopSessionFromCLI builds a desktop session by logging a separate CLI
// profile into srv, then derives the raw user key from its snapshot.
func desktopSessionFromCLI(t *testing.T, g *gvTest) desktopbridge.Session {
	t.Helper()
	// Sign in in a throwaway profile and read its saved snapshot.
	home := t.TempDir()
	g.env["HOME"] = home
	g.env["BITWARDENCLI_APPDATA_DIR"] = filepath.Join(home, "bw")
	g.mustRun("config", "server", g.srv.URL())
	g.env["PW"] = fakeserver.Password
	g.mustRun("login", fakeserver.Email, "--passwordenv", "PW")
	delete(g.env, "BW_SESSION")
	dir := filepath.Join(home, "bw", "GoVault CLI")
	var acct struct {
		AccountID string `json:"accountId"`
		Email     string `json:"email"`
	}
	raw, err := os.ReadFile(filepath.Join(dir, "account.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &acct); err != nil {
		t.Fatal(err)
	}
	matches, err := filepath.Glob(filepath.Join(dir, "vault_*.enc.json"))
	if err != nil || len(matches) != 1 {
		t.Fatalf("snapshots = %v, %v", matches, err)
	}
	raw, err = os.ReadFile(matches[0])
	if err != nil {
		t.Fatal(err)
	}
	var snap store.Snapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		t.Fatal(err)
	}
	// Desktop snapshots name the server base URL, not the CLI's API URL.
	snap.ServerURL = strings.TrimSuffix(snap.ServerURL, "/api")
	mk, err := crypto.DeriveKeyFromPassword([]byte(fakeserver.Password), snap.EffectiveKDFSalt(), snap.KDF)
	if err != nil {
		t.Fatal(err)
	}
	defer crypto.ZeroBytes(mk[:])
	userKey, err := crypto.DecryptUserKey(snap.ProtectedKey, mk)
	if err != nil {
		t.Fatal(err)
	}
	defer userKey.Zero()
	kb := userKey.Bytes()
	keyBytes := append([]byte(nil), kb[:]...)
	crypto.ZeroBytes(kb[:])
	t.Cleanup(func() { clear(keyBytes) })
	return desktopbridge.Session{Snapshot: snap, UserKey: keyBytes}
}

func (g *gvTest) freshCLI(t *testing.T) {
	t.Helper()
	home := t.TempDir()
	g.env["HOME"] = home
	g.env["BITWARDENCLI_APPDATA_DIR"] = filepath.Join(home, "bw")
}

func (g *gvTest) useDesktop(fd *fakeDesktop) {
	g.desktop = fd
	g.env["GOVAULT_DESKTOP_DATA_DIR"] = fd.dir
}

func TestDesktopUnlockedSessionIsReused(t *testing.T) {
	g := newGV(t)
	sess := desktopSessionFromCLI(t, g)
	g.freshCLI(t)
	fd := newFakeDesktop(t, desktopbridge.Status{}, sess)
	fd.status = fd.initialStatus(sess, desktopbridge.StateUnlocked)
	g.useDesktop(fd)

	out := g.mustRun("list", "items")
	if !strings.Contains(out, "GitHub") {
		t.Fatalf("list items = %s", out)
	}
	if calls := fd.unlockRequests(); len(calls) != 1 || calls[0] {
		t.Fatalf("unlock calls = %v, want one without unlock", calls)
	}
	// The CLI profile now follows the desktop session.
	dir := filepath.Join(g.env["BITWARDENCLI_APPDATA_DIR"], "GoVault CLI", sharedProfileDirName)
	if _, err := os.Stat(filepath.Join(dir, "desktop-link.json")); err != nil {
		t.Fatalf("desktop link: %v", err)
	}
	st := g.mustRun("status")
	if !strings.Contains(st, `"status":"unlocked"`) {
		t.Fatalf("status = %s", st)
	}
}

func TestDesktopLockedReusesUnlockWindowAndRawKey(t *testing.T) {
	g := newGV(t)
	sess := desktopSessionFromCLI(t, g)
	g.freshCLI(t)
	fd := newFakeDesktop(t, desktopbridge.Status{}, sess)
	fd.status = fd.initialStatus(sess, desktopbridge.StateLocked)
	g.useDesktop(fd)

	key := strings.TrimSpace(g.mustRun("unlock", "--raw"))
	if len(key) != 88 {
		t.Fatalf("session key = %q", key)
	}
	calls := fd.unlockRequests()
	if len(calls) != 1 || !calls[0] {
		t.Fatalf("unlock calls = %v, want one unlock request", calls)
	}
	if out := g.mustRun("list", "items", "--session", key); !strings.Contains(out, "GitHub") {
		t.Fatalf("list with desktop session = %s", out)
	}
	if st := g.mustRun("status", "--session", key); !strings.Contains(st, `"status":"unlocked"`) {
		t.Fatalf("status = %s", st)
	}
}

func TestDesktopNoInteractionDoesNotAskToUnlock(t *testing.T) {
	g := newGV(t)
	sess := desktopSessionFromCLI(t, g)
	g.freshCLI(t)
	fd := newFakeDesktop(t, desktopbridge.Status{}, sess)
	fd.status = fd.initialStatus(sess, desktopbridge.StateLocked)
	g.useDesktop(fd)

	if r := g.run("list", "items", "--nointeraction"); r.code != 1 || !strings.Contains(r.err, "Vault is locked.") {
		t.Fatalf("locked list = %+v", r)
	}
	for _, unlock := range fd.unlockRequests() {
		if unlock {
			t.Fatalf("nointeraction asked the app to unlock: %v", fd.unlockRequests())
		}
	}
	if r := g.run("unlock", "--check", "--nointeraction"); r.code != 1 || !strings.Contains(r.err, "Vault is locked.") {
		t.Fatalf("unlock --check = %+v", r)
	}
}

func TestDesktopLockAndLogoutInvalidateCLISession(t *testing.T) {
	g := newGV(t)
	sess := desktopSessionFromCLI(t, g)
	g.freshCLI(t)
	fd := newFakeDesktop(t, desktopbridge.Status{}, sess)
	fd.status = fd.initialStatus(sess, desktopbridge.StateUnlocked)
	g.useDesktop(fd)

	key := strings.TrimSpace(g.mustRun("unlock", "--raw"))
	if out := g.mustRun("list", "items", "--session", key); !strings.Contains(out, "GitHub") {
		t.Fatalf("list with desktop session = %s", out)
	}
	// Lock in the desktop app: the old CLI session must stop working.
	fd.mu.Lock()
	fd.status.State = desktopbridge.StateLocked
	fd.status.Generation++
	fd.mu.Unlock()
	if r := g.run("list", "items", "--session", key, "--nointeraction"); r.code != 1 || !strings.Contains(r.err, "Vault is locked.") {
		t.Fatalf("list after desktop lock = %+v", r)
	}
	if st := g.mustRun("status"); !strings.Contains(st, `"status":"locked"`) {
		t.Fatalf("status after lock = %s", st)
	}
	// Unlock again, then log out in the desktop app: CLI becomes logged out.
	key2 := strings.TrimSpace(g.mustRun("unlock", "--raw"))
	if key2 == key {
		t.Fatal("unlock after desktop lock reused the invalidated session key")
	}
	fd.mu.Lock()
	fd.status.State = desktopbridge.StateLoggedOut
	fd.status.AccountID, fd.status.Email, fd.status.ServerURL = "", "", ""
	fd.status.Generation++
	fd.mu.Unlock()
	if st := g.mustRun("status"); !strings.Contains(st, `"status":"unauthenticated"`) {
		t.Fatalf("status after logout = %s", st)
	}
	if r := g.run("list", "items", "--session", key2, "--nointeraction"); r.code != 1 || !strings.Contains(r.err, "You are not logged in.") {
		t.Fatalf("list after desktop logout = %+v", r)
	}
}

func TestGVLockAndLogoutReachDesktop(t *testing.T) {
	g := newGV(t)
	sess := desktopSessionFromCLI(t, g)
	g.freshCLI(t)
	fd := newFakeDesktop(t, desktopbridge.Status{}, sess)
	fd.status = fd.initialStatus(sess, desktopbridge.StateUnlocked)
	g.useDesktop(fd)

	g.mustRun("list", "items")
	g.mustRun("lock")
	if fd.lockCalls != 1 {
		t.Fatalf("desktop lock calls = %d", fd.lockCalls)
	}
	if st := g.mustRun("status"); !strings.Contains(st, `"status":"locked"`) {
		t.Fatalf("status after gv lock = %s", st)
	}
	g.mustRun("unlock", "--raw")
	g.mustRun("logout")
	if fd.logoutCalls != 1 {
		t.Fatalf("desktop logout calls = %d", fd.logoutCalls)
	}
	if st := g.mustRun("status"); !strings.Contains(st, `"status":"unauthenticated"`) {
		t.Fatalf("status after gv logout = %s", st)
	}
}

func TestDesktopIntegrationCanBeDisabled(t *testing.T) {
	g := newGV(t)
	sess := desktopSessionFromCLI(t, g)
	g.freshCLI(t)
	fd := newFakeDesktop(t, desktopbridge.Status{}, sess)
	fd.status = fd.initialStatus(sess, desktopbridge.StateUnlocked)
	g.useDesktop(fd)
	g.env["GOVAULT_CLI_INTEGRATION"] = "0"

	if st := g.mustRun("status"); !strings.Contains(st, `"status":"unauthenticated"`) {
		t.Fatalf("status = %s", st)
	}
	if r := g.run("list", "items"); r.code != 1 || !strings.Contains(r.err, "You are not logged in.") {
		t.Fatalf("list = %+v", r)
	}
	if calls := fd.unlockRequests(); len(calls) != 0 {
		t.Fatalf("desktop was contacted while disabled: %v", calls)
	}
}

func TestStandaloneCLIStillWorksWithDesktopDisabled(t *testing.T) {
	g := newGV(t)
	sess := desktopSessionFromCLI(t, g)
	// The CLI profile from desktopSessionFromCLI is a standalone login.
	g.env["PW"] = fakeserver.Password
	g.env["BW_SESSION"] = strings.TrimSpace(g.mustRun("unlock", "--passwordenv", "PW", "--raw"))
	fd := newFakeDesktop(t, desktopbridge.Status{}, sess)
	fd.status = fd.initialStatus(sess, desktopbridge.StateLoggedOut)
	g.useDesktop(fd)
	g.env["GOVAULT_CLI_INTEGRATION"] = "0"
	if out := g.mustRun("list", "items"); !strings.Contains(out, "GitHub") {
		t.Fatalf("standalone list = %s", out)
	}
}

func TestDesktopStatusFileInvalidatesWhenAppNotRunning(t *testing.T) {
	g := newGV(t)
	sess := desktopSessionFromCLI(t, g)
	g.freshCLI(t)
	fd := newFakeDesktop(t, desktopbridge.Status{}, sess)
	fd.status = fd.initialStatus(sess, desktopbridge.StateUnlocked)
	g.useDesktop(fd)
	key := strings.TrimSpace(g.mustRun("unlock", "--raw"))

	// The app quits, leaving its last published state: locked with a newer
	// generation.
	fd.mu.Lock()
	st := fd.status
	fd.mu.Unlock()
	st.State = desktopbridge.StateLocked
	st.Generation++
	if err := desktopbridge.WriteStatus(desktopbridge.StatusPath(fd.dir), st); err != nil {
		t.Fatal(err)
	}
	_ = fd.server.Close()

	if r := g.run("list", "items", "--session", key, "--nointeraction"); r.code != 1 || !strings.Contains(r.err, "Vault is locked.") {
		t.Fatalf("list after app quit = %+v", r)
	}
	if st := g.mustRun("status"); !strings.Contains(st, `"status":"locked"`) {
		t.Fatalf("status after app quit = %s", st)
	}
}

func TestDesktopLoggedOutUnlockOpensSignIn(t *testing.T) {
	g := newGV(t)
	sess := desktopSessionFromCLI(t, g)
	g.freshCLI(t)
	fd := newFakeDesktop(t, desktopbridge.Status{}, sess)
	fd.status = fd.initialStatus(sess, desktopbridge.StateLoggedOut)
	g.useDesktop(fd)

	key := strings.TrimSpace(g.mustRun("unlock", "--raw"))
	if len(key) != 88 {
		t.Fatalf("session key = %q", key)
	}
	calls := fd.unlockRequests()
	if len(calls) != 1 || !calls[0] {
		t.Fatalf("unlock calls = %v", calls)
	}
}

func TestDesktopIsLaunchedWhenNotRunning(t *testing.T) {
	g := newGV(t)
	sess := desktopSessionFromCLI(t, g)
	g.freshCLI(t)
	fd := newFakeDesktop(t, desktopbridge.Status{}, sess)
	fd.status = fd.initialStatus(sess, desktopbridge.StateLoggedOut)
	// The app is not running; its last state file is left behind.
	_ = fd.server.Close()
	fd.server = nil
	if err := desktopbridge.WriteStatus(desktopbridge.StatusPath(fd.dir), fd.status); err != nil {
		t.Fatal(err)
	}
	fd.onLaunch = func() error {
		fd.startServer(t)
		return nil
	}
	g.useDesktop(fd)

	// status does not launch the app.
	if st := g.mustRun("status"); !strings.Contains(st, `"status":"unauthenticated"`) {
		t.Fatalf("status before launch = %s", st)
	}
	if fd.launched != 0 {
		t.Fatalf("status launched the app %d times", fd.launched)
	}
	key := strings.TrimSpace(g.mustRun("unlock", "--raw"))
	if len(key) != 88 {
		t.Fatalf("session key = %q", key)
	}
	if fd.launched != 1 {
		t.Fatalf("launched = %d, want 1", fd.launched)
	}
}
