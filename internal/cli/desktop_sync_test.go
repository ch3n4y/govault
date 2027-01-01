//go:build darwin

package cli

import (
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ch3n4y/govault/internal/fakeserver"
	"github.com/ch3n4y/govault/internal/vaultcore/desktopbridge"
)

func fakeDesktopAccessToken(t *testing.T, g *gvTest) string {
	t.Helper()
	form := url.Values{
		"grant_type":       {"client_credentials"},
		"scope":            {"api"},
		"client_id":        {fakeserver.ClientID},
		"client_secret":    {fakeserver.ClientSecret},
		"deviceIdentifier": {"desktop-test"},
		"deviceName":       {"desktop"},
		"deviceType":       {"7"},
	}
	resp, err := g.srv.Client().PostForm(g.srv.URL()+"/identity/connect/token", form)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 {
		t.Fatalf("token: %d %s", resp.StatusCode, body)
	}
	var out struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.Unmarshal(body, &out); err != nil || out.AccessToken == "" {
		t.Fatalf("token response = %s, %v", body, err)
	}
	return out.AccessToken
}

func sharedDir(g *gvTest) string {
	return filepath.Join(g.env["BITWARDENCLI_APPDATA_DIR"], "GoVault CLI", sharedProfileDirName)
}

func readFileString(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// Sharing a desktop session never overwrites an independent CLI account,
// server choice or snapshot; turning sharing off restores the standalone
// account exactly.
func TestSharedProfileSeparateFromStandaloneAndToggle(t *testing.T) {
	g := newGV(t)
	sess := desktopSessionFromCLI(t, g)
	desktop := sess
	desktop.Snapshot.AccountID = "desktop-account"
	desktop.Snapshot.Email = "desktop@example.com"
	desktop.Snapshot.ServerURL = "https://desktop.example.com"
	g.freshCLI(t)
	g.mustRun("config", "server", g.srv.URL())
	g.env["PW"] = fakeserver.Password
	g.env["BW_SESSION"] = strings.TrimSpace(g.mustRun("login", fakeserver.Email, "--passwordenv", "PW", "--raw"))
	standaloneAccount := readFileString(t, profileFile(g, "account.json"))
	standaloneProfile := readFileString(t, profileFile(g, "profile.json"))

	fd := newFakeDesktop(t, desktopbridge.Status{}, desktop)
	fd.status = fd.initialStatus(desktop, desktopbridge.StateUnlocked)
	g.useDesktop(fd)

	st := g.mustRun("status")
	if !strings.Contains(st, `"userEmail":"desktop@example.com"`) || !strings.Contains(st, `"status":"unlocked"`) {
		t.Fatalf("shared status = %s", st)
	}
	if got := readFileString(t, profileFile(g, "account.json")); got != standaloneAccount {
		t.Fatal("status changed the standalone account")
	}
	if got := readFileString(t, profileFile(g, "profile.json")); got != standaloneProfile {
		t.Fatal("status changed the standalone profile")
	}
	if _, err := os.Stat(filepath.Join(sharedDir(g), "desktop-link.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("read-only status imported a shared session: %v", err)
	}

	// Turning integration off restores the independent CLI account and its
	// configured server.
	g.env["GOVAULT_CLI_INTEGRATION"] = "0"
	st = g.mustRun("status")
	if !strings.Contains(st, `"userEmail":"`+fakeserver.Email+`"`) || strings.Contains(st, "desktop@example.com") {
		t.Fatalf("standalone status = %s", st)
	}
	if out := g.mustRun("list", "items"); !strings.Contains(out, "GitHub") {
		t.Fatalf("standalone list = %s", out)
	}
	if out := strings.TrimSpace(g.mustRun("config", "server")); out != g.srv.URL() {
		t.Fatalf("standalone server = %q, want %q", out, g.srv.URL())
	}

	// Turning the desktop setting off and on again round-trips without
	// damaging the standalone account.
	delete(g.env, "GOVAULT_CLI_INTEGRATION")
	g.mustRun("status")
	fd.mu.Lock()
	fd.status.Enabled = false
	fd.mu.Unlock()
	st = g.mustRun("status")
	if !strings.Contains(st, `"userEmail":"`+fakeserver.Email+`"`) {
		t.Fatalf("status with desktop sharing off = %s", st)
	}
	if _, err := os.Stat(filepath.Join(sharedDir(g), "desktop-link.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("disabling sharing left the shared session: %v", err)
	}
	fd.mu.Lock()
	fd.status.Enabled = true
	fd.status.Generation++
	fd.mu.Unlock()
	st = g.mustRun("status")
	if !strings.Contains(st, `"userEmail":"desktop@example.com"`) {
		t.Fatalf("status after re-enabling sharing = %s", st)
	}
	g.env["GOVAULT_CLI_INTEGRATION"] = "0"
	if got := readFileString(t, profileFile(g, "account.json")); got != standaloneAccount {
		t.Fatal("sharing round-trip changed the standalone account")
	}
}

func TestDesktopTerminationAndPublishFailureInvalidateSharedSession(t *testing.T) {
	g := newGV(t)
	sess := desktopSessionFromCLI(t, g)
	g.freshCLI(t)
	fd := newFakeDesktop(t, desktopbridge.Status{}, sess)
	fd.status = fd.initialStatus(sess, desktopbridge.StateUnlocked)
	g.useDesktop(fd)
	key := strings.TrimSpace(g.mustRun("unlock", "--raw"))
	if out := g.mustRun("list", "items", "--session", key); !strings.Contains(out, "GitHub") {
		t.Fatalf("list = %s", out)
	}

	// Crash or failed final publication leaves a stale "unlocked" status
	// file and no listener. That must not keep the CLI session alive.
	stale := fd.status
	if err := desktopbridge.WriteStatus(desktopbridge.StatusPath(fd.dir), stale); err != nil {
		t.Fatal(err)
	}
	_ = fd.server.Close()
	fd.server = nil

	if st := g.mustRun("status"); !strings.Contains(st, `"status":"locked"`) {
		t.Fatalf("status after termination = %s", st)
	}
	if r := g.run("list", "items", "--session", key, "--nointeraction"); r.code != 1 || !strings.Contains(r.err, "Vault is locked.") {
		t.Fatalf("list after termination = %+v", r)
	}
	if r := g.run("unlock", "--check", "--session", key, "--nointeraction"); r.code != 1 || !strings.Contains(r.err, "Vault is locked.") {
		t.Fatalf("unlock --check after termination = %+v", r)
	}
	if _, err := os.Stat(filepath.Join(sharedDir(g), "session.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("terminated desktop left the shared session: %v", err)
	}
}

func TestDesktopLockAndAccountChangeRevokeSharedSession(t *testing.T) {
	g := newGV(t)
	sess := desktopSessionFromCLI(t, g)
	g.freshCLI(t)
	fd := newFakeDesktop(t, desktopbridge.Status{}, sess)
	fd.status = fd.initialStatus(sess, desktopbridge.StateUnlocked)
	g.useDesktop(fd)
	key := strings.TrimSpace(g.mustRun("unlock", "--raw"))
	if out := g.mustRun("list", "items", "--session", key); !strings.Contains(out, "GitHub") {
		t.Fatalf("list = %s", out)
	}

	// A new desktop generation while unlocked (re-unlock/restart) revokes
	// the old shared session on any command, including status.
	fd.mu.Lock()
	fd.status.Generation++
	fd.mu.Unlock()
	g.mustRun("status")
	if _, err := os.Stat(filepath.Join(sharedDir(g), "session.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("generation change left the old shared session: %v", err)
	}
	key2 := strings.TrimSpace(g.mustRun("unlock", "--raw"))
	if key2 == key {
		t.Fatal("desktop generation change reused the old CLI session key")
	}

	// Switching the desktop account logs out the old shared account.
	other := sess
	other.Snapshot.AccountID = "other-account"
	other.Snapshot.Email = "other@example.com"
	fd.mu.Lock()
	fd.session = other
	fd.status.AccountID = other.Snapshot.AccountID
	fd.status.Email = other.Snapshot.Email
	fd.status.Generation++
	fd.mu.Unlock()
	st := g.mustRun("status")
	if !strings.Contains(st, `"userEmail":"other@example.com"`) {
		t.Fatalf("status after account switch = %s", st)
	}
	if _, err := os.Stat(filepath.Join(sharedDir(g), "session.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("account switch left the old shared session: %v", err)
	}
	var acct struct {
		AccountID string `json:"accountId"`
	}
	raw, err := os.ReadFile(filepath.Join(sharedDir(g), "account.json"))
	if err == nil {
		if err := json.Unmarshal(raw, &acct); err != nil {
			t.Fatal(err)
		}
		if acct.AccountID == sess.Snapshot.AccountID {
			t.Fatalf("shared profile kept the old account: %+v", acct)
		}
	}
	newKey := strings.TrimSpace(g.mustRun("unlock", "--raw"))
	if newKey == key2 {
		t.Fatal("account switch reused the old shared session key")
	}
}

func TestDesktopDisabledBySettingRevokesSharedSession(t *testing.T) {
	g := newGV(t)
	sess := desktopSessionFromCLI(t, g)
	g.freshCLI(t)
	fd := newFakeDesktop(t, desktopbridge.Status{}, sess)
	fd.status = fd.initialStatus(sess, desktopbridge.StateUnlocked)
	g.useDesktop(fd)
	g.mustRun("unlock", "--raw")

	fd.mu.Lock()
	fd.status.Enabled = false
	fd.status.Generation++
	fd.mu.Unlock()
	if st := g.mustRun("status"); !strings.Contains(st, `"status":"unauthenticated"`) {
		t.Fatalf("status with sharing disabled = %s", st)
	}
	if _, err := os.Stat(filepath.Join(sharedDir(g), "desktop-link.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("disabled sharing left the shared link: %v", err)
	}
}

func TestSharedWriteVisibleToDesktopAndSurvivesDelayedDesktopSync(t *testing.T) {
	g := newGV(t)
	sess := desktopSessionFromCLI(t, g)
	sess.AccessToken = fakeDesktopAccessToken(t, g)
	sess.AccessExpiry = time.Now().Add(time.Hour)
	g.freshCLI(t)
	fd := newFakeDesktop(t, desktopbridge.Status{}, sess)
	fd.status = fd.initialStatus(sess, desktopbridge.StateUnlocked)
	g.useDesktop(fd)
	oldSnapshot := sess.Snapshot

	if out := g.mustRun("create", "folder", b64(`{"name":"SharedWrite"}`)); !strings.Contains(out, "SharedWrite") {
		t.Fatalf("create = %s", out)
	}
	fd.mu.Lock()
	applied := fd.applyCalls
	desktopHas := string(fd.session.Snapshot.RawSyncJSON) != string(oldSnapshot.RawSyncJSON)
	fd.mu.Unlock()
	if applied == 0 || !desktopHas {
		t.Fatalf("desktop did not receive the CLI write: apply=%d changed=%v", applied, desktopHas)
	}

	// The desktop has not synced yet: its exported snapshot is the older one.
	// A later CLI command must not roll back the write.
	fd.mu.Lock()
	fd.session.Snapshot = oldSnapshot
	fd.mu.Unlock()
	if out := g.mustRun("list", "folders", "--search", "SharedWrite"); !strings.Contains(out, "SharedWrite") {
		t.Fatalf("delayed desktop snapshot overwrote the CLI write: %s", out)
	}
	if out := g.mustRun("get", "folder", "SharedWrite"); !strings.Contains(out, "SharedWrite") {
		t.Fatalf("get folder = %s", out)
	}

	// CLI sync also publishes to the desktop immediately.
	before := fd.applyCalls
	g.mustRun("sync", "-f")
	fd.mu.Lock()
	after := fd.applyCalls
	fd.mu.Unlock()
	if after <= before {
		t.Fatal("sync did not publish its snapshot to the desktop")
	}
}

func TestSharedSessionUsesDesktopTokensWithoutOwnRefresh(t *testing.T) {
	g := newGV(t)
	sess := desktopSessionFromCLI(t, g)
	g.freshCLI(t)
	fd := newFakeDesktop(t, desktopbridge.Status{}, sess)
	fd.status = fd.initialStatus(sess, desktopbridge.StateUnlocked)
	fd.session.AccessToken = "" // force a token request to the desktop
	fd.token = fakeDesktopAccessToken(t, g)
	g.useDesktop(fd)

	// The initial import has no access token; sync must ask the desktop for
	// one rather than refreshing a long-lived credential itself.
	g.mustRun("sync", "-f")
	fd.mu.Lock()
	tokenCalls := fd.tokenCalls
	fd.mu.Unlock()
	if tokenCalls == 0 {
		t.Fatal("CLI did not use the desktop token endpoint")
	}
	if n := g.srv.GrantCount("refresh_token"); n != 0 {
		t.Fatalf("CLI refreshed the desktop refresh token itself: %d grants", n)
	}
	var acct struct {
		Grant string `json:"grant"`
	}
	raw, err := os.ReadFile(filepath.Join(sharedDir(g), "account.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &acct); err != nil || acct.Grant != "desktop" {
		t.Fatalf("shared account grant = %+v, %v", acct, err)
	}
}

func TestAPIKeyStandaloneSurvivesSharedToggle(t *testing.T) {
	g := newGV(t)
	sess := desktopSessionFromCLI(t, g)
	g.freshCLI(t)
	g.mustRun("config", "server", g.srv.URL())
	g.env["BW_CLIENTID"], g.env["BW_CLIENTSECRET"] = fakeserver.ClientID, fakeserver.ClientSecret
	g.mustRun("login", "--apikey", "--nointeraction")
	g.env["PW"] = fakeserver.Password
	delete(g.env, "BW_CLIENTID")
	delete(g.env, "BW_CLIENTSECRET")
	g.env["BW_SESSION"] = strings.TrimSpace(g.mustRun("unlock", "--passwordenv", "PW", "--raw"))
	before := readFileString(t, profileFile(g, "account.json"))

	fd := newFakeDesktop(t, desktopbridge.Status{}, sess)
	fd.status = fd.initialStatus(sess, desktopbridge.StateUnlocked)
	g.useDesktop(fd)
	g.mustRun("list", "items")
	if got := readFileString(t, profileFile(g, "account.json")); got != before {
		t.Fatal("shared session changed the standalone API-key account")
	}

	g.env["GOVAULT_CLI_INTEGRATION"] = "0"
	grants := g.srv.GrantCount("client_credentials")
	g.srv.RejectNextToken()
	g.mustRun("sync", "-f")
	if got := g.srv.GrantCount("client_credentials"); got <= grants {
		t.Fatal("standalone API-key credentials stopped renewing after sharing was turned off")
	}
	if out := g.mustRun("list", "items"); !strings.Contains(out, "GitHub") {
		t.Fatalf("standalone API-key list = %s", out)
	}
}

func TestCLILockDesktopFailureReportsPartialSuccess(t *testing.T) {
	g := newGV(t)
	sess := desktopSessionFromCLI(t, g)
	g.freshCLI(t)
	fd := newFakeDesktop(t, desktopbridge.Status{}, sess)
	fd.status = fd.initialStatus(sess, desktopbridge.StateUnlocked)
	fd.lockErr = errors.New("keychain helper unavailable")
	g.useDesktop(fd)
	g.mustRun("unlock", "--raw")
	r := g.run("lock")
	if r.code != 1 || !strings.Contains(r.err, "local gv session is locked, but GoVault could not be locked") {
		t.Fatalf("lock with desktop failure = %+v", r)
	}
	if fd.lockCalls != 1 {
		t.Fatalf("desktop lock calls = %d", fd.lockCalls)
	}
	if _, err := os.Stat(filepath.Join(sharedDir(g), "session.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("local shared session survived lock: %v", err)
	}
}

func TestCLILogoutDesktopFailureReportsPartialSuccess(t *testing.T) {
	g := newGV(t)
	sess := desktopSessionFromCLI(t, g)
	g.freshCLI(t)
	fd := newFakeDesktop(t, desktopbridge.Status{}, sess)
	fd.status = fd.initialStatus(sess, desktopbridge.StateUnlocked)
	fd.logoutErr = errors.New("desktop refused")
	g.useDesktop(fd)
	g.mustRun("unlock", "--raw")
	r := g.run("logout")
	if r.code != 1 || !strings.Contains(r.err, "local gv session was logged out, but GoVault could not log out") {
		t.Fatalf("logout with desktop failure = %+v", r)
	}
	if _, err := os.Stat(filepath.Join(sharedDir(g), "desktop-link.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("local shared account survived logout: %v", err)
	}
}

func TestLegacyLinkedStandaloneProfileIsRevoked(t *testing.T) {
	g := newGV(t)
	g.env["PW"] = fakeserver.Password
	g.env["BW_SESSION"] = strings.TrimSpace(g.mustRun("login", fakeserver.Email, "--passwordenv", "PW", "--raw"))
	if err := os.WriteFile(profileFile(g, "desktop-link.json"), []byte(`{"accountId":"x","generation":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if st := g.mustRun("status"); !strings.Contains(st, `"status":"unauthenticated"`) {
		t.Fatalf("legacy linked profile still usable: %s", st)
	}
}

func TestSharedConcurrentSyncsAndOldDesktopSnapshotKeepNewerData(t *testing.T) {
	g := newGV(t)
	sess := desktopSessionFromCLI(t, g)
	sess.AccessToken = fakeDesktopAccessToken(t, g)
	sess.AccessExpiry = time.Now().Add(time.Hour)
	g.freshCLI(t)
	fd := newFakeDesktop(t, desktopbridge.Status{}, sess)
	fd.status = fd.initialStatus(sess, desktopbridge.StateUnlocked)
	// Keep the desktop's exported snapshot old, as if its sync were delayed.
	fd.applyErr = errors.New("desktop sync delayed")
	g.useDesktop(fd)

	g.mustRun("create", "folder", b64(`{"name":"SharedConcurrent"}`))
	var wg sync.WaitGroup
	errs := make(chan string, 8)
	for i := 0; i < 2; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			other := &gvTest{t: t, srv: g.srv, env: g.env, ring: g.ring, goos: g.goos, desktop: g.desktop}
			if r := other.run("sync", "-f"); r.code != 0 {
				errs <- "sync: " + r.err
			}
		}()
		go func() {
			defer wg.Done()
			other := &gvTest{t: t, srv: g.srv, env: g.env, ring: g.ring, goos: g.goos, desktop: g.desktop}
			if r := other.run("list", "folders", "--search", "SharedConcurrent"); r.code != 0 || !strings.Contains(r.out, "SharedConcurrent") {
				errs <- "list: " + r.err + r.out
			}
		}()
	}
	wg.Wait()
	close(errs)
	for msg := range errs {
		t.Fatal(msg)
	}
	if out := g.mustRun("list", "folders", "--search", "SharedConcurrent"); !strings.Contains(out, "SharedConcurrent") {
		t.Fatalf("newer data lost after concurrent syncs: %s", out)
	}
}
