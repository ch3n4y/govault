package profile

import (
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/ch3n4y/govault/internal/fakeserver"
	"github.com/ch3n4y/govault/internal/vaultcore/crypto"
	"github.com/ch3n4y/govault/internal/vaultcore/keyring"
	"github.com/ch3n4y/govault/internal/vaultcore/store"
)

// desktopFixture builds the session a desktop app would hand gv from a
// signed-in profile.
func desktopFixture(t *testing.T, h *harness) DesktopSession {
	t.Helper()
	p := h.open()
	acct, err := p.loadAccount()
	if err != nil {
		t.Fatal(err)
	}
	snap, err := store.NewFileStore(h.dir).LoadSnapshot(acct.AccountID)
	if err != nil {
		t.Fatal(err)
	}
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
	raw := userKey.Bytes()
	userBytes := append([]byte(nil), raw[:]...)
	crypto.ZeroBytes(raw[:])
	t.Cleanup(func() { clear(userBytes) })
	return DesktopSession{
		AccountID:  acct.AccountID,
		Email:      acct.Email,
		ServerURL:  snap.ServerURL,
		Snapshot:   *snap,
		UserKey:    userBytes,
		Generation: 4,
	}
}

func TestImportDesktopSharesSessionAndLockInvalidates(t *testing.T) {
	h := newHarness(t, true)
	h.loginPassword()
	ds := desktopFixture(t, h)

	dir := filepath.Join(t.TempDir(), "cli")
	ring := keyring.NewMemory()
	open := func() *Profile {
		p, err := Open(dir, Options{Keyring: ring, HTTPClient: h.srv.Client(), DeviceName: "gv", DeviceType: 24})
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	p := open()
	key, err := p.ImportDesktop(ds, "")
	if err != nil {
		t.Fatal(err)
	}
	if key == "" {
		t.Fatal("no session key")
	}
	if err := open().CheckSession(key); err != nil {
		t.Fatalf("imported session: %v", err)
	}
	if st, err := open().Status(key); err != nil || st.State != Unlocked || st.Email != ds.Email {
		t.Fatalf("status = %+v, %v", st, err)
	}
	if link, ok := open().DesktopLinked(); !ok || link.AccountID != ds.AccountID || link.Generation != 4 {
		t.Fatalf("link = %+v, %v", link, ok)
	}
	var items int
	if err := open().Read(key, nil, func(v *Vault) error { items = len(v.Ciphers); return nil }); err != nil || items == 0 {
		t.Fatalf("read = %v, items %d", err, items)
	}

	// Importing again with the same session key keeps it.
	key2, err := open().ImportDesktop(ds, key)
	if err != nil || key2 != key {
		t.Fatalf("re-import = %q, %v", key2, err)
	}

	// A desktop lock advances the generation; the old session stops working
	// and a new import gets a fresh key.
	if err := open().Lock(); err != nil {
		t.Fatal(err)
	}
	if err := open().SetDesktopGeneration(5); err != nil {
		t.Fatal(err)
	}
	if err := open().CheckSession(key); !errors.Is(err, ErrLocked) {
		t.Fatalf("session after desktop lock = %v", err)
	}
	ds.Generation = 5
	key3, err := open().ImportDesktop(ds, key)
	if err != nil {
		t.Fatal(err)
	}
	if key3 == key {
		t.Fatal("import after lock reused the old session key")
	}
	if err := open().CheckSession(key3); err != nil {
		t.Fatalf("new session: %v", err)
	}

	// Logging out removes the link and every trace of the shared account.
	if err := open().Logout(); err != nil {
		t.Fatal(err)
	}
	if _, ok := open().DesktopLinked(); ok {
		t.Fatal("logout left the desktop link")
	}
	if st, _ := open().Status(key3); st.State != Unauthenticated {
		t.Fatalf("status after logout = %+v", st)
	}
}

func TestImportDesktopReplacesAnotherAccount(t *testing.T) {
	h := newHarness(t, true)
	first := h.loginPassword()
	ds := desktopFixture(t, h)

	dir := filepath.Join(t.TempDir(), "cli")
	ring := keyring.NewMemory()
	open := func() *Profile {
		p, err := Open(dir, Options{Keyring: ring, HTTPClient: h.srv.Client(), DeviceName: "gv", DeviceType: 24})
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	// A standalone CLI login, then the desktop session takes over.
	if _, err := open().ImportDesktop(ds, first); err != nil {
		t.Fatal(err)
	}
	// A second profile with a different account ID.
	other := ds
	other.AccountID = "00000000-0000-0000-0000-000000000001"
	other.Snapshot.AccountID = other.AccountID
	key, err := open().ImportDesktop(other, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := open().CheckSession(key); err != nil {
		t.Fatalf("new account session: %v", err)
	}
	if err := open().CheckSession(first); !errors.Is(err, ErrLocked) {
		t.Fatalf("old account session = %v", err)
	}
	link, ok := open().DesktopLinked()
	if !ok || link.AccountID != other.AccountID {
		t.Fatalf("link = %+v, %v", link, ok)
	}
}

func TestImportDesktopUpdatesSnapshotAndKeepsSession(t *testing.T) {
	h := newHarness(t, true)
	h.loginPassword()
	ds := desktopFixture(t, h)
	dir := filepath.Join(t.TempDir(), "cli")
	ring := keyring.NewMemory()
	open := func() *Profile {
		p, err := Open(dir, Options{Keyring: ring, HTTPClient: h.srv.Client(), DeviceName: "gv", DeviceType: 24})
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	key, err := open().ImportDesktop(ds, "")
	if err != nil {
		t.Fatal(err)
	}
	ds.Snapshot.LastSyncAt = time.Now().Add(time.Minute).UTC()
	key2, err := open().ImportDesktop(ds, key)
	if err != nil || key2 != key {
		t.Fatalf("update = %q, %v", key2, err)
	}
	if err := open().CheckSession(key); err != nil {
		t.Fatalf("session after snapshot update: %v", err)
	}
}

func TestImportDesktopKeepsNewerSharedSnapshot(t *testing.T) {
	h := newHarness(t, true)
	h.loginPassword()
	ds := desktopFixture(t, h)
	ds.RefreshToken = "desktop-refresh-must-not-be-kept"
	ds.Snapshot.LastSyncAt = time.Now().Add(-time.Hour).UTC()
	dir := filepath.Join(t.TempDir(), "cli")
	ring := keyring.NewMemory()
	open := func() *Profile {
		p, err := Open(dir, Options{Keyring: ring, HTTPClient: h.srv.Client(), DeviceName: "gv", DeviceType: 24})
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	p := open()
	key, err := p.ImportDesktop(ds, "")
	if err != nil {
		t.Fatal(err)
	}
	// The shared profile never keeps the desktop's refresh token.
	userKey, err := p.openSession(mustProfile(t, p), mustAccount(t, p), key)
	if err != nil {
		t.Fatal(err)
	}
	creds, err := p.loadCredentials(mustProfile(t, p), mustAccount(t, p), userKey)
	userKey.Zero()
	if err != nil || creds == nil {
		t.Fatalf("credentials = %v, %v", creds, err)
	}
	if creds.Grant != GrantDesktop || creds.RefreshToken != "" || creds.ClientID != "" || creds.ClientSecret != "" {
		t.Fatalf("shared credentials kept desktop secret material: %+v", creds)
	}

	// Simulate a CLI write/sync: a newer snapshot in the shared profile.
	newer := ds.Snapshot
	newer.LastSyncAt = time.Now().Add(time.Minute).UTC()
	newer.RawSyncJSON = []byte(`{"profile":{"id":"newer"},"ciphers":[]}`)
	if err := p.exclusive(func() error { return p.store.SaveSnapshot(&newer) }); err != nil {
		t.Fatal(err)
	}
	// A later import of the desktop's older snapshot must not roll it back.
	if _, err := open().ImportDesktop(ds, key); err != nil {
		t.Fatal(err)
	}
	got, err := open().store.LoadSnapshot(ds.AccountID)
	if err != nil {
		t.Fatal(err)
	}
	if string(got.RawSyncJSON) != string(newer.RawSyncJSON) {
		t.Fatalf("older desktop snapshot overwrote the newer shared one: %s", got.RawSyncJSON)
	}
	// A newer desktop snapshot is adopted.
	ds.Snapshot.LastSyncAt = newer.LastSyncAt.Add(time.Minute)
	ds.Snapshot.RawSyncJSON = []byte(`{"profile":{"id":"desktop-newer"},"ciphers":[]}`)
	if _, err := open().ImportDesktop(ds, key); err != nil {
		t.Fatal(err)
	}
	got, err = open().store.LoadSnapshot(ds.AccountID)
	if err != nil {
		t.Fatal(err)
	}
	if string(got.RawSyncJSON) != string(ds.Snapshot.RawSyncJSON) {
		t.Fatalf("newer desktop snapshot was not adopted: %s", got.RawSyncJSON)
	}
}

func mustProfile(t *testing.T, p *Profile) *profileState {
	t.Helper()
	var ps *profileState
	if err := p.shared(func() error {
		var err error
		ps, err = p.loadProfile()
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return ps
}

func mustAccount(t *testing.T, p *Profile) *accountState {
	t.Helper()
	var acct *accountState
	if err := p.shared(func() error {
		var err error
		acct, err = p.activeAccount()
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return acct
}
