package state_test

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ch3n4y/govault/internal/fakeserver"
	"github.com/ch3n4y/govault/internal/vaultcore/state"
	"github.com/ch3n4y/govault/internal/vaultcore/store"
)

// newTrustedDeviceServer is a Vaultwarden with SSO and Trusted Device
// Encryption on, where another of the user's devices can approve this one.
func newTrustedDeviceServer(t *testing.T) *fakeserver.Server {
	t.Helper()
	srv := fakeserver.New()
	t.Cleanup(srv.Close)
	srv.Configure(func(c *fakeserver.Config) {
		c.SSOEnabled = true
		c.SSOOnly = true
		c.TrustedDevice = true
		c.ApprovingDevice = true
	})
	return srv
}

func ssoSignIn(t *testing.T, svc *state.Service, srv *fakeserver.Server) {
	t.Helper()
	code, verifier, redirectURI := completeBrowserSSO(t, srv, "desktop")
	if err := svc.LoginSSO(context.Background(), state.SSOLoginRequest{
		ServerURL: srv.URL(), Code: code, CodeVerifier: verifier, RedirectURI: redirectURI,
	}); err != nil {
		t.Fatalf("LoginSSO: %v", err)
	}
}

// An SSO sign-in with Trusted Device Encryption leaves the vault locked
// with two ways to unlock it: the master password, or another of the
// account's devices approving this one.
func TestTrustedDeviceSSOOffersOtherDeviceApproval(t *testing.T) {
	srv := newTrustedDeviceServer(t)
	st := store.NewFileStore(t.TempDir())
	sec := memSecrets{}
	svc, err := state.NewService(state.ServiceConfig{
		Store: st, Secrets: sec, DeviceID: "dev-tde-1", DeviceName: "GoVault", DeviceType: 2, HTTPClient: srv.Client(),
	})
	if err != nil {
		t.Fatal(err)
	}
	ssoSignIn(t, svc, srv)
	if svc.Status() != state.StatusLocked {
		t.Fatalf("status = %v, want locked until approved", svc.Status())
	}
	opts, ok := svc.DeviceApprovalOptions()
	if !ok || !opts.OtherDevice || !opts.MasterPassword {
		t.Fatalf("DeviceApprovalOptions() = %+v, %v; want another device and the master password", opts, ok)
	}

	req, err := svc.BeginDeviceApproval(context.Background())
	if err != nil {
		t.Fatalf("BeginDeviceApproval: %v", err)
	}
	if req.ID == "" || len(strings.Split(req.Phrase, "-")) != 5 {
		t.Fatalf("request = %+v, want an ID and a five-word fingerprint phrase", req)
	}
	// Asking again reuses the unanswered request.
	again, err := svc.BeginDeviceApproval(context.Background())
	if err != nil || again.ID != req.ID || again.Phrase != req.Phrase {
		t.Fatalf("second BeginDeviceApproval = %+v, %v; want the same request", again, err)
	}
	if err := svc.PollDeviceApproval(context.Background()); !errors.Is(err, state.ErrDeviceApprovalPending) {
		t.Fatalf("PollDeviceApproval before approval = %v, want pending", err)
	}
	if err := srv.ApproveAuthRequest(req.ID); err != nil {
		t.Fatalf("ApproveAuthRequest: %v", err)
	}
	if err := svc.PollDeviceApproval(context.Background()); err != nil {
		t.Fatalf("PollDeviceApproval after approval: %v", err)
	}
	if svc.Status() != state.StatusUnlocked || svc.LocalOnly() {
		t.Fatalf("status = %v localOnly = %v, want unlocked online", svc.Status(), svc.LocalOnly())
	}
	if len(svc.AllCiphers()) == 0 {
		t.Fatal("expected decrypted ciphers after approval")
	}
	if _, ok := sec["device_key:"+fakeserver.UserID]; !ok {
		t.Fatal("the approved device did not keep its device key")
	}
	if !srv.DeviceKeysRegistered("dev-tde-1") {
		t.Fatal("the approved device did not register its trusted-device keys")
	}
	if _, ok := svc.DeviceApprovalOptions(); ok {
		t.Fatal("approval options outlived the unlock")
	}
}

// Once another device approved this one, the next SSO sign-in on it unlocks
// with the keys the server returns, without asking anyone.
func TestTrustedDeviceSSOUnlocksOnNextSignIn(t *testing.T) {
	srv := newTrustedDeviceServer(t)
	st := store.NewFileStore(t.TempDir())
	sec := memSecrets{}
	cfg := func(accountID string) state.ServiceConfig {
		return state.ServiceConfig{
			Store: st, Secrets: sec, AccountID: accountID,
			DeviceID: "dev-tde-2", DeviceName: "GoVault", DeviceType: 2, HTTPClient: srv.Client(),
		}
	}
	first, err := state.NewService(cfg(""))
	if err != nil {
		t.Fatal(err)
	}
	ssoSignIn(t, first, srv)
	req, err := first.BeginDeviceApproval(context.Background())
	if err != nil {
		t.Fatalf("BeginDeviceApproval: %v", err)
	}
	if err := srv.ApproveAuthRequest(req.ID); err != nil {
		t.Fatalf("ApproveAuthRequest: %v", err)
	}
	if err := first.PollDeviceApproval(context.Background()); err != nil {
		t.Fatalf("PollDeviceApproval: %v", err)
	}

	// The next run signs in with SSO again, with the device key kept.
	next, err := state.NewService(cfg(fakeserver.UserID))
	if err != nil {
		t.Fatal(err)
	}
	ssoSignIn(t, next, srv)
	if next.Status() != state.StatusUnlocked {
		t.Fatalf("status after a trusted SSO sign-in = %v, want unlocked", next.Status())
	}
	if len(next.AllCiphers()) == 0 {
		t.Fatal("expected decrypted ciphers on the trusted device")
	}
	if _, ok := next.DeviceApprovalOptions(); ok {
		t.Fatal("a trusted device asked for approval")
	}
}

// A request the other device denies, or the server drops, leaves the vault
// locked and can be asked again.
func TestTrustedDeviceApprovalDenied(t *testing.T) {
	srv := newTrustedDeviceServer(t)
	svc, _ := newSSOService(t, srv)
	ssoSignIn(t, svc, srv)
	req, err := svc.BeginDeviceApproval(context.Background())
	if err != nil {
		t.Fatalf("BeginDeviceApproval: %v", err)
	}
	srv.DenyAuthRequest(req.ID)
	if err := svc.PollDeviceApproval(context.Background()); !errors.Is(err, state.ErrDeviceApprovalDenied) {
		t.Fatalf("PollDeviceApproval after denial = %v, want denied", err)
	}
	if svc.Status() != state.StatusLocked {
		t.Fatalf("status = %v, want still locked", svc.Status())
	}
	next, err := svc.BeginDeviceApproval(context.Background())
	if err != nil {
		t.Fatalf("BeginDeviceApproval after denial: %v", err)
	}
	if next.ID == req.ID {
		t.Fatal("a denied request was reused")
	}
}

// Cancelling forgets the request; a later poll has nothing to wait for.
func TestTrustedDeviceApprovalCancel(t *testing.T) {
	srv := newTrustedDeviceServer(t)
	svc, _ := newSSOService(t, srv)
	ssoSignIn(t, svc, srv)
	if _, err := svc.BeginDeviceApproval(context.Background()); err != nil {
		t.Fatalf("BeginDeviceApproval: %v", err)
	}
	svc.CancelDeviceApproval()
	if err := svc.PollDeviceApproval(context.Background()); !errors.Is(err, state.ErrDeviceApprovalUnavailable) {
		t.Fatalf("PollDeviceApproval after cancel = %v, want unavailable", err)
	}
	if _, ok := svc.DeviceApprovalOptions(); !ok {
		t.Fatal("cancelling the request lost the approval options")
	}
}

// Locking the vault ends the SSO sign-in's approval options: the lock screen
// is the master password's again.
func TestTrustedDeviceOptionsEndWithLock(t *testing.T) {
	srv := newTrustedDeviceServer(t)
	svc, _ := newSSOService(t, srv)
	ssoSignIn(t, svc, srv)
	if _, ok := svc.DeviceApprovalOptions(); !ok {
		t.Fatal("expected approval options after the SSO sign-in")
	}
	svc.Lock()
	if _, ok := svc.DeviceApprovalOptions(); ok {
		t.Fatal("approval options outlived the lock")
	}
}

// A device key kept for another server never unlocks this one.
func TestTrustedDeviceKeyStaysWithItsServer(t *testing.T) {
	srv := newTrustedDeviceServer(t)
	st := store.NewFileStore(t.TempDir())
	sec := memSecrets{}
	cfg := func(accountID string) state.ServiceConfig {
		return state.ServiceConfig{
			Store: st, Secrets: sec, AccountID: accountID,
			DeviceID: "dev-tde-3", DeviceName: "GoVault", DeviceType: 2, HTTPClient: srv.Client(),
		}
	}
	first, err := state.NewService(cfg(""))
	if err != nil {
		t.Fatal(err)
	}
	ssoSignIn(t, first, srv)
	req, err := first.BeginDeviceApproval(context.Background())
	if err != nil {
		t.Fatalf("BeginDeviceApproval: %v", err)
	}
	if err := srv.ApproveAuthRequest(req.ID); err != nil {
		t.Fatalf("ApproveAuthRequest: %v", err)
	}
	if err := first.PollDeviceApproval(context.Background()); err != nil {
		t.Fatalf("PollDeviceApproval: %v", err)
	}
	// Someone holding the user's files swaps the kept key for one another
	// server issued.
	key := sec["device_key:"+fakeserver.UserID]
	sec["device_key:"+fakeserver.UserID] = strings.Replace(key, srv.URL(), "https://vault.example.com", 1)
	if sec["device_key:"+fakeserver.UserID] == key {
		t.Fatal("the fixture device key did not name its server")
	}

	next, err := state.NewService(cfg(fakeserver.UserID))
	if err != nil {
		t.Fatal(err)
	}
	ssoSignIn(t, next, srv)
	if next.Status() != state.StatusLocked {
		t.Fatalf("status = %v, want locked: a foreign device key must not unlock the vault", next.Status())
	}
	if opts, ok := next.DeviceApprovalOptions(); !ok || !opts.OtherDevice {
		t.Fatalf("DeviceApprovalOptions() = %+v, %v; want the approval options", opts, ok)
	}
}

// lockedSecrets is a secret store safe to read while another goroutine
// writes the device key.
type lockedSecrets struct {
	mu sync.Mutex
	m  map[string]string
}

func (s *lockedSecrets) Get(k string) (string, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.m[k]
	return v, ok, nil
}

func (s *lockedSecrets) Set(k, v string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m[k] = v
	return nil
}

func (s *lockedSecrets) Delete(k string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.m, k)
	return nil
}

func (s *lockedSecrets) has(k string) bool {
	_, ok, _ := s.Get(k)
	return ok
}

func waitForCondition(t *testing.T, timeout time.Duration, cond func() bool, msg string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal(msg)
}

// Unticking "Remember this device" approves the sign-in without trusting
// the device: nothing is registered or kept, and the next SSO sign-in asks
// another device again.
func TestTrustedDeviceApprovalNotRemembered(t *testing.T) {
	srv := newTrustedDeviceServer(t)
	st := store.NewFileStore(t.TempDir())
	sec := &lockedSecrets{m: map[string]string{}}
	cfg := func(accountID string) state.ServiceConfig {
		return state.ServiceConfig{
			Store: st, Secrets: sec, AccountID: accountID,
			DeviceID: "dev-tde-4", DeviceName: "GoVault", DeviceType: 2, HTTPClient: srv.Client(),
		}
	}
	first, err := state.NewService(cfg(""))
	if err != nil {
		t.Fatal(err)
	}
	ssoSignIn(t, first, srv)
	first.SetDeviceTrust(false)
	req, err := first.BeginDeviceApproval(context.Background())
	if err != nil {
		t.Fatalf("BeginDeviceApproval: %v", err)
	}
	if err := srv.ApproveAuthRequest(req.ID); err != nil {
		t.Fatalf("ApproveAuthRequest: %v", err)
	}
	if err := first.PollDeviceApproval(context.Background()); err != nil {
		t.Fatalf("PollDeviceApproval: %v", err)
	}
	if first.Status() != state.StatusUnlocked {
		t.Fatalf("status = %v, want unlocked", first.Status())
	}
	if srv.DeviceKeysRegistered("dev-tde-4") {
		t.Fatal("an unremembered approval registered the device's keys")
	}
	if sec.has("device_key:" + fakeserver.UserID) {
		t.Fatal("an unremembered approval kept a device key")
	}
	next, err := state.NewService(cfg(fakeserver.UserID))
	if err != nil {
		t.Fatal(err)
	}
	ssoSignIn(t, next, srv)
	if next.Status() != state.StatusLocked {
		t.Fatalf("status = %v, want locked: the device was not remembered", next.Status())
	}
	if opts, ok := next.DeviceApprovalOptions(); !ok || !opts.OtherDevice {
		t.Fatalf("DeviceApprovalOptions() = %+v, %v; want the approval options", opts, ok)
	}
}

// Unlocking a Trusted Device Encryption sign-in with the master password
// trusts the device too when "Remember this device" is on, so the next SSO
// sign-in unlocks without asking anyone.
func TestTrustedDevicePasswordUnlockRemembersDevice(t *testing.T) {
	srv := newTrustedDeviceServer(t)
	st := store.NewFileStore(t.TempDir())
	sec := &lockedSecrets{m: map[string]string{}}
	cfg := func(accountID string) state.ServiceConfig {
		return state.ServiceConfig{
			Store: st, Secrets: sec, AccountID: accountID,
			DeviceID: "dev-tde-5", DeviceName: "GoVault", DeviceType: 2, HTTPClient: srv.Client(),
		}
	}
	first, err := state.NewService(cfg(""))
	if err != nil {
		t.Fatal(err)
	}
	ssoSignIn(t, first, srv)
	if err := first.UnlockWithPassword(context.Background(), []byte(fakeserver.Password)); err != nil {
		t.Fatalf("UnlockWithPassword: %v", err)
	}
	waitForCondition(t, 5*time.Second, func() bool {
		return srv.DeviceKeysRegistered("dev-tde-5") && sec.has("device_key:"+fakeserver.UserID)
	}, "unlocking with the master password did not trust the device")

	next, err := state.NewService(cfg(fakeserver.UserID))
	if err != nil {
		t.Fatal(err)
	}
	ssoSignIn(t, next, srv)
	if next.Status() != state.StatusUnlocked {
		t.Fatalf("status after a trusted SSO sign-in = %v, want unlocked", next.Status())
	}
}

// A device that still holds a device key while the server has none for it
// reports the trust loss, and the sign-in falls back to the master password
// or another device.
func TestTrustedDeviceTrustLossReported(t *testing.T) {
	srv := newTrustedDeviceServer(t)
	st := store.NewFileStore(t.TempDir())
	sec := &lockedSecrets{m: map[string]string{}}
	cfg := func(accountID string) state.ServiceConfig {
		return state.ServiceConfig{
			Store: st, Secrets: sec, AccountID: accountID,
			DeviceID: "dev-tde-6", DeviceName: "GoVault", DeviceType: 2, HTTPClient: srv.Client(),
		}
	}
	first, err := state.NewService(cfg(""))
	if err != nil {
		t.Fatal(err)
	}
	ssoSignIn(t, first, srv)
	req, err := first.BeginDeviceApproval(context.Background())
	if err != nil {
		t.Fatalf("BeginDeviceApproval: %v", err)
	}
	if err := srv.ApproveAuthRequest(req.ID); err != nil {
		t.Fatalf("ApproveAuthRequest: %v", err)
	}
	if err := first.PollDeviceApproval(context.Background()); err != nil {
		t.Fatalf("PollDeviceApproval: %v", err)
	}
	if !srv.DeviceKeysRegistered("dev-tde-6") {
		t.Fatal("the approved device did not register its trusted-device keys")
	}
	// The server lost the device's keys while the device kept its own.
	srv.ForgetDeviceKeys("dev-tde-6")

	next, err := state.NewService(cfg(fakeserver.UserID))
	if err != nil {
		t.Fatal(err)
	}
	ssoSignIn(t, next, srv)
	if next.Status() != state.StatusLocked {
		t.Fatalf("status = %v, want locked", next.Status())
	}
	if n := srv.DeviceTrustLosses(); n != 1 {
		t.Fatalf("lost-trust reports = %d, want 1", n)
	}
	if opts, ok := next.DeviceApprovalOptions(); !ok || !opts.OtherDevice {
		t.Fatalf("DeviceApprovalOptions() = %+v, %v; want the approval options", opts, ok)
	}
}
