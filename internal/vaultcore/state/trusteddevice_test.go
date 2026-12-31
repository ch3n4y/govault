package state_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/txchen/govault/internal/fakeserver"
	"github.com/txchen/govault/internal/vaultcore/state"
	"github.com/txchen/govault/internal/vaultcore/store"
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
