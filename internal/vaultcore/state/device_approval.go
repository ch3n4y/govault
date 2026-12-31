package state

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"strings"
	"time"

	"github.com/ch3n4y/govault/internal/vaultcore/api"
	"github.com/ch3n4y/govault/internal/vaultcore/crypto"
	"github.com/ch3n4y/govault/internal/vaultcore/gen"
)

const (
	// deviceApprovalLifetime bounds how long another device is waited for,
	// as Bitwarden's servers expire auth requests after 15 minutes.
	deviceApprovalLifetime = 15 * time.Minute
	// deviceApprovalCodeLength is the length of the access code Bitwarden's
	// clients generate for an auth request.
	deviceApprovalCodeLength = 25
	// deviceApprovalCodeAlphabet avoids characters that look alike.
	deviceApprovalCodeAlphabet = "abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
)

// DeviceApprovalOptions says how an SSO sign-in that left the vault locked
// can be unlocked without the master password typed here.
type DeviceApprovalOptions struct {
	// OtherDevice: another of the account's devices can approve this
	// sign-in (the server reported a login approving device).
	OtherDevice bool
	// MasterPassword: the account's master password also unlocks the vault.
	MasterPassword bool
}

// DeviceApprovalRequest is an approval asked of the account's other
// devices, while they have not answered.
type DeviceApprovalRequest struct {
	ID string
	// Phrase is the fingerprint phrase of the request's key, which the
	// approving device shows too: the user matches the two by it.
	Phrase string
}

var (
	ErrDeviceApprovalUnavailable = errors.New("state: this sign-in cannot be approved from another device")
	ErrDeviceApprovalPending     = errors.New("state: the other device has not answered yet")
	ErrDeviceApprovalDenied      = errors.New("state: the other device denied this sign-in")
	ErrDeviceApprovalExpired     = errors.New("state: the approval request expired; ask again")
)

// tdeSignIn is a Trusted Device Encryption sign-in whose vault is still
// locked: the master password unlocks it here, or another of the account's
// devices approves it.
type tdeSignIn struct {
	approvingDevice bool
	masterPassword  bool
	// remember asks the unlock to trust this device for later sign-ins, as
	// the approval screen's "Remember this device" says. It starts true.
	remember bool
	// trustHandled marks an unlock path that trusts the device itself:
	// another device's approval, or trusted-device keys that decrypted.
	trustHandled bool
	// token is the SSO access token. The vault is locked, so asking the
	// server about an approval request uses it directly instead of the
	// session's token.
	token string
	// encryptedPrivateKey and encryptedUserKey are the keys the server
	// holds for this device from an earlier approval; empty on a device
	// that was never trusted.
	encryptedPrivateKey string
	encryptedUserKey    string
	request             *tdeRequest
}

// tdeRequest is the approval request this device is waiting on.
type tdeRequest struct {
	id         string
	privateKey *rsa.PrivateKey
	phrase     string
	started    time.Time
}

// clearTDELocked ends the Trusted Device Encryption state of a locked
// sign-in. The caller holds s.mu.
func (s *Service) clearTDELocked() {
	tde := s.tde
	s.tde = nil
	if tde != nil && tde.request != nil {
		crypto.ZeroPrivateKey(tde.request.privateKey)
		tde.request = nil
	}
}

// DeviceApprovalOptions returns the choices for unlocking the locked vault
// without a master password typed on this device, and false when the vault
// was not signed in with Trusted Device Encryption.
func (s *Service) DeviceApprovalOptions() (DeviceApprovalOptions, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.status != StatusLocked || s.tde == nil {
		return DeviceApprovalOptions{}, false
	}
	return DeviceApprovalOptions{OtherDevice: s.tde.approvingDevice, MasterPassword: s.tde.masterPassword}, true
}

// tdeUnlockWithDeviceKey unlocks a locked SSO sign-in on a device that was
// approved before: the device key kept locally unwraps the device's private
// key, which decrypts the user key the server sent. It reports whether the
// vault is now unlocked.
func (s *Service) tdeUnlockWithDeviceKey(gen uint64) bool {
	s.mu.RLock()
	tde, snap, accountID := s.tde, s.snapshot, s.accountID
	s.mu.RUnlock()
	if tde == nil || snap == nil {
		return false
	}
	deviceKey, err := s.loadDeviceKey(accountID, snap.ServerURL)
	if err != nil || deviceKey == nil {
		return false
	}
	defer deviceKey.Zero()
	if tde.encryptedPrivateKey == "" || tde.encryptedUserKey == "" {
		// This device holds a device key but the server sent none of its
		// own. Tell the server, as Bitwarden's clients do, so it drops
		// whatever it still keeps, and let the master password or an
		// approval unlock the vault.
		s.reportDeviceTrustLoss(tde)
		return false
	}
	userKey, err := decryptUserKeyWithDeviceKey(deviceKey, tde.encryptedPrivateKey, tde.encryptedUserKey)
	if err != nil {
		// The kept device key no longer opens this vault (a master
		// password change does that). Forget it, as Bitwarden's clients
		// do, and let the master password or an approval unlock instead.
		_ = s.deleteDeviceKey(accountID)
		return false
	}
	defer userKey.Zero()
	s.mu.Lock()
	tde.trustHandled = true
	s.mu.Unlock()
	return s.unlockSnapshot(userKey, gen, snap) == nil
}

// reportDeviceTrustLoss tells the server that this device still holds a
// device key while the server has no keys for it, so the server forgets any
// it kept. Failure is not the user's problem: the unlock falls back to the
// master password or an approval either way.
func (s *Service) reportDeviceTrustLoss(tde *tdeSignIn) {
	s.mu.RLock()
	client := s.apiClient
	s.mu.RUnlock()
	if client == nil || tde.token == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = client.PostDeviceTrustLoss(ctx, tde.token, client.DeviceID())
}

// SetDeviceTrust says whether unlocking this Trusted Device Encryption
// sign-in should trust this device for later SSO sign-ins, as the approval
// screen's "Remember this device" choice. It applies while the vault is
// locked with such a sign-in.
func (s *Service) SetDeviceTrust(remember bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.tde != nil {
		s.tde.remember = remember
	}
}

// trustDeviceLater trusts this device in the background once an unlock that
// was not another device's approval completes, for a sign-in that asked to
// remember the device. A failure leaves the device untrusted, and the next
// SSO sign-in asks for an approval again.
func (s *Service) trustDeviceLater() {
	s.mu.RLock()
	var raw [64]byte
	if s.userKey != nil {
		raw = s.userKey.Bytes()
	}
	s.mu.RUnlock()
	key, err := crypto.SymmetricKeyFromBytes(raw[:])
	crypto.ZeroBytes(raw[:])
	if err != nil {
		return
	}
	go func() {
		defer key.Zero()
		_ = s.trustDevice(context.Background(), key)
	}()
}

// decryptUserKeyWithDeviceKey unwraps the device's private key with the
// device key and uses it to decrypt the user key the server sent.
func decryptUserKeyWithDeviceKey(deviceKey *crypto.SymmetricKey, encryptedPrivateKey, encryptedUserKey string) (*crypto.SymmetricKey, error) {
	encPriv, err := crypto.ParseEncString(encryptedPrivateKey)
	if err != nil {
		return nil, err
	}
	privateDER, err := crypto.DecryptBytes(encPriv, deviceKey)
	if err != nil {
		return nil, err
	}
	defer crypto.ZeroBytes(privateDER)
	priv, err := crypto.RSAPrivateKeyFromPKCS8(privateDER)
	if err != nil {
		return nil, err
	}
	defer crypto.ZeroPrivateKey(priv)
	encUserKey, err := crypto.ParseEncString(encryptedUserKey)
	if err != nil {
		return nil, err
	}
	raw, err := crypto.DecryptRSA(encUserKey, priv)
	if err != nil {
		return nil, err
	}
	defer crypto.ZeroBytes(raw)
	return crypto.SymmetricKeyFromBytes(raw)
}

// BeginDeviceApproval asks the account's other devices to approve this
// sign-in. The request stays until the other device answers, the user
// cancels, or it expires; asking again while it is unanswered returns the
// same request and phrase.
func (s *Service) BeginDeviceApproval(ctx context.Context) (*DeviceApprovalRequest, error) {
	s.mu.RLock()
	tde, client, snap, locked := s.tde, s.apiClient, s.snapshot, s.status == StatusLocked
	var pending *tdeRequest
	if tde != nil {
		pending = tde.request
	}
	s.mu.RUnlock()
	if !locked || tde == nil || client == nil || snap == nil || !tde.approvingDevice {
		return nil, ErrDeviceApprovalUnavailable
	}
	if pending != nil && time.Since(pending.started) < deviceApprovalLifetime {
		return &DeviceApprovalRequest{ID: pending.id, Phrase: pending.phrase}, nil
	}
	priv, privateDER, publicDER, err := crypto.NewRSAKeyPair()
	if err != nil {
		return nil, err
	}
	defer crypto.ZeroBytes(privateDER)
	phrase, err := gen.FingerprintPhrase(strings.ToLower(snap.Email), publicDER)
	if err != nil {
		crypto.ZeroPrivateKey(priv)
		return nil, err
	}
	code, err := randomAccessCode()
	if err != nil {
		crypto.ZeroPrivateKey(priv)
		return nil, err
	}
	resp, err := client.CreateAuthRequest(ctx, api.AuthRequest{
		Email:            snap.Email,
		DeviceIdentifier: client.DeviceID(),
		PublicKey:        base64.StdEncoding.EncodeToString(publicDER),
		Type:             api.AuthRequestAuthenticateAndUnlock,
		AccessCode:       code,
	})
	if err != nil {
		crypto.ZeroPrivateKey(priv)
		return nil, err
	}
	req := &tdeRequest{id: resp.ID, privateKey: priv, phrase: strings.Join(phrase, "-"), started: time.Now()}
	s.mu.Lock()
	if s.tde != tde || s.status != StatusLocked {
		s.mu.Unlock()
		crypto.ZeroPrivateKey(priv)
		return nil, ErrLocked
	}
	tde.request = req
	s.mu.Unlock()
	return &DeviceApprovalRequest{ID: req.id, Phrase: req.phrase}, nil
}

// PollDeviceApproval checks once whether the other device answered the
// approval request. It unlocks the vault and returns nil when it did,
// ErrDeviceApprovalPending while the request is unanswered, and
// ErrDeviceApprovalDenied or ErrDeviceApprovalExpired when the request can
// no longer be approved. A network failure while the user is at the other
// device leaves the request pending.
func (s *Service) PollDeviceApproval(ctx context.Context) error {
	s.mu.RLock()
	tde, client, snap, gen, locked := s.tde, s.apiClient, s.snapshot, s.sessionGen, s.status == StatusLocked
	var req *tdeRequest
	if tde != nil {
		req = tde.request
	}
	s.mu.RUnlock()
	if !locked || tde == nil || client == nil || snap == nil || req == nil {
		return ErrDeviceApprovalUnavailable
	}
	if time.Since(req.started) >= deviceApprovalLifetime {
		s.dropDeviceApprovalRequest(tde, req)
		return ErrDeviceApprovalExpired
	}
	resp, err := client.AuthRequest(ctx, tde.token, req.id)
	if err != nil {
		if errors.Is(err, api.ErrUnauthorized) {
			s.dropDeviceApprovalRequest(tde, req)
			return err
		}
		if authRequestGone(err) {
			s.dropDeviceApprovalRequest(tde, req)
			return ErrDeviceApprovalDenied
		}
		return ErrDeviceApprovalPending
	}
	if resp.Denied() {
		s.dropDeviceApprovalRequest(tde, req)
		return ErrDeviceApprovalDenied
	}
	if !resp.Approved() {
		return ErrDeviceApprovalPending
	}
	enc, err := crypto.ParseEncString(resp.Key)
	if err != nil {
		return err
	}
	raw, err := crypto.DecryptRSA(enc, req.privateKey)
	if err != nil {
		return err
	}
	userKey, err := crypto.SymmetricKeyFromBytes(raw)
	crypto.ZeroBytes(raw)
	if err != nil {
		return err
	}
	defer userKey.Zero()
	// Approving from another device trusts this one itself.
	s.mu.Lock()
	tde.trustHandled = true
	remember := tde.remember
	s.mu.Unlock()
	if err := s.unlockSnapshot(userKey, gen, snap); err != nil {
		return err
	}
	// The approval is spent and the request cannot be used again. Keep
	// this device trusted so the next SSO sign-in needs no other device,
	// unless the user unticked "Remember this device".
	if remember {
		_ = s.trustDevice(ctx, userKey)
	}
	return nil
}

// CancelDeviceApproval stops waiting for the other device: the request is
// forgotten with the key pair it was made with. The server keeps the
// request until it expires.
func (s *Service) CancelDeviceApproval() {
	s.mu.Lock()
	tde := s.tde
	var req *tdeRequest
	if tde != nil {
		req, tde.request = tde.request, nil
	}
	s.mu.Unlock()
	if req != nil {
		crypto.ZeroPrivateKey(req.privateKey)
	}
}

// dropDeviceApprovalRequest forgets req when it is still the pending one.
func (s *Service) dropDeviceApprovalRequest(tde *tdeSignIn, req *tdeRequest) {
	s.mu.Lock()
	if s.tde == tde && tde.request == req {
		tde.request = nil
	}
	s.mu.Unlock()
	crypto.ZeroPrivateKey(req.privateKey)
}

// trustDevice makes this device trusted, as Bitwarden's clients do after an
// approval: the user key is encrypted to a fresh device key pair, the
// device's keys are registered with the server, and the device key is kept
// in the credential store. The next SSO sign-in then unlocks with the keys
// the server returns instead of asking another device or the master
// password.
func (s *Service) trustDevice(ctx context.Context, userKey *crypto.SymmetricKey) error {
	o, err := s.beginOp(ctx)
	if err != nil {
		return err
	}
	defer o.end()
	deviceKey, err := crypto.GenerateSymmetricKey()
	if err != nil {
		return err
	}
	defer deviceKey.Zero()
	priv, privateDER, publicDER, err := crypto.NewRSAKeyPair()
	if err != nil {
		return err
	}
	defer crypto.ZeroPrivateKey(priv)
	defer crypto.ZeroBytes(privateDER)
	pub, err := crypto.RSAPublicKeyFromSPKI(publicDER)
	if err != nil {
		return err
	}
	userBytes := userKey.Bytes()
	defer crypto.ZeroBytes(userBytes[:])
	encUserKey, err := crypto.EncryptRSA(userBytes[:], pub, crypto.EncRsa2048OaepSha1B64)
	if err != nil {
		return err
	}
	encPublicKey, err := crypto.EncryptBytes(publicDER, userKey)
	if err != nil {
		return err
	}
	encPrivateKey, err := crypto.EncryptBytes(privateDER, deviceKey)
	if err != nil {
		return err
	}
	keys := api.DeviceKeys{
		EncryptedUserKey:    encUserKey.String(),
		EncryptedPublicKey:  encPublicKey.String(),
		EncryptedPrivateKey: encPrivateKey.String(),
	}
	if _, err := withAuth(o, func(ctx context.Context, token string) (struct{}, error) {
		return struct{}{}, o.client.PutDeviceKeys(ctx, token, o.client.DeviceID(), keys)
	}); err != nil {
		return err
	}
	return s.saveDeviceKey(o.accountID, o.snap.ServerURL, deviceKey)
}

// authRequestGone reports a server answer that says the approval request no
// longer exists: Bitwarden answers 404, Vaultwarden's err! a 400 that names
// the missing request.
func authRequestGone(err error) bool {
	if errors.Is(err, api.ErrNotFound) {
		return true
	}
	var apiErr *api.APIError
	if !errors.As(err, &apiErr) {
		return false
	}
	switch apiErr.StatusCode {
	case http.StatusNotFound:
		return true
	case http.StatusBadRequest:
		msg := strings.ToLower(apiErr.Message)
		return strings.Contains(msg, "doesn't exist") || strings.Contains(msg, "not found")
	}
	return false
}

// randomAccessCode is the secret that identifies an auth request to the
// server.
func randomAccessCode() (string, error) {
	out := make([]byte, deviceApprovalCodeLength)
	max := big.NewInt(int64(len(deviceApprovalCodeAlphabet)))
	for i := range out {
		n, err := rand.Int(rand.Reader, max)
		if err != nil {
			return "", err
		}
		out[i] = deviceApprovalCodeAlphabet[n.Int64()]
	}
	return string(out), nil
}

// boundDeviceKey is a trusted-device key kept across runs, bound to the
// identity service that issued this device's keys.
type boundDeviceKey struct {
	Version int    `json:"v"`
	Origin  string `json:"origin"`
	Key     string `json:"key"`
}

// saveDeviceKey keeps key for accountID, bound to the identity service
// serverURL resolves to.
func (s *Service) saveDeviceKey(accountID, serverURL string, key *crypto.SymmetricKey) error {
	if s.cfg.Secrets == nil || accountID == "" || key == nil {
		return nil
	}
	origin := identityOrigin(serverURL)
	if origin == "" {
		return ErrServerMismatch
	}
	raw := key.Bytes()
	defer crypto.ZeroBytes(raw[:])
	data, err := json.Marshal(boundDeviceKey{Version: 1, Origin: origin, Key: base64.StdEncoding.EncodeToString(raw[:])})
	if err != nil {
		return err
	}
	return s.cfg.Secrets.Set(deviceKeyPrefix+accountID, string(data))
}

// loadDeviceKey returns the device key kept for accountID when it was
// issued by serverURL's identity service. Anything else is no key: the
// device is simply not trusted yet.
func (s *Service) loadDeviceKey(accountID, serverURL string) (*crypto.SymmetricKey, error) {
	if s.cfg.Secrets == nil || accountID == "" {
		return nil, nil
	}
	raw, ok, err := s.cfg.Secrets.Get(deviceKeyPrefix + accountID)
	if err != nil || !ok || raw == "" {
		return nil, err
	}
	var bound boundDeviceKey
	if json.Unmarshal([]byte(raw), &bound) != nil || bound.Version != 1 || bound.Key == "" {
		return nil, nil
	}
	if want := identityOrigin(serverURL); want == "" || bound.Origin != want {
		return nil, nil
	}
	keyBytes, err := base64.StdEncoding.DecodeString(bound.Key)
	if err != nil {
		return nil, nil
	}
	defer crypto.ZeroBytes(keyBytes)
	return crypto.SymmetricKeyFromBytes(keyBytes)
}

// deleteDeviceKey forgets the device key kept for accountID.
func (s *Service) deleteDeviceKey(accountID string) error {
	if s.cfg.Secrets == nil || accountID == "" {
		return nil
	}
	return s.cfg.Secrets.Delete(deviceKeyPrefix + accountID)
}
