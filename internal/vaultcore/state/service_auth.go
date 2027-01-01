package state

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/ch3n4y/govault/internal/vaultcore/api"
	"github.com/ch3n4y/govault/internal/vaultcore/crypto"
	"github.com/ch3n4y/govault/internal/vaultcore/store"
)

func (s *Service) Login(ctx context.Context, req LoginRequest) error {
	gen := s.attemptFrom(ctx)
	serverURL, email := req.ServerURL, req.Email
	// Sign In Again goes only to the server this account last signed in to,
	// as the secret store records it; nothing, prelogin included, is sent
	// anywhere else.
	if want := req.SameAccount; want != nil {
		if trusted := s.TrustedServerURL(want.ID); trusted != "" && serverOrigin(trusted) != serverOrigin(serverURL) {
			return ErrDifferentAccount
		}
	}
	client, kdfCfg, masterKey, pwHash, err := s.prepareLogin(ctx, req)
	if err != nil {
		return err
	}
	defer crypto.ZeroBytes(masterKey[:])

	rememberKey := twoFactorRememberKey(serverURL, email)
	var twoFactor *api.TwoFactorLogin
	usedRemembered := false
	if code := strings.TrimSpace(req.TwoFactorCode); code != "" {
		twoFactor = &api.TwoFactorLogin{Provider: req.TwoFactorProvider, Token: code, Remember: req.RememberDevice}
	} else if s.cfg.Secrets != nil {
		if remembered, ok, _ := s.cfg.Secrets.Get(rememberKey); ok && remembered != "" {
			twoFactor = &api.TwoFactorLogin{Provider: api.TwoFactorRemember, Token: remembered}
			usedRemembered = true
		}
	}

	tok, err := client.LoginPasswordWith(ctx, email, pwHash, api.PasswordLoginOptions{TwoFactor: twoFactor, NewDeviceOTP: req.NewDeviceOTP})
	if err != nil {
		if usedRemembered && errors.Is(err, api.ErrTwoFactorRequired) {
			_ = s.cfg.Secrets.Delete(rememberKey)
		}
		return err
	}

	userKey, err := crypto.DecryptUserKey(tok.Key, masterKey)
	if err != nil {
		return err
	}

	// The revision is read before the vault, so a change made in between
	// makes the snapshot look older, never newer, than it is.
	revDate, _ := client.RevisionDate(ctx, tok.AccessToken)
	syncResp, rawSync, err := client.Sync(ctx, tok.AccessToken)
	if err != nil {
		userKey.Zero()
		return err
	}

	data, err := decryptSyncResponse(syncResp, userKey)
	if err != nil {
		userKey.Zero()
		return err
	}
	committed := false
	defer func() {
		if !committed {
			data.zero()
		}
	}()

	accountID := syncResp.Profile.ID
	if accountID == "" {
		accountID = crypto.NormalizeEmail(email)
	}
	if want := req.SameAccount; want != nil && (want.ID != accountID || serverOrigin(want.ServerURL) != serverOrigin(serverURL)) {
		userKey.Zero()
		return ErrDifferentAccount
	}
	snap := &store.Snapshot{
		SchemaVersion: store.CurrentSchemaVersion,
		AccountID:     accountID,
		ServerURL:     strings.TrimRight(strings.TrimSpace(serverURL), "/"),
		Email:         crypto.NormalizeEmail(email),
		KDF:           kdfCfg,
		ProtectedKey:  tok.Key,
		RevisionDate:  revDate,
		LastSyncAt:    time.Now().UTC(),
		RawSyncJSON:   rawSync,
	}
	if err := s.waitForLogoutCleanup(ctx, gen); err != nil {
		userKey.Zero()
		return err
	}
	if err := s.saveLoginSnapshot(snap, gen); err != nil {
		userKey.Zero()
		return err
	}
	if s.cfg.Secrets != nil && tok.RefreshToken != "" {
		// secretMu orders this write with logout's deletion: a logout that
		// began first wins, and one that comes later deletes the token.
		s.secretMu.Lock()
		if s.attemptGen() != gen {
			s.secretMu.Unlock()
			userKey.Zero()
			return ErrLocked
		}
		err := s.saveRefreshToken(accountID, snap.ServerURL, tok.RefreshToken)
		if err == nil {
			err = s.saveSignInRecord(accountID, snap.ServerURL)
		}
		s.secretMu.Unlock()
		if err != nil {
			userKey.Zero()
			return err
		}
	}
	// Keep the token for the next run, so a sign-in that cannot renew
	// still syncs after a restart until it expires. Not keeping it is no
	// reason to refuse a sign-in that is otherwise complete.
	s.secretMu.Lock()
	if s.attemptGen() == gen {
		_ = s.saveAccessToken(accountID, snap.ServerURL, tok.AccessToken, accessExpiry(tok))
		if s.cfg.Secrets != nil && tok.TwoFactorToken != "" {
			_ = s.cfg.Secrets.Set(rememberKey, tok.TwoFactorToken)
		}
	}
	s.secretMu.Unlock()

	s.mu.Lock()
	if s.sessionGen != gen {
		s.mu.Unlock()
		userKey.Zero()
		return ErrLocked
	}
	s.stopRealtimeLocked()
	s.startSessionLocked()
	if s.userKey != nil {
		s.userKey.Zero()
	}
	s.accountID = accountID
	if s.cfg.Secrets != nil && tok.RefreshToken != "" {
		s.trustedServers.Store(accountID, snap.ServerURL)
	}
	s.snapshot = snap
	s.apiClient = client
	s.accessToken = tok.AccessToken
	s.releaseHeldAccessTokenLocked()
	s.clearTDELocked()
	s.localOnly = false
	s.credsUnsaved = false
	s.userKey = userKey
	s.applyDataLocked(data)
	committed = true
	s.status = StatusUnlocked
	gen = s.sessionGen
	s.mu.Unlock()

	s.notifyStatus(StatusUnlocked, gen)
	s.notifyUpdated()
	return nil
}

// LoginSSO exchanges an SSO authorization code and PKCE verifier for a
// signed-in session and saves the encrypted vault snapshot. Because SSO
// does not supply the master password, the vault enters StatusLocked so
// the caller can unlock it with UnlockWithPassword.
func (s *Service) LoginSSO(ctx context.Context, req SSOLoginRequest) error {
	gen := s.attemptFrom(ctx)
	serverURL := req.ServerURL
	if want := req.SameAccount; want != nil {
		if trusted := s.TrustedServerURL(want.ID); trusted != "" && serverOrigin(trusted) != serverOrigin(serverURL) {
			return ErrDifferentAccount
		}
	}
	client, err := s.newAPIClient(serverURL)
	if err != nil {
		return err
	}

	var twoFactor *api.TwoFactorLogin
	usedRemembered := false
	rememberKey := ""
	if code := strings.TrimSpace(req.TwoFactorCode); code != "" {
		twoFactor = &api.TwoFactorLogin{Provider: req.TwoFactorProvider, Token: code, Remember: req.RememberDevice}
	} else if s.cfg.Secrets != nil && strings.TrimSpace(req.Email) != "" {
		rememberKey = twoFactorRememberKey(serverURL, req.Email)
		if remembered, ok, _ := s.cfg.Secrets.Get(rememberKey); ok && remembered != "" {
			twoFactor = &api.TwoFactorLogin{Provider: api.TwoFactorRemember, Token: remembered}
			usedRemembered = true
		}
	}

	tok, err := client.LoginSSO(ctx, api.SSOLoginOptions{
		Code:         req.Code,
		CodeVerifier: req.CodeVerifier,
		RedirectURI:  req.RedirectURI,
		TwoFactor:    twoFactor,
	})
	if err != nil {
		if usedRemembered && rememberKey != "" && errors.Is(err, api.ErrTwoFactorRequired) {
			_ = s.cfg.Secrets.Delete(rememberKey)
		}
		return err
	}

	tde, err := checkSSODecryptionSupport(tok)
	if err != nil {
		return err
	}
	sub, err := api.TokenSubject(tok.AccessToken)
	if err != nil {
		return err
	}

	revDate, _ := client.RevisionDate(ctx, tok.AccessToken)
	syncResp, rawSync, err := client.Sync(ctx, tok.AccessToken)
	if err != nil {
		return err
	}

	if syncResp.Profile.ID != "" && syncResp.Profile.ID != sub {
		return ErrDifferentAccount
	}
	email := crypto.NormalizeEmail(syncResp.Profile.Email)
	if email == "" {
		email = crypto.NormalizeEmail(req.Email)
	}
	accountID := syncResp.Profile.ID
	if accountID == "" {
		accountID = sub
	}
	if accountID == "" {
		accountID = email
	}
	if want := req.SameAccount; want != nil && (want.ID != accountID || serverOrigin(want.ServerURL) != serverOrigin(serverURL)) {
		return ErrDifferentAccount
	}

	protectedKey := tok.MasterPasswordProtectedKey()
	if protectedKey == "" {
		protectedKey = syncResp.Profile.Key
	}
	if protectedKey == "" {
		return ErrSSOMasterPasswordRequired
	}

	kdfCfg := tok.MasterPasswordKDF()
	if kdfCfg.Iterations == 0 {
		kdfCfg = crypto.KDFConfig{Type: crypto.KDFType(syncResp.Profile.KDF), Iterations: uint32(syncResp.Profile.KDFIters)}
		if syncResp.Profile.KDFMemory != nil {
			kdfCfg.MemoryMB = uint32(*syncResp.Profile.KDFMemory)
		}
		if syncResp.Profile.KDFParallel != nil {
			kdfCfg.Parallelism = uint32(*syncResp.Profile.KDFParallel)
		}
	}

	snap := &store.Snapshot{
		SchemaVersion: store.CurrentSchemaVersion,
		AccountID:     accountID,
		ServerURL:     strings.TrimRight(strings.TrimSpace(serverURL), "/"),
		Email:         email,
		KDFSalt:       tok.MasterPasswordSalt(),
		KDF:           kdfCfg,
		ProtectedKey:  protectedKey,
		RevisionDate:  revDate,
		LastSyncAt:    time.Now().UTC(),
		RawSyncJSON:   rawSync,
	}

	// Serialize durable writes with persistMu and secretMu so revocation or
	// a failing secret store cannot leave a half-written account on disk.
	if err := s.waitForLogoutCleanup(ctx, gen); err != nil {
		return err
	}
	prevStatus, err := s.commitSSODurable(gen, client, accountID, serverURL, email, snap, tok)
	if err != nil {
		return err
	}

	// Trusted Device Encryption: the vault stays locked until the master
	// password or another of the user's devices unlocks it. A device that
	// was approved before unlocks itself with the keys the server sent.
	if tde != nil {
		hasMasterPassword := tok.UserDecryptionOptions != nil && tok.UserDecryptionOptions.HasMasterPassword
		s.mu.Lock()
		if s.sessionGen == gen+1 && s.status == StatusLocked {
			s.tde = &tdeSignIn{
				approvingDevice:     tde.HasLoginApprovingDevice,
				masterPassword:      hasMasterPassword,
				remember:            true,
				token:               tok.AccessToken,
				encryptedPrivateKey: tde.EncryptedPrivateKey,
				encryptedUserKey:    tde.EncryptedUserKey,
			}
		}
		s.mu.Unlock()
		if s.tdeUnlockWithDeviceKey(gen + 1) {
			return nil
		}
	}

	// Only notify if an unlocked session was actually left; on normal SSO
	// login (LoggedOut -> Locked) and ReSignIn (Locked -> Locked), the
	// caller drives the transition to the unlock screen without triggering
	// the production shell's "left unlocked" revocation handler.
	if prevStatus == StatusUnlocked {
		s.notifyStatus(StatusLocked, gen+1)
	}
	return nil
}

func (s *Service) commitSSODurable(gen uint64, client *api.Client, accountID, serverURL, email string, snap *store.Snapshot, tok *api.TokenResponse) (LockStatus, error) {
	s.persistMu.Lock()
	defer s.persistMu.Unlock()
	s.secretMu.Lock()
	defer s.secretMu.Unlock()

	if s.attemptGen() != gen {
		return StatusLoggedOut, ErrLocked
	}
	// Positively read existing durable state (or confirm not-found) before
	// writing anything, so rollback can never delete data it failed to read.
	prevSnap, err := s.previousSnapshot(snap)
	if err != nil {
		return StatusLoggedOut, err
	}
	hadPrevSnap := prevSnap != nil
	restoreSnap := func() error {
		if hadPrevSnap {
			return s.cfg.Store.SaveSnapshot(prevSnap)
		}
		return s.cfg.Store.DeleteSnapshot(accountID)
	}

	var prevRefresh, prevSignIn string
	var hadRefresh, hadSignIn bool
	if s.cfg.Secrets != nil && tok.RefreshToken != "" {
		var err error
		if prevRefresh, hadRefresh, err = s.cfg.Secrets.Get(refreshTokenKeyPrefix + accountID); err != nil {
			return StatusLoggedOut, err
		}
		if prevSignIn, hadSignIn, err = s.cfg.Secrets.Get(signInRecordPrefix + accountID); err != nil {
			return StatusLoggedOut, err
		}
	}
	restoreSecrets := func() error {
		if s.cfg.Secrets == nil || tok.RefreshToken == "" {
			return nil
		}
		var rErr, sErr error
		if hadRefresh {
			rErr = s.cfg.Secrets.Set(refreshTokenKeyPrefix+accountID, prevRefresh)
		} else {
			rErr = s.cfg.Secrets.Delete(refreshTokenKeyPrefix + accountID)
		}
		if hadSignIn {
			sErr = s.cfg.Secrets.Set(signInRecordPrefix+accountID, prevSignIn)
		} else {
			sErr = s.cfg.Secrets.Delete(signInRecordPrefix + accountID)
		}
		return errors.Join(rErr, sErr)
	}

	if hadPrevSnap && prevSnap.ProtectedKey != snap.ProtectedKey && s.cfg.Secrets != nil {
		if err := s.cfg.Secrets.Delete(userKeyPrefix + accountID); err != nil {
			return StatusLoggedOut, err
		}
	}
	if err := s.retainLocalUnlock(snap, prevSnap, gen); err != nil {
		return StatusLoggedOut, err
	}
	if err := s.cfg.Store.SaveSnapshot(snap); err != nil {
		return StatusLoggedOut, err
	}
	if s.cfg.Secrets != nil && tok.RefreshToken != "" {
		if err := s.saveRefreshToken(accountID, snap.ServerURL, tok.RefreshToken); err != nil {
			return StatusLoggedOut, errors.Join(err, restoreSnap())
		}
		if err := s.saveSignInRecord(accountID, snap.ServerURL); err != nil {
			return StatusLoggedOut, errors.Join(err, restoreSecrets(), restoreSnap())
		}
	}
	// Best effort, like the two-factor token below: the kept access token
	// is what lets the next run sync with this SSO sign-in, which cannot
	// renew, but failing to keep it is no reason to fail the sign-in.
	_ = s.saveAccessToken(accountID, snap.ServerURL, tok.AccessToken, accessExpiry(tok))

	s.mu.Lock()
	if s.sessionGen != gen {
		s.mu.Unlock()
		return StatusLoggedOut, errors.Join(ErrLocked, restoreSecrets(), restoreSnap())
	}
	prevStatus := s.status
	s.stopRealtimeLocked()
	s.endSessionLocked()
	s.clearTDELocked()
	if s.userKey != nil {
		s.userKey.Zero()
		s.userKey = nil
	}
	s.clearDataLocked()
	s.accountID = accountID
	if s.cfg.Secrets != nil && tok.RefreshToken != "" {
		s.trustedServers.Store(accountID, snap.ServerURL)
	}
	s.snapshot = snap
	s.apiClient = client
	// The sign-in's token outlives the locked status: unlocking is what
	// starts the session, and unblocking it must not cost a renewal an
	// SSO session may not be able to make.
	s.holdAccessTokenLocked(accountID, tok.AccessToken)
	s.localOnly = false
	s.credsUnsaved = false
	s.status = StatusLocked
	s.mu.Unlock()

	if s.cfg.Secrets != nil && tok.TwoFactorToken != "" && email != "" {
		_ = s.cfg.Secrets.Set(twoFactorRememberKey(serverURL, email), tok.TwoFactorToken)
	}
	return prevStatus, nil
}

// checkSSODecryptionSupport refuses sign-ins GoVault cannot unlock and
// returns the Trusted Device Encryption option when the server offered
// one: the vault then stays locked until the master password or another of
// the user's devices unlocks it.
func checkSSODecryptionSupport(tok *api.TokenResponse) (*api.TrustedDeviceOption, error) {
	if tok == nil {
		return nil, nil
	}
	if tok.ForcePasswordReset {
		return nil, ErrSSOForcePasswordReset
	}
	opt := tok.UserDecryptionOptions
	if opt == nil {
		return nil, nil
	}
	if opt.KeyConnectorOption != nil && !opt.HasMasterPassword {
		return nil, ErrSSOKeyConnectorUnsupported
	}
	tde := opt.TrustedDeviceOption
	if tde == nil {
		if opt.HasMasterPassword {
			return nil, nil
		}
		return nil, ErrSSOMasterPasswordRequired
	}
	// Trusted Device Encryption: another of the user's devices approves
	// this one, or the master password unlocks it here. Approval by an
	// organization admin (Bitwarden's account recovery) is not supported.
	if !opt.HasMasterPassword && !tde.HasLoginApprovingDevice {
		return nil, ErrSSOTrustedDeviceUnsupported
	}
	return tde, nil
}

func (s *Service) SendEmailTwoFactorCode(ctx context.Context, req LoginRequest) error {
	client, _, masterKey, pwHash, err := s.prepareLogin(ctx, req)
	if err != nil {
		return err
	}
	crypto.ZeroBytes(masterKey[:])
	return client.SendEmailTwoFactorLogin(ctx, req.Email, pwHash)
}

func (s *Service) SendEmailTwoFactorCodeSSO(ctx context.Context, serverURL, email, ssoSessionToken string) error {
	client, err := s.newAPIClient(serverURL)
	if err != nil {
		return err
	}
	return client.SendEmailTwoFactorLoginSSO(ctx, email, ssoSessionToken)
}

func (s *Service) ResendNewDeviceOTP(ctx context.Context, req LoginRequest) error {
	if want := req.SameAccount; want != nil {
		if trusted := s.TrustedServerURL(want.ID); trusted != "" && serverOrigin(trusted) != serverOrigin(req.ServerURL) {
			return ErrDifferentAccount
		}
	}
	client, _, masterKey, pwHash, err := s.prepareLogin(ctx, req)
	if err != nil {
		return err
	}
	crypto.ZeroBytes(masterKey[:])
	return client.ResendNewDeviceOTP(ctx, req.Email, pwHash)
}

func (s *Service) prepareLogin(ctx context.Context, req LoginRequest) (*api.Client, crypto.KDFConfig, [32]byte, string, error) {
	client, err := s.newAPIClient(req.ServerURL)
	if err != nil {
		return nil, crypto.KDFConfig{}, [32]byte{}, "", err
	}
	kdfCfg, err := client.Prelogin(ctx, req.Email)
	if err != nil {
		return nil, kdfCfg, [32]byte{}, "", err
	}
	masterKey, err := crypto.DeriveMasterKey(req.MasterPassword, req.Email, kdfCfg)
	if err != nil {
		return nil, kdfCfg, [32]byte{}, "", err
	}
	return client, kdfCfg, masterKey, crypto.HashMasterPasswordForServer(masterKey, req.MasterPassword), nil
}

func twoFactorRememberKey(serverURL, email string) string {
	return twoFactorRememberPrefix + strings.TrimRight(strings.TrimSpace(serverURL), "/") + "|" + crypto.NormalizeEmail(email)
}

// attemptGen is the session generation an unlock or login starts under.
// Lock, logout and a system sleep advance it, so an attempt still running
// then can never publish an unlocked vault afterwards.
func (s *Service) attemptGen() uint64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.sessionGen
}

// AuthAttempt names a sign-in or unlock about to start. Passed in its
// context (WithAuthAttempt), it lets the service refuse to publish an
// attempt that a sleep, lock or logout revoked before it finished.
func (s *Service) AuthAttempt() uint64 { return s.attemptGen() }

// RevokeAuthAttempts ends every sign-in and unlock in progress, for a
// sleep, lock, logout or Back to Unlock while the user sees no unlocked
// vault. One that already committed its session in the meantime, before
// the UI heard of it, is locked again: either way nothing it started
// stays open.
func (s *Service) RevokeAuthAttempts() {
	s.mu.Lock()
	if s.status == StatusUnlocked {
		s.mu.Unlock()
		s.Lock()
		return
	}
	s.endSessionLocked()
	s.mu.Unlock()
}

// Account is the account of the vault on this device: the one open, or
// else the one whose snapshot would be unlocked. Its server is left out:
// the snapshot is editable, so where to sign in comes only from
// TrustedServerURL.
func (s *Service) Account() Account {
	snap, err := s.loadCurrentSnapshot()
	if err != nil || snap == nil {
		return Account{}
	}
	return Account{ID: snap.AccountID, Email: snap.Email}
}

// LoadTrustedServer primes the UI cache on a startup worker, before the
// service is published. Only committed sign-ins update it afterwards.
func (s *Service) LoadTrustedServer(id string) error {
	url, err := s.signInServer(id)
	if err == nil {
		s.trustedServers.Store(id, url)
	}
	return err
}

// CachedTrustedServerURL never performs I/O. Authorization and token
// binding still consult the current sign-in record through TrustedServerURL.
func (s *Service) CachedTrustedServerURL(id string) string {
	value, _ := s.trustedServers.Load(id)
	url, _ := value.(string)
	return url
}

// TrustedServerURL is the server accountID last signed in to, from the
// record each sign-in keeps in the secret store, or "" when there is none
// (such as after an upgrade from a version that kept no record).
func (s *Service) TrustedServerURL(accountID string) string {
	url, _ := s.signInServer(accountID)
	return url
}

func (s *Service) signInServer(accountID string) (string, error) {
	if s.cfg.Secrets == nil || accountID == "" {
		return "", nil
	}
	raw, ok, err := s.cfg.Secrets.Get(signInRecordPrefix + accountID)
	if err != nil || !ok {
		return "", err
	}
	var rec signInRecord
	if json.Unmarshal([]byte(raw), &rec) != nil || rec.AccountID != accountID || serverOrigin(rec.ServerURL) == "" {
		return "", errors.New("invalid sign-in record")
	}
	return rec.ServerURL, nil
}

const signInRecordPrefix = "signin:"

// signInRecord is where an account signed in, kept apart from its refresh
// token so it survives token problems.
type signInRecord struct {
	ServerURL string `json:"server"`
	AccountID string `json:"account"`
}

func (s *Service) saveSignInRecord(accountID, serverURL string) error {
	raw, err := json.Marshal(signInRecord{ServerURL: serverURL, AccountID: accountID})
	if err != nil {
		return err
	}
	return s.cfg.Secrets.Set(signInRecordPrefix+accountID, string(raw))
}

type authAttemptKey struct{}

// WithAuthAttempt binds a sign-in or unlock to the attempt captured when
// the user started it.
func WithAuthAttempt(ctx context.Context, attempt uint64) context.Context {
	return context.WithValue(ctx, authAttemptKey{}, attempt)
}

func (s *Service) attemptFrom(ctx context.Context) uint64 {
	if a, ok := ctx.Value(authAttemptKey{}).(uint64); ok {
		return a
	}
	return s.attemptGen()
}

// LocalOnly reports an unlocked vault whose saved sign-in could not be
// validated, so it does not sync until the user signs in again.
func (s *Service) LocalOnly() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.status == StatusUnlocked && s.localOnly
}

// CredentialsNotSaved reports that the server issued a new sign-in this
// session that could not be saved, so after locking the user must sign in
// again. It stays set until a later save succeeds or the user signs in.
func (s *Service) CredentialsNotSaved() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.status == StatusUnlocked && s.credsUnsaved
}
