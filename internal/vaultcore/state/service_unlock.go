package state

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"time"

	"github.com/ch3n4y/govault/internal/vaultcore/api"
	"github.com/ch3n4y/govault/internal/vaultcore/crypto"
	"github.com/ch3n4y/govault/internal/vaultcore/store"
)

func (s *Service) UnlockWithPassword(ctx context.Context, masterPassword []byte) error {
	gen := s.attemptFrom(ctx)
	snap, err := s.loadCurrentSnapshot()
	if err != nil {
		return err
	}

	userKey, err := snapshotUserKey(snap, masterPassword)
	if err != nil {
		return err
	}
	defer userKey.Zero()

	return s.unlockSnapshot(userKey, gen, snap)
}

func (s *Service) UnlockWithUserKey(ctx context.Context, userKey *crypto.SymmetricKey) error {
	return s.unlock(ctx, userKey, s.attemptFrom(ctx))
}

func (s *Service) unlock(_ context.Context, userKey *crypto.SymmetricKey, gen uint64) error {
	if userKey == nil {
		return crypto.ErrInvalidKeyLength
	}
	snap, err := s.loadCurrentSnapshot()
	if err != nil {
		return err
	}
	return s.unlockSnapshot(userKey, gen, snap)
}

func (s *Service) unlockSnapshot(userKey *crypto.SymmetricKey, gen uint64, snap *store.Snapshot) error {
	var syncResp api.SyncResponse
	if err := json.Unmarshal(snap.RawSyncJSON, &syncResp); err != nil {
		return err
	}

	ownedBytes := userKey.Bytes()
	ownedKey, err := crypto.SymmetricKeyFromBytes(ownedBytes[:])
	crypto.ZeroBytes(ownedBytes[:])
	if err != nil {
		return err
	}

	data, err := decryptSyncResponse(&syncResp, ownedKey)
	if err != nil {
		ownedKey.Zero()
		return err
	}

	// The vault decrypted, so it opens even when the saved sign-in cannot
	// be trusted or read; it is then local only.
	// A local-only session builds no API client, so a malformed server
	// address in the snapshot cannot keep a good vault shut.
	var credErr error
	if s.cfg.Tokens == nil {
		_, credErr = s.loadRefreshToken(snap.AccountID, snap.ServerURL)
	}
	localOnly := credErr != nil || snap.ServerURL == ""
	var client *api.Client
	if !localOnly {
		if client, err = s.newAPIClient(snap.ServerURL); err != nil {
			localOnly, client = true, nil
		}
	}
	// A token kept from an earlier run answers the first requests, so an
	// SSO sign-in, which cannot renew, still syncs after a restart. Read
	// before taking s.mu: keychain reads can be slow or interactive.
	var keptToken string
	if !localOnly && s.cfg.Tokens == nil {
		keptToken = s.loadAccessToken(snap.AccountID, snap.ServerURL)
	}

	s.mu.Lock()
	if s.sessionGen != gen || s.logoutCleanup != nil || s.status == StatusLoggedOut {
		s.mu.Unlock()
		ownedKey.Zero()
		data.zero()
		return ErrLocked
	}
	s.stopRealtimeLocked()
	s.startSessionLocked()
	tde := s.tde
	s.clearTDELocked()
	if s.userKey != nil {
		s.userKey.Zero()
	}
	s.accountID = snap.AccountID
	s.snapshot = snap
	s.apiClient = client
	s.localOnly = localOnly
	// Start where the sign-in left off: the token held in memory while the
	// vault was locked, or the one kept for the next run, answers the
	// first request without a renewal.
	if !localOnly && s.cfg.Tokens == nil {
		if s.accessToken = s.takeHeldAccessTokenLocked(snap.AccountID); s.accessToken == "" {
			s.accessToken = keptToken
		}
	}
	s.credsUnsaved = false
	s.userKey = ownedKey
	s.applyDataLocked(data)
	s.status = StatusUnlocked
	gen = s.sessionGen
	s.mu.Unlock()

	s.notifyStatus(StatusUnlocked, gen)
	s.notifyUpdated()
	// A Trusted Device Encryption sign-in that asked to remember this
	// device is trusted once it unlocked, unless the unlock was another
	// device's approval or trusted-device keys, which trust it themselves.
	if tde != nil && tde.remember && !tde.trustHandled {
		s.trustDeviceLater()
	}
	return nil
}

// SetAccountBiometric binds a delayed desktop credential change to its initiating session.
func (s *Service) SetAccountBiometric(id string, attempt uint64, enable bool) error {
	s.persistMu.Lock()
	defer s.persistMu.Unlock()
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.status != StatusUnlocked || s.sessionGen != attempt || id != s.accountID {
		return ErrLocked
	}
	if s.cfg.Secrets == nil {
		return ErrInvalidSecretStore
	}
	if !enable {
		return s.cfg.Secrets.Delete(userKeyPrefix + id)
	}
	raw := s.userKey.Bytes()
	defer clear(raw[:])
	if session, ok := s.cfg.Secrets.(store.SessionUserKeys); ok {
		session.SetUserKey(id, raw[:])
		return nil
	}
	return s.cfg.Secrets.Set(userKeyPrefix+id, base64.StdEncoding.EncodeToString(raw[:]))
}

func (s *Service) EnableBiometricUnlock(secrets store.SecretStore) error {
	s.persistMu.Lock()
	defer s.persistMu.Unlock()
	if secrets == nil {
		return ErrInvalidSecretStore
	}
	s.mu.RLock()
	if s.status != StatusUnlocked || s.userKey == nil {
		s.mu.RUnlock()
		return ErrLocked
	}
	accountID := s.accountID
	raw := s.userKey.Bytes()
	defer crypto.ZeroBytes(raw[:])

	if session, ok := secrets.(store.SessionUserKeys); ok {
		session.SetUserKey(accountID, raw[:])
		s.mu.RUnlock()
		return nil
	}
	s.mu.RUnlock()
	return secrets.Set(userKeyPrefix+accountID, base64.StdEncoding.EncodeToString(raw[:]))
}

// EnrollUserKey lets the platform verify a candidate outside the session lock.
// Only its short publication step runs under the original unlocked session.
func (s *Service) EnrollUserKey(id string, attempt uint64, enroll func([]byte, func(func() error) error) error) error {
	s.mu.RLock()
	if s.status != StatusUnlocked || s.accountID != id || s.sessionGen != attempt {
		s.mu.RUnlock()
		return ErrLocked
	}
	raw := s.userKey.Bytes()
	s.mu.RUnlock()
	defer clear(raw[:])
	return enroll(raw[:], func(publish func() error) error {
		s.persistMu.Lock()
		defer s.persistMu.Unlock()
		s.mu.RLock()
		defer s.mu.RUnlock()
		if s.status != StatusUnlocked || s.accountID != id || s.sessionGen != attempt {
			return ErrLocked
		}
		return publish()
	})
}

func (s *Service) DisableBiometricUnlock(secrets store.SecretStore) error {
	if secrets == nil {
		return ErrInvalidSecretStore
	}
	s.mu.RLock()
	accountID := s.accountID
	s.mu.RUnlock()
	if accountID == "" {
		return ErrLoggedOut
	}
	return secrets.Delete(userKeyPrefix + accountID)
}

func (s *Service) Lock() {
	s.mu.Lock()
	// The token stays with the signed-in account while it is locked, so
	// unlocking resumes the same session instead of renewing one.
	if s.status == StatusUnlocked && s.cfg.Tokens == nil {
		s.holdAccessTokenLocked(s.accountID, s.accessToken)
	}
	s.endSessionLocked()
	s.clearTDELocked()
	s.stopRealtimeLocked()
	if s.userKey != nil {
		s.userKey.Zero()
		s.userKey = nil
	}
	s.clearDataLocked()
	nextStatus := s.status
	if s.status == StatusUnlocked {
		if s.snapshot != nil || s.accountID != "" {
			s.status = StatusLocked
		} else {
			s.status = StatusLoggedOut
		}
		nextStatus = s.status
	}
	gen := s.sessionGen
	s.mu.Unlock()

	s.notifyStatus(nextStatus, gen)
}

// SwitchAccount installs only the requested saved snapshot. A failed switch never ends the active session.
func (s *Service) SwitchAccount(accountID string) (*SnapshotMeta, error) {
	s.persistMu.Lock()
	snap, err := s.cfg.Store.LoadSnapshot(accountID)
	if err == nil && (snap == nil || snap.AccountID != accountID || snap.SchemaVersion != store.CurrentSchemaVersion) {
		err = store.ErrInvalidSnapshot
	}
	if err != nil {
		s.persistMu.Unlock()
		return nil, err
	}
	s.mu.Lock()
	// A logout still deleting its account's keys clears the service when
	// it finishes, which would take the account switched to with it.
	if s.logoutCleanup != nil {
		s.mu.Unlock()
		s.persistMu.Unlock()
		return nil, ErrLocked
	}
	s.clearSessionEnrollmentLocked()
	wasUnlocked := s.status == StatusUnlocked
	s.endSessionLocked()
	s.clearTDELocked()
	s.stopRealtimeLocked()
	if s.userKey != nil {
		s.userKey.Zero()
		s.userKey = nil
	}
	s.clearDataLocked()
	s.accountID = accountID
	s.snapshot = snap
	s.apiClient = nil
	s.localOnly = false
	s.status = StatusLocked
	gen := s.sessionGen
	s.mu.Unlock()
	s.persistMu.Unlock()

	if wasUnlocked {
		s.notifyStatus(StatusLocked, gen)
	}
	kdf := snap.KDF
	return &SnapshotMeta{AccountID: accountID, Email: snap.Email, ServerURL: snap.ServerURL, KDF: &kdf, LastSyncAt: snap.LastSyncAt}, nil
}

type SnapshotMeta struct {
	AccountID, Email, ServerURL string
	KDF                         *crypto.KDFConfig
	LastSyncAt                  time.Time
}

func (s *Service) ClearSessionEnrollment() {
	s.persistMu.Lock()
	defer s.persistMu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.clearSessionEnrollmentLocked()
}

func (s *Service) clearSessionEnrollmentLocked() {
	if s.snapshot != nil {
		s.sessionRing.Delete(localUnlockServiceName, enrollmentSlot(s.snapshot))
	}
}
