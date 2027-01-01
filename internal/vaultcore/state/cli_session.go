package state

import (
	"context"
	"encoding/json"
	"time"

	"github.com/ch3n4y/govault/internal/vaultcore/api"
	"github.com/ch3n4y/govault/internal/vaultcore/store"
)

// CLISession is the unlocked desktop session handed to gv. UserKey is raw
// and must be zeroed by the caller after use. It never carries the desktop's
// long-lived refresh token: the desktop app alone renews that credential.
type CLISession struct {
	Snapshot     store.Snapshot
	AccessToken  string
	AccessExpiry time.Time
	UserKey      []byte
}

// ExportCLISession returns a copy of the unlocked vault's session for gv.
// It refuses while the vault is locked or signed out. State and the session
// generation are captured under the lock, slow credential reads happen
// outside it, and the capture is confirmed before returning; any mismatch or
// error zeroes the copied user key.
func (s *Service) ExportCLISession() (*CLISession, error) {
	s.mu.RLock()
	if s.status != StatusUnlocked || s.snapshot == nil || s.userKey == nil {
		st := s.status
		s.mu.RUnlock()
		if st == StatusLocked {
			return nil, ErrLocked
		}
		return nil, ErrLoggedOut
	}
	snap := *s.snapshot
	raw := s.userKey.Bytes()
	userKey := append([]byte(nil), raw[:]...)
	clear(raw[:])
	accountID := s.accountID
	gen := s.sessionGen
	seq := s.snapSeq
	memToken := s.accessToken
	s.mu.RUnlock()

	ok := false
	defer func() {
		if !ok {
			clear(userKey)
		}
	}()
	out := &CLISession{Snapshot: snap, UserKey: userKey}
	if memToken != "" {
		out.AccessToken, out.AccessExpiry = memToken, time.Now().Add(time.Minute)
	} else {
		out.AccessToken, out.AccessExpiry = s.exportedAccessToken(accountID, snap.ServerURL)
	}

	s.mu.RLock()
	still := s.status == StatusUnlocked && s.sessionGen == gen && s.accountID == accountID &&
		s.snapSeq == seq && s.snapshot != nil && s.snapshot.AccountID == snap.AccountID
	s.mu.RUnlock()
	if !still {
		return nil, ErrLocked
	}
	ok = true
	return out, nil
}

// ExportAccessToken returns a currently valid access token for the unlocked
// desktop session, refreshing it through the desktop's own token management
// when stale was rejected or no token is held. gv uses this instead of ever
// keeping or rotating the desktop's refresh token.
func (s *Service) ExportAccessToken(ctx context.Context, stale string) (string, time.Time, error) {
	o, err := s.beginOp(ctx)
	if err != nil {
		return "", time.Time{}, err
	}
	defer o.end()
	tok, err := o.accessToken()
	if err == nil && tok == stale {
		tok, err = o.refreshAfter(ctx, stale)
	}
	if err != nil {
		return "", time.Time{}, err
	}
	return tok, time.Now().Add(time.Minute), nil
}

// ApplySharedSnapshot installs a snapshot committed by gv in the shared
// profile, unless the desktop already has a newer one. It re-encrypts the
// in-memory vault with the current user key, so the desktop immediately
// shows CLI writes and syncs without waiting for its own network sync.
func (s *Service) ApplySharedSnapshot(snap *store.Snapshot) error {
	if snap == nil {
		return store.ErrInvalidSnapshot
	}
	s.persistMu.Lock()
	defer s.persistMu.Unlock()
	s.mu.RLock()
	if s.status != StatusUnlocked || s.userKey == nil {
		s.mu.RUnlock()
		return ErrLocked
	}
	gen := s.sessionGen
	accountID := s.accountID
	cur := s.snapshot
	if snap.AccountID != accountID {
		s.mu.RUnlock()
		return ErrDifferentAccount
	}
	if cur != nil && !sharedSnapshotNewer(snap, cur) {
		s.mu.RUnlock()
		return nil
	}
	userKey := s.userKey.Clone()
	s.mu.RUnlock()
	if userKey == nil {
		return ErrLocked
	}
	defer userKey.Zero()

	var resp api.SyncResponse
	if err := json.Unmarshal(snap.RawSyncJSON, &resp); err != nil {
		return err
	}
	data, err := decryptSyncResponse(&resp, userKey)
	if err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			data.zero()
		}
	}()
	updated := *snap
	if updated.SchemaVersion == 0 {
		updated.SchemaVersion = store.CurrentSchemaVersion
	}
	if cur != nil {
		// The desktop owns its local-unlock enrollment; a snapshot edited by
		// gv must not roll it back.
		updated.LocalUnlock = cur.LocalUnlock
	}
	if err := s.cfg.Store.SaveSnapshot(&updated); err != nil {
		return err
	}
	s.mu.Lock()
	if s.sessionGen != gen || s.status != StatusUnlocked || s.accountID != accountID {
		s.mu.Unlock()
		return ErrLocked
	}
	s.snapshot = &updated
	s.snapSeq++
	s.applyDataLocked(data)
	committed = true
	s.mu.Unlock()
	s.notifyUpdated()
	return nil
}

func sharedSnapshotNewer(incoming, current *store.Snapshot) bool {
	if current == nil {
		return true
	}
	if incoming.LastSyncAt.After(current.LastSyncAt) {
		return true
	}
	if incoming.LastSyncAt.Equal(current.LastSyncAt) && incoming.RevisionDate.After(current.RevisionDate) {
		return true
	}
	// A CLI edit changes the encrypted snapshot without changing its sync
	// timestamp or server revision. Accept it when the snapshot bytes differ
	// and the desktop has not moved to a strictly newer sync.
	if incoming.LastSyncAt.Equal(current.LastSyncAt) && incoming.RevisionDate.Equal(current.RevisionDate) &&
		string(incoming.RawSyncJSON) != string(current.RawSyncJSON) {
		return true
	}
	return false
}

// exportedAccessToken reads the kept access token and its expiry, if it is
// still valid for this server.
func (s *Service) exportedAccessToken(accountID, serverURL string) (string, time.Time) {
	if s.cfg.Secrets == nil || accountID == "" {
		return "", time.Time{}
	}
	raw, ok, err := s.cfg.Secrets.Get(accessTokenKeyPrefix + accountID)
	if err != nil || !ok || raw == "" {
		return "", time.Time{}
	}
	var bound boundAccessToken
	if json.Unmarshal([]byte(raw), &bound) != nil || bound.Version != 1 || bound.Token == "" {
		return "", time.Time{}
	}
	if want := identityOrigin(serverURL); want == "" || bound.Origin != want {
		return "", time.Time{}
	}
	if !time.Now().Add(accessTokenRenewMargin).Before(bound.Expiry) {
		return "", time.Time{}
	}
	return bound.Token, bound.Expiry
}
