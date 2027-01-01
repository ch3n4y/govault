package state

import (
	"encoding/json"
	"time"

	"github.com/ch3n4y/govault/internal/vaultcore/store"
)

// CLISession is the unlocked desktop session handed to gv. UserKey is raw
// and must be zeroed by the caller after use.
type CLISession struct {
	Snapshot     store.Snapshot
	RefreshToken string
	AccessToken  string
	AccessExpiry time.Time
	UserKey      []byte
}

// ExportCLISession returns a copy of the unlocked vault's session for gv.
// It refuses while the vault is locked or signed out.
func (s *Service) ExportCLISession() (*CLISession, error) {
	s.mu.RLock()
	if s.status != StatusUnlocked || s.snapshot == nil || s.userKey == nil {
		s.mu.RUnlock()
		if s.status == StatusLocked {
			return nil, ErrLocked
		}
		return nil, ErrLoggedOut
	}
	snap := *s.snapshot
	raw := s.userKey.Bytes()
	userKey := append([]byte(nil), raw[:]...)
	clear(raw[:])
	accountID := s.accountID
	s.mu.RUnlock()

	out := &CLISession{Snapshot: snap, UserKey: userKey}
	if refresh, err := s.loadRefreshToken(accountID, snap.ServerURL); err == nil {
		out.RefreshToken = refresh
	}
	out.AccessToken, out.AccessExpiry = s.exportedAccessToken(accountID, snap.ServerURL)
	return out, nil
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
