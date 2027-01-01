package profile

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/ch3n4y/govault/internal/vaultcore/api"
	"github.com/ch3n4y/govault/internal/vaultcore/crypto"
	"github.com/ch3n4y/govault/internal/vaultcore/store"
	"github.com/ch3n4y/govault/internal/vaultcore/uuid"
)

const desktopLinkFile = "desktop-link.json"

// DesktopSession is the unlocked session the desktop app hands to gv.
type DesktopSession struct {
	AccountID    string
	Email        string
	ServerURL    string
	Snapshot     store.Snapshot
	RefreshToken string
	AccessToken  string
	AccessExpiry time.Time
	UserKey      []byte
	Generation   uint64
}

// DesktopLink records that this profile follows the desktop app's session.
type DesktopLink struct {
	AccountID  string `json:"accountId"`
	Generation uint64 `json:"generation"`
}

// DesktopLinked reports whether the profile follows the desktop app, and
// the desktop generation it was last linked to.
func (p *Profile) DesktopLinked() (DesktopLink, bool) {
	var link DesktopLink
	err := p.shared(func() error { return readJSON(p.path(desktopLinkFile), &link) })
	if err != nil || link.AccountID == "" {
		return DesktopLink{}, false
	}
	return link, true
}

// SetDesktopGeneration updates the linked generation after the desktop
// app locked or logged out, so an old session stays unusable.
func (p *Profile) SetDesktopGeneration(generation uint64) error {
	return p.exclusive(func() error {
		var link DesktopLink
		if err := readJSON(p.path(desktopLinkFile), &link); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return err
		}
		link.Generation = generation
		return writeJSON(p.path(desktopLinkFile), &link)
	})
}

// ForgetDesktopLink removes the desktop link marker.
func (p *Profile) ForgetDesktopLink() error {
	return p.exclusive(func() error { return removeIfExists(p.path(desktopLinkFile)) })
}

// ImportDesktop makes this profile follow the desktop session: it saves the
// encrypted snapshot, credentials and a session key for the desktop user
// key. When keepSessionKey already opens the same profile account it is
// kept; otherwise a new session key is returned. The caller owns and must
// zero req.UserKey.
func (p *Profile) ImportDesktop(req DesktopSession, keepSessionKey string) (string, error) {
	if req.AccountID == "" {
		return "", errors.New("profile: desktop session has no account")
	}
	if req.Snapshot.AccountID != "" && req.Snapshot.AccountID != req.AccountID {
		return "", errors.New("profile: desktop snapshot belongs to another account")
	}
	userKey, err := crypto.SymmetricKeyFromBytes(req.UserKey)
	if err != nil {
		return "", err
	}
	defer userKey.Zero()

	base := api.FormatServerURL(req.ServerURL)
	if base == "" && strings.TrimSpace(req.ServerURL) != "" {
		if _, err := api.ResolveEndpoints(req.ServerURL); err != nil {
			return "", err
		}
		base = strings.TrimRight(strings.TrimSpace(req.ServerURL), "/")
	}
	endpoints, err := resolve(base, ServiceURLs{})
	if err != nil {
		return "", err
	}
	email := req.Email
	if email == "" {
		email = req.Snapshot.Email
	}
	if email == "" {
		return "", errors.New("profile: desktop session has no email")
	}

	var session string
	err = p.exclusive(func() error {
		ps, err := p.loadProfile()
		if err != nil {
			return err
		}
		existing, err := p.loadAccount()
		if err != nil && !errors.Is(err, ErrNotLoggedIn) {
			return err
		}
		if existing != nil && existing.gone() {
			if err := p.finishLogout(existing); err != nil {
				return err
			}
			ps, err = p.loadProfile()
			if err != nil {
				return err
			}
			existing = nil
		}
		reuse := existing != nil && existing.AccountID == req.AccountID && existing.Endpoints == endpoints
		if existing != nil && !reuse {
			existing.LoggingOut = true
			if err := writeJSON(p.path(accountFile), existing); err != nil {
				return err
			}
			ps.Generation++
			if err := p.saveProfile(ps); err != nil {
				return err
			}
			if err := p.finishLogout(existing); err != nil {
				return err
			}
			ps, err = p.loadProfile()
			if err != nil {
				return err
			}
			existing = nil
		}

		acct := existing
		pending := false
		if acct == nil {
			acct = &accountState{
				Version: formatVersion, AccountID: req.AccountID, Email: email, LoginID: uuid.New(),
				Grant: GrantDesktop, Endpoints: endpoints, Credentials: backendFile,
			}
			if p.opts.Keyring != nil {
				acct.Credentials = backendKeyring
			}
			pending = true
			pendingAcct := *acct
			pendingAcct.Pending = true
			if err := writeJSON(p.path(accountFile), &pendingAcct); err != nil {
				return err
			}
		} else {
			acct.Email = email
			acct.Endpoints = endpoints
			acct.Grant = GrantDesktop
		}
		committed := false
		defer func() {
			if !committed {
				if pending {
					_ = p.finishLogout(acct)
				} else if existing != nil {
					// The previous account was replaced above; leave the
					// marker and session unusable if this import failed.
					_ = removeIfExists(p.path(sessionFile))
				}
			}
		}()

		ps.Server = base
		ps.Overrides = ServiceURLs{}
		snap := req.Snapshot
		if snap.SchemaVersion == 0 {
			snap.SchemaVersion = store.CurrentSchemaVersion
		}
		snap.AccountID = req.AccountID
		if snap.ServerURL == "" {
			snap.ServerURL = strings.TrimRight(strings.TrimSpace(req.ServerURL), "/")
		}
		if snap.Email == "" {
			snap.Email = email
		}
		// The shared profile keeps the desktop snapshot as its cache, but a
		// CLI write or sync that the desktop has not synced yet is newer than
		// the desktop's copy. Never let an older desktop snapshot overwrite it.
		keepSnapshot := false
		if existing != nil {
			if cur, err := p.store.LoadSnapshot(req.AccountID); err == nil && !snapshotIsNewer(&snap, cur) {
				keepSnapshot = true
			}
		}
		if !keepSnapshot {
			if err := p.store.SaveSnapshot(&snap); err != nil {
				return err
			}
		}
		// Desktop-derived credentials never include the desktop's refresh
		// token: the desktop app alone renews that long-lived credential.
		creds := &credentials{
			Version: formatVersion, AccountID: acct.AccountID, LoginID: acct.LoginID,
			Endpoints: endpoints, Grant: GrantDesktop,
			AccessToken: req.AccessToken, AccessExpiry: req.AccessExpiry,
		}
		if err := p.withLock(credsLockFile, true, func() error {
			return p.saveCredentials(ps, acct, creds, userKey)
		}); err != nil {
			return err
		}

		if keepSessionKey != "" {
			if key, err := p.openSession(ps, acct, keepSessionKey); err == nil {
				key.Zero()
				session = keepSessionKey
			}
		}
		if session == "" {
			// Same desktop generation: add a session record without
			// advancing the generation, so concurrent CLI processes using
			// the shared profile keep their session keys valid.
			if session, err = p.newSession(ps, acct, ps.Generation, userKey); err != nil {
				return err
			}
		}
		if err := p.saveProfile(ps); err != nil {
			return err
		}
		if err := writeJSON(p.path(accountFile), acct); err != nil {
			return err
		}
		if err := writeJSON(p.path(desktopLinkFile), &DesktopLink{AccountID: acct.AccountID, Generation: req.Generation}); err != nil {
			return err
		}
		committed = true
		return nil
	})
	if err != nil {
		return "", err
	}
	if session == "" {
		return "", fmt.Errorf("profile: desktop import produced no session")
	}
	return session, nil
}

// snapshotIsNewer reports whether incoming carries newer data than current.
// Equal timestamps keep current, so a CLI write made after the last desktop
// sync is not undone by the desktop's older copy.
func snapshotIsNewer(incoming, current *store.Snapshot) bool {
	if current == nil {
		return true
	}
	if incoming.LastSyncAt.After(current.LastSyncAt) {
		return true
	}
	if incoming.LastSyncAt.Equal(current.LastSyncAt) && incoming.RevisionDate.After(current.RevisionDate) {
		return true
	}
	return false
}
