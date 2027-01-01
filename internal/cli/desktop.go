package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ch3n4y/govault/internal/vaultcore/desktopbridge"
	"github.com/ch3n4y/govault/internal/vaultcore/profile"
)

const sharedProfileDirName = "desktop"

// desktopInfo is the desktop app's state as gv can see it. active means
// desktop integration is configured and on; reachable means the app is
// answering on its socket right now.
type desktopInfo struct {
	status    desktopbridge.Status
	active    bool
	reachable bool
}

func (a *app) desktopIntegrationEnabled() bool {
	switch strings.ToLower(strings.TrimSpace(a.getenv("GOVAULT_CLI_INTEGRATION"))) {
	case "0", "false", "off", "no":
		return false
	}
	return true
}

func (a *app) desktopConnection() (*desktopbridge.Client, string, error) {
	a.desktopOnce.Do(func() {
		if !a.desktopIntegrationEnabled() {
			a.desktopErr = desktopbridge.ErrDisabled
			return
		}
		dir, err := desktopbridge.DefaultDataDir(a.env.GOOS, a.getenv)
		if err != nil {
			a.desktopErr = err
			return
		}
		a.desktopDataDir = dir
		if a.env.DesktopClient != nil {
			c := *a.env.DesktopClient
			if c.Path == "" {
				c.Path = desktopbridge.SocketPath(dir)
			}
			a.desktopClient = &c
			return
		}
		a.desktopClient = &desktopbridge.Client{Path: desktopbridge.SocketPath(dir)}
	})
	return a.desktopClient, a.desktopDataDir, a.desktopErr
}

func (a *app) desktopStatus() (desktopbridge.Status, error) {
	client, dir, err := a.desktopConnection()
	if err != nil {
		return desktopbridge.Status{}, err
	}
	st, err := client.Status()
	if err == nil {
		if !st.Enabled {
			return st, desktopbridge.ErrDisabled
		}
		return st, nil
	}
	if errors.Is(err, desktopbridge.ErrDisabled) {
		return st, desktopbridge.ErrDisabled
	}
	if !errors.Is(err, desktopbridge.ErrUnavailable) {
		return desktopbridge.Status{}, err
	}
	st, ferr := desktopbridge.ReadStatus(desktopbridge.StatusPath(dir))
	if ferr != nil {
		return desktopbridge.Status{}, desktopbridge.ErrUnavailable
	}
	if !st.Enabled {
		return st, desktopbridge.ErrDisabled
	}
	return st, desktopbridge.ErrUnavailable
}

// desktopInfoFor reads the desktop state without launching the app unless
// launch is true. If the app is not running, the state file it left behind
// says whether integration is on and what state the vault was left in.
func (a *app) desktopInfoFor(launch bool) desktopInfo {
	client, _, err := a.desktopConnection()
	if err != nil {
		return desktopInfo{}
	}
	st, err := client.Status()
	if err == nil && st.Enabled {
		return desktopInfo{status: st, active: true, reachable: true}
	}
	if errors.Is(err, desktopbridge.ErrDisabled) || (err == nil && !st.Enabled) {
		return desktopInfo{}
	}
	if err != nil && !errors.Is(err, desktopbridge.ErrUnavailable) {
		// The socket exists but belongs to a process gv does not trust;
		// fall back to gv's own sign-in rather than reading stale state.
		return desktopInfo{}
	}
	if launch && errors.Is(err, desktopbridge.ErrUnavailable) {
		if a.tryLaunchDesktop() {
			if st2, err2 := a.waitDesktop(client, 5*time.Second); err2 == nil && st2.Enabled {
				return desktopInfo{status: st2, active: true, reachable: true}
			}
		}
	}
	if st, ferr := a.desktopStatusFile(); ferr == nil && st.Enabled {
		return desktopInfo{status: st, active: true}
	}
	return desktopInfo{}
}

func (a *app) desktopStatusFile() (desktopbridge.Status, error) {
	_, dir, err := a.desktopConnection()
	if err != nil {
		return desktopbridge.Status{}, err
	}
	return desktopbridge.ReadStatus(desktopbridge.StatusPath(dir))
}

func (a *app) tryLaunchDesktop() bool {
	if a.launchTried {
		return false
	}
	a.launchTried = true
	if a.env.LaunchDesktop == nil {
		return false
	}
	return a.env.LaunchDesktop() == nil
}

func (a *app) waitDesktop(client *desktopbridge.Client, timeout time.Duration) (desktopbridge.Status, error) {
	deadline := time.Now().Add(timeout)
	for {
		st, err := client.Status()
		if err == nil {
			return st, nil
		}
		if errors.Is(err, desktopbridge.ErrDisabled) {
			return st, err
		}
		if time.Now().After(deadline) {
			return desktopbridge.Status{}, err
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// desktopSession asks the app for its unlocked session. unlock asks the app
// to show its unlock or sign-in window and waits for the user.
func (a *app) desktopSession(unlock bool) (*desktopbridge.Session, desktopbridge.Status, error) {
	client, _, err := a.desktopConnection()
	if err != nil {
		return nil, desktopbridge.Status{}, err
	}
	timeout := 10 * time.Second
	if unlock {
		timeout = 5*time.Minute + 30*time.Second
	}
	req := desktopbridge.Request{Op: "session", Unlock: unlock}
	resp, err := client.Do(req, timeout)
	if errors.Is(err, desktopbridge.ErrUnavailable) && unlock && !a.launchTried {
		if a.tryLaunchDesktop() {
			if _, werr := a.waitDesktop(client, 5*time.Second); werr == nil {
				resp, err = client.Do(req, timeout)
			}
		}
	}
	if err != nil {
		return nil, resp.Status, err
	}
	if resp.Session == nil {
		return nil, resp.Status, desktopbridge.ErrUnavailable
	}
	return resp.Session, resp.Status, nil
}

// desktopControlTimeout exceeds the bridge's own wait for a desktop lock or
// logout, which may include a keychain-helper call that allows 30 seconds.
const desktopControlTimeout = 2*time.Minute + 15*time.Second

func (a *app) desktopControl(op string) (desktopbridge.Status, error) {
	client, _, err := a.desktopConnection()
	if err != nil {
		return desktopbridge.Status{}, err
	}
	resp, err := client.Do(desktopbridge.Request{Op: op}, desktopControlTimeout)
	return resp.Status, err
}

func (a *app) sharedProfileDir() (string, error) {
	dir, err := a.profileDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, sharedProfileDirName), nil
}

// revokeSharedProfile drops the desktop-derived profile: logout removes its
// account, credentials, snapshot and link; lock only ends its sessions and
// keeps the locked account visible.
func (a *app) revokeSharedProfile(logout bool) error {
	if a.sharedProf != nil {
		// Already open this run.
	} else {
		dir, err := a.sharedProfileDir()
		if err != nil {
			return err
		}
		if _, err := os.Stat(dir); errors.Is(err, os.ErrNotExist) {
			return nil
		} else if err != nil {
			return err
		}
	}
	prof, err := a.openSharedProfile()
	if err != nil {
		return err
	}
	if logout {
		if err := prof.Logout(); err != nil && !errors.Is(err, profile.ErrNotLoggedIn) {
			return err
		}
		return nil
	}
	if err := prof.Lock(); err != nil && !errors.Is(err, profile.ErrNotLoggedIn) {
		return err
	}
	return nil
}

// desktopToken supplies a current access token from the desktop app, so
// the CLI's shared profile never refreshes the desktop's refresh token.
func (a *app) desktopToken(_ context.Context, stale string) (string, time.Time, error) {
	client, _, err := a.desktopConnection()
	if err != nil {
		if errors.Is(err, desktopbridge.ErrDisabled) {
			return "", time.Time{}, profile.ErrSignInRequired
		}
		return "", time.Time{}, err
	}
	tok, expiry, err := client.Token(stale, 20*time.Second)
	if err != nil {
		switch {
		case errors.Is(err, desktopbridge.ErrLocked):
			return "", time.Time{}, profile.ErrLocked
		case errors.Is(err, desktopbridge.ErrLoggedOut):
			return "", time.Time{}, profile.ErrNotLoggedIn
		case errors.Is(err, desktopbridge.ErrDisabled):
			return "", time.Time{}, profile.ErrSignInRequired
		default:
			return "", time.Time{}, fmt.Errorf("%w: %v", profile.ErrNoCredentials, err)
		}
	}
	return tok, expiry, nil
}

// publishSharedSnapshot sends a CLI write or sync result to the desktop
// app so the desktop vault immediately sees the same data.
func (a *app) publishSharedSnapshot(prof *profile.Profile) error {
	if prof == nil || prof != a.sharedProf {
		return nil
	}
	client, _, err := a.desktopConnection()
	if err != nil {
		return err
	}
	snap, err := prof.Snapshot()
	if err != nil {
		if errors.Is(err, profile.ErrNotLoggedIn) {
			return nil
		}
		return err
	}
	return client.ApplySnapshot(snap, 20*time.Second)
}

// adoptDesktopSession imports the desktop session into the shared profile,
// first invalidating the shared session when the desktop account or
// generation changed.
func (a *app) adoptDesktopSession(prof *profile.Profile, sess *desktopbridge.Session, st desktopbridge.Status) (string, error) {
	link, linked := prof.DesktopLinked()
	if linked {
		if st.AccountID != "" && st.AccountID != link.AccountID {
			if err := prof.Logout(); err != nil && !errors.Is(err, profile.ErrNotLoggedIn) {
				return "", err
			}
		} else if st.Generation != link.Generation {
			if err := prof.Lock(); err != nil && !errors.Is(err, profile.ErrNotLoggedIn) {
				return "", err
			}
		}
	}
	return a.importDesktopSession(prof, sess, st)
}

// importDesktopSession copies the desktop session into the shared profile
// and returns a session key. It wipes the user key it received.
func (a *app) importDesktopSession(prof *profile.Profile, sess *desktopbridge.Session, st desktopbridge.Status) (string, error) {
	defer func() {
		if sess != nil {
			clear(sess.UserKey)
		}
	}()
	return prof.ImportDesktop(profile.DesktopSession{
		AccountID:    sess.Snapshot.AccountID,
		Email:        sess.Snapshot.Email,
		ServerURL:    sess.Snapshot.ServerURL,
		Snapshot:     sess.Snapshot,
		AccessToken:  sess.AccessToken,
		AccessExpiry: sess.AccessExpiry,
		UserKey:      sess.UserKey,
		Generation:   st.Generation,
	}, a.flags.session)
}

func ignoreNotLoggedIn(err error) error {
	if errors.Is(err, profile.ErrNotLoggedIn) {
		return nil
	}
	return err
}

// invalidateSharedLocked drops a shared session when the desktop is locked,
// logged out or switched to another account.
func (a *app) invalidateSharedLocked(prof *profile.Profile, st desktopbridge.Status) error {
	link, linked := prof.DesktopLinked()
	if st.State == desktopbridge.StateLoggedOut {
		return ignoreNotLoggedIn(prof.Logout())
	}
	if !linked {
		return nil
	}
	if st.AccountID != "" && st.AccountID != link.AccountID {
		return ignoreNotLoggedIn(prof.Logout())
	}
	if st.State == desktopbridge.StateLocked {
		if err := ignoreNotLoggedIn(prof.Lock()); err != nil {
			return err
		}
		if st.Generation != link.Generation {
			return prof.SetDesktopGeneration(st.Generation)
		}
	}
	return nil
}

// invalidateSharedTerminated drops the shared session when the desktop app
// is gone (normal exit, crash or a failed status publication). A stale
// "unlocked" status file must never keep a CLI session alive.
func (a *app) invalidateSharedTerminated(prof *profile.Profile, st desktopbridge.Status) error {
	if st.State == desktopbridge.StateLoggedOut {
		return ignoreNotLoggedIn(prof.Logout())
	}
	return ignoreNotLoggedIn(prof.Lock())
}

type profileRequest struct {
	// launch lets the desktop app be opened when it is not running.
	launch bool
	// unlock lets the desktop app ask the user to unlock.
	unlock bool
	// signIn also lets a signed-out desktop app ask the user to sign in.
	signIn bool
	// adopt imports the unlocked desktop session into the shared profile.
	adopt bool
}

// resolveProfile is the single shared-session validation entry used by
// every command. It separates the standalone and desktop-derived profiles,
// revokes the shared session when sharing is disabled, the desktop ended or
// the account changed, and returns the profile the command should use.
func (a *app) resolveProfile(req profileRequest) (*profile.Profile, bool, desktopInfo, error) {
	if !a.desktopIntegrationEnabled() {
		if err := a.revokeSharedProfile(true); err != nil {
			return nil, false, desktopInfo{}, err
		}
		prof, err := a.openProfile()
		if err == nil {
			err = cleanupLegacyLinkedProfile(prof)
		}
		return prof, false, desktopInfo{}, err
	}
	info := a.desktopInfoFor(req.launch)
	if !info.active {
		if err := a.revokeSharedProfile(true); err != nil {
			return nil, false, info, err
		}
		prof, err := a.openProfile()
		if err == nil {
			err = cleanupLegacyLinkedProfile(prof)
		}
		return prof, false, info, err
	}
	shared, err := a.openSharedProfile()
	if err != nil {
		return nil, true, info, err
	}
	if !info.reachable {
		if err := a.invalidateSharedTerminated(shared, info.status); err != nil {
			return shared, true, info, err
		}
		if info.status.State == desktopbridge.StateLoggedOut {
			return shared, true, info, desktopbridge.ErrLoggedOut
		}
		return shared, true, info, desktopbridge.ErrLocked
	}
	switch info.status.State {
	case desktopbridge.StateUnlocked:
		// Even a read-only query must revoke an old shared session when the
		// desktop account changed or the desktop unlocked a new generation.
		if link, linked := shared.DesktopLinked(); linked {
			if info.status.AccountID != "" && info.status.AccountID != link.AccountID {
				if err := ignoreNotLoggedIn(shared.Logout()); err != nil {
					return shared, true, info, err
				}
			} else if info.status.Generation != link.Generation {
				if err := ignoreNotLoggedIn(shared.Lock()); err != nil {
					return shared, true, info, err
				}
				if err := shared.SetDesktopGeneration(info.status.Generation); err != nil {
					return shared, true, info, err
				}
			}
		}
		if req.adopt {
			sess, st, err := a.desktopSession(false)
			if err != nil {
				return shared, true, info, err
			}
			key, err := a.adoptDesktopSession(shared, sess, st)
			if err != nil {
				return shared, true, info, err
			}
			a.flags.session = key
		}
		return shared, true, info, nil
	case desktopbridge.StateLocked:
		if err := a.invalidateSharedLocked(shared, info.status); err != nil {
			return shared, true, info, err
		}
		if req.unlock {
			sess, st, err := a.desktopSession(true)
			if err != nil {
				return shared, true, info, err
			}
			key, err := a.adoptDesktopSession(shared, sess, st)
			if err != nil {
				return shared, true, info, err
			}
			a.flags.session = key
			return shared, true, info, nil
		}
		return shared, true, info, desktopbridge.ErrLocked
	case desktopbridge.StateLoggedOut:
		if req.signIn && req.unlock {
			sess, st, err := a.desktopSession(true)
			if err == nil {
				key, err := a.adoptDesktopSession(shared, sess, st)
				if err != nil {
					return shared, true, info, err
				}
				a.flags.session = key
				return shared, true, info, nil
			}
			if !errors.Is(err, desktopbridge.ErrLoggedOut) && !errors.Is(err, desktopbridge.ErrUnavailable) {
				return shared, true, info, err
			}
		}
		if err := ignoreNotLoggedIn(shared.Logout()); err != nil {
			return shared, true, info, err
		}
		return shared, true, info, desktopbridge.ErrLoggedOut
	}
	return shared, true, info, nil
}

// desktopLockedAccount reports whether the desktop app has an account
// whose vault is locked, even if gv has not copied it yet.
func (a *app) desktopLockedAccount() bool {
	info := a.desktopInfoFor(false)
	return info.active && info.status.State == desktopbridge.StateLocked && info.status.AccountID != ""
}

// cleanupLegacyLinkedProfile removes a 0.10.14 desktop-derived session that
// was imported into the ordinary CLI profile. Those sessions must not stay
// usable now that shared and standalone profiles are separate.
func cleanupLegacyLinkedProfile(prof *profile.Profile) error {
	if _, linked := prof.DesktopLinked(); !linked {
		return nil
	}
	return ignoreNotLoggedIn(prof.Logout())
}
