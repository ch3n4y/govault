package cli

import (
	"errors"
	"strings"
	"time"

	"github.com/ch3n4y/govault/internal/vaultcore/desktopbridge"
	"github.com/ch3n4y/govault/internal/vaultcore/profile"
)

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
	timeout := 5 * time.Second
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

func (a *app) desktopControl(op string) (desktopbridge.Status, error) {
	client, _, err := a.desktopConnection()
	if err != nil {
		return desktopbridge.Status{}, err
	}
	resp, err := client.Do(desktopbridge.Request{Op: op}, 15*time.Second)
	return resp.Status, err
}

// adoptDesktopSession imports the desktop session, first invalidating the
// CLI profile's session when the desktop generation advanced (the desktop
// locked or signed out since the last link).
func (a *app) adoptDesktopSession(prof *profile.Profile, sess *desktopbridge.Session, st desktopbridge.Status) (string, error) {
	if link, linked := prof.DesktopLinked(); linked && st.Generation != link.Generation {
		if err := prof.Lock(); err != nil && !errors.Is(err, profile.ErrNotLoggedIn) {
			return "", err
		}
	}
	return a.importDesktopSession(prof, sess, st)
}

// importDesktopSession copies the desktop session into the CLI profile and
// returns a session key. It wipes the user key it received.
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
		RefreshToken: sess.RefreshToken,
		AccessToken:  sess.AccessToken,
		AccessExpiry: sess.AccessExpiry,
		UserKey:      sess.UserKey,
		Generation:   st.Generation,
	}, a.flags.session)
}

// invalidateLinkedSession drops a linked profile's unlocked session when
// the desktop app locked or signed out.
func (a *app) invalidateLinkedSession(prof *profile.Profile, st desktopbridge.Status) error {
	link, linked := prof.DesktopLinked()
	if !linked {
		return nil
	}
	if st.State == desktopbridge.StateLoggedOut || (st.AccountID != "" && st.AccountID != link.AccountID) {
		return prof.Logout()
	}
	if st.State == desktopbridge.StateLocked && st.Generation != link.Generation {
		if err := prof.Lock(); err != nil && !errors.Is(err, profile.ErrNotLoggedIn) {
			return err
		}
		return prof.SetDesktopGeneration(st.Generation)
	}
	return nil
}

// syncDesktopForProfile brings the CLI profile in line with the desktop
// app before a command. It returns true when the desktop app is the source
// of truth for this profile and the command should use the result.
func (a *app) syncDesktopForProfile(prof *profile.Profile, unlock bool) (bool, error) {
	info := a.desktopInfoFor(unlock)
	if !info.active {
		return false, nil
	}
	_, linked := prof.DesktopLinked()
	if info.reachable && info.status.State == desktopbridge.StateUnlocked {
		sess, st, err := a.desktopSession(false)
		if err == nil {
			key, err := a.adoptDesktopSession(prof, sess, st)
			if err != nil {
				return true, err
			}
			a.flags.session = key
			return true, nil
		}
		return true, err
	}
	if info.reachable && info.status.State == desktopbridge.StateLocked {
		if err := a.invalidateLinkedSession(prof, info.status); err != nil {
			return true, err
		}
		if !unlock {
			return true, nil
		}
		sess, st, err := a.desktopSession(true)
		if err != nil {
			return true, err
		}
		key, err := a.adoptDesktopSession(prof, sess, st)
		if err != nil {
			return true, err
		}
		a.flags.session = key
		return true, nil
	}
	if info.reachable && info.status.State == desktopbridge.StateLoggedOut {
		if linked {
			if err := prof.Logout(); err != nil && !errors.Is(err, profile.ErrNotLoggedIn) {
				return true, err
			}
			return true, desktopbridge.ErrLoggedOut
		}
		return false, nil
	}
	// The app is not running; its last published state still invalidates a
	// linked session after a lock or logout.
	if err := a.invalidateLinkedSession(prof, info.status); err != nil {
		return true, err
	}
	if info.status.State == desktopbridge.StateLoggedOut && linked {
		return true, desktopbridge.ErrLoggedOut
	}
	return linked, nil
}

// desktopLockedAccount reports whether the desktop app has an account
// whose vault is locked, even if gv has not copied it yet.
func (a *app) desktopLockedAccount() bool {
	info := a.desktopInfoFor(false)
	return info.active && info.status.State == desktopbridge.StateLocked && info.status.AccountID != ""
}
