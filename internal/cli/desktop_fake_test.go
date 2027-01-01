package cli

import (
	"sync"
	"time"

	"github.com/ch3n4y/govault/internal/vaultcore/desktopbridge"
	"github.com/ch3n4y/govault/internal/vaultcore/store"
)

type fakeDesktop struct {
	mu          sync.Mutex
	dir         string
	path        string
	server      *desktopbridge.Server
	status      desktopbridge.Status
	session     desktopbridge.Session
	unlockCalls []bool
	token       string
	tokenCalls  int
	applyCalls  int
	applyErr    error
	lockCalls   int
	lockErr     error
	logoutCalls int
	logoutErr   error
	launched    int
	onLaunch    func() error
}

func (f *fakeDesktop) Status() desktopbridge.Status {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.status
}

func (f *fakeDesktop) Session(unlock bool) (*desktopbridge.Session, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.unlockCalls = append(f.unlockCalls, unlock)
	if f.status.State == desktopbridge.StateUnlocked {
		s := f.session
		return &s, nil
	}
	if !unlock {
		if f.status.State == desktopbridge.StateLocked {
			return nil, desktopbridge.ErrLocked
		}
		return nil, desktopbridge.ErrLoggedOut
	}
	f.status.State = desktopbridge.StateUnlocked
	s := f.session
	return &s, nil
}

func (f *fakeDesktop) Token(stale string) (string, time.Time, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.tokenCalls++
	if f.status.State != desktopbridge.StateUnlocked {
		if f.status.State == desktopbridge.StateLocked {
			return "", time.Time{}, desktopbridge.ErrLocked
		}
		return "", time.Time{}, desktopbridge.ErrLoggedOut
	}
	if f.token != "" && f.token != stale {
		return f.token, time.Now().Add(time.Hour), nil
	}
	if f.session.AccessToken != "" && f.session.AccessToken != stale {
		return f.session.AccessToken, f.session.AccessExpiry, nil
	}
	return f.token, time.Now().Add(time.Hour), nil
}

func (f *fakeDesktop) ApplySnapshot(snapshot *store.Snapshot) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.applyCalls++
	if f.applyErr != nil {
		return f.applyErr
	}
	if f.status.State != desktopbridge.StateUnlocked {
		return desktopbridge.ErrLocked
	}
	if snapshot == nil || snapshot.AccountID != f.session.Snapshot.AccountID {
		return desktopbridge.ErrDenied
	}
	cur := f.session.Snapshot
	if snapshot.LastSyncAt.After(cur.LastSyncAt) ||
		(snapshot.LastSyncAt.Equal(cur.LastSyncAt) && snapshot.RevisionDate.After(cur.RevisionDate)) ||
		(snapshot.LastSyncAt.Equal(cur.LastSyncAt) && snapshot.RevisionDate.Equal(cur.RevisionDate)) {
		f.session.Snapshot = *snapshot
	}
	return nil
}

func (f *fakeDesktop) Lock() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lockCalls++
	if f.lockErr != nil {
		return f.lockErr
	}
	if f.status.State == desktopbridge.StateUnlocked {
		f.status.State = desktopbridge.StateLocked
		f.status.Generation++
	}
	return nil
}

func (f *fakeDesktop) Logout() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.logoutCalls++
	if f.logoutErr != nil {
		return f.logoutErr
	}
	f.status.State = desktopbridge.StateLoggedOut
	f.status.AccountID, f.status.Email, f.status.ServerURL = "", "", ""
	f.status.Generation++
	return nil
}

func (f *fakeDesktop) unlockRequests() []bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]bool(nil), f.unlockCalls...)
}

func (f *fakeDesktop) initialStatus(sess desktopbridge.Session, state desktopbridge.State) desktopbridge.Status {
	return desktopbridge.Status{
		Enabled: true, State: state, AccountID: sess.Snapshot.AccountID, Email: sess.Snapshot.Email,
		ServerURL: sess.Snapshot.ServerURL, Generation: 1,
	}
}
