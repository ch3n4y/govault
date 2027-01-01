package cli

import (
	"sync"

	"github.com/ch3n4y/govault/internal/vaultcore/desktopbridge"
)

type fakeDesktop struct {
	mu          sync.Mutex
	dir         string
	path        string
	server      *desktopbridge.Server
	status      desktopbridge.Status
	session     desktopbridge.Session
	unlockCalls []bool
	lockCalls   int
	logoutCalls int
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

func (f *fakeDesktop) Lock() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lockCalls++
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
