package main

import (
	"errors"
	"sync"
	"time"

	"github.com/ch3n4y/govault/internal/vaultcore/desktopbridge"
	"github.com/ch3n4y/govault/internal/vaultcore/state"
)

// cliBridge serves the desktop session to gv and asks the app to unlock
// when gv needs the vault.
type cliBridge struct {
	shell   *DesktopShell
	dataDir string

	mu         sync.Mutex
	server     *desktopbridge.Server
	started    bool
	closed     bool
	enabled    bool
	generation uint64
	lastState  state.LockStatus
	lastAcct   string
	finalState desktopbridge.State
	changed    chan struct{}
	done       chan struct{}
}

func newCLIBridge(shell *DesktopShell, dataDir string) *cliBridge {
	return &cliBridge{shell: shell, dataDir: dataDir, changed: make(chan struct{}), done: make(chan struct{})}
}

func (b *cliBridge) statusPath() string { return desktopbridge.StatusPath(b.dataDir) }
func (b *cliBridge) socketPath() string { return desktopbridge.SocketPath(b.dataDir) }

// Start publishes the initial status and starts the socket listener. On
// platforms without the bridge it does nothing and returns nil.
func (b *cliBridge) Start(enabled bool) {
	if b == nil || b.shell == nil || b.shell.service == nil {
		return
	}
	b.mu.Lock()
	if b.started || b.closed {
		b.mu.Unlock()
		return
	}
	b.enabled = enabled
	gen := uint64(1)
	if st, err := desktopbridge.ReadStatus(b.statusPath()); err == nil {
		gen = st.Generation + 1
	}
	b.generation = gen
	b.lastState = b.shell.service.Status()
	b.lastAcct = b.shell.service.Account().ID
	b.mu.Unlock()

	srv, err := desktopbridge.StartServer(b.socketPath(), b, desktopbridge.ServerOptions{})
	if err != nil {
		// Non-macOS builds and a second instance have no listener; gv
		// falls back to its own sign-in.
		if errors.Is(err, desktopbridge.ErrUnavailable) {
			return
		}
		// A stale socket was already removed by StartServer; other
		// errors leave the app usable without the bridge.
		return
	}
	b.mu.Lock()
	b.server = srv
	b.started = true
	b.mu.Unlock()
	b.publish()
}

// Shutdown closes the bridge and marks the desktop session over so a CLI
// session from this run cannot outlive the app.
func (b *cliBridge) Shutdown() {
	if b == nil {
		return
	}
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return
	}
	b.closed = true
	srv := b.server
	started := b.started
	if started && b.shell != nil && b.shell.service != nil {
		b.generation++
		if b.shell.service.Status() == state.StatusLoggedOut {
			b.finalState = desktopbridge.StateLoggedOut
		} else {
			b.finalState = desktopbridge.StateLocked
		}
	}
	close(b.done)
	b.signalLocked()
	b.mu.Unlock()
	if srv != nil {
		_ = srv.Close()
	}
	if started {
		b.publish()
	}
}

// SetEnabled turns the bridge on or off without stopping its listener, so
// a disabled app answers gv with "disabled" and gv falls back.
func (b *cliBridge) SetEnabled(on bool) {
	if b == nil {
		return
	}
	b.mu.Lock()
	b.enabled = on
	b.mu.Unlock()
	b.publish()
}

// ServiceChanged records a lock, logout or account change and publishes it.
func (b *cliBridge) ServiceChanged(st state.LockStatus) {
	if b == nil {
		return
	}
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return
	}
	acct := ""
	if b.shell != nil && b.shell.service != nil {
		acct = b.shell.service.Account().ID
	}
	if b.started && (st != state.StatusUnlocked || acct != b.lastAcct) {
		b.generation++
	}
	b.lastState, b.lastAcct = st, acct
	b.signalLocked()
	started := b.started
	b.mu.Unlock()
	if started {
		b.publish()
	}
}

func (b *cliBridge) signalLocked() {
	close(b.changed)
	b.changed = make(chan struct{})
}

func (b *cliBridge) waitChannel() <-chan struct{} {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.changed
}

func (b *cliBridge) stateName(st state.LockStatus) desktopbridge.State {
	switch st {
	case state.StatusUnlocked:
		return desktopbridge.StateUnlocked
	case state.StatusLocked:
		return desktopbridge.StateLocked
	default:
		return desktopbridge.StateLoggedOut
	}
}

func (b *cliBridge) currentStatus() desktopbridge.Status {
	b.mu.Lock()
	enabled, gen := b.enabled, b.generation
	b.mu.Unlock()
	return b.buildStatus(enabled, gen)
}

func (b *cliBridge) buildStatus(enabled bool, gen uint64) desktopbridge.Status {
	st := desktopbridge.Status{Enabled: enabled, State: desktopbridge.StateLoggedOut, Generation: gen, UpdatedAt: time.Now().UTC()}
	if b.shell == nil || b.shell.service == nil {
		return st
	}
	b.mu.Lock()
	closed, finalState := b.closed, b.finalState
	b.mu.Unlock()
	status := b.shell.service.Status()
	st.State = b.stateName(status)
	if status == state.StatusLoggedOut {
		return st
	}
	acct := b.shell.service.Account()
	st.AccountID, st.Email = acct.ID, acct.Email
	st.ServerURL = b.shell.service.TrustedServerURL(acct.ID)
	if closed && finalState != "" {
		st.State = finalState
		if finalState == desktopbridge.StateLoggedOut {
			st.AccountID, st.Email, st.ServerURL = "", "", ""
		}
	}
	return st
}

func (b *cliBridge) publish() {
	if b == nil {
		return
	}
	b.mu.Lock()
	if !b.started {
		b.mu.Unlock()
		return
	}
	enabled, gen := b.enabled, b.generation
	b.mu.Unlock()
	_ = desktopbridge.WriteStatus(b.statusPath(), b.buildStatus(enabled, gen))
}

// Status implements desktopbridge.Handler.
func (b *cliBridge) Status() desktopbridge.Status {
	return b.currentStatus()
}

// Session implements desktopbridge.Handler.
func (b *cliBridge) Session(unlock bool) (*desktopbridge.Session, error) {
	svc := b.shell.service
	if svc == nil {
		return nil, desktopbridge.ErrUnavailable
	}
	b.mu.Lock()
	enabled := b.enabled
	b.mu.Unlock()
	if !enabled {
		return nil, desktopbridge.ErrDisabled
	}
	initial := svc.Status()
	if initial == state.StatusLocked || initial == state.StatusLoggedOut {
		if !unlock {
			if initial == state.StatusLocked {
				return nil, desktopbridge.ErrLocked
			}
			return nil, desktopbridge.ErrLoggedOut
		}
		b.askUser()
		timer := time.NewTimer(5 * time.Minute)
		defer timer.Stop()
		for {
			cur := svc.Status()
			if cur == state.StatusUnlocked {
				break
			}
			if initial == state.StatusLocked && cur == state.StatusLoggedOut {
				return nil, desktopbridge.ErrLoggedOut
			}
			select {
			case <-b.waitChannel():
			case <-b.done:
				return nil, desktopbridge.ErrUnavailable
			case <-timer.C:
				return nil, desktopbridge.ErrUnavailable
			}
		}
	}
	if svc.Status() != state.StatusUnlocked {
		if svc.Status() == state.StatusLocked {
			return nil, desktopbridge.ErrLocked
		}
		return nil, desktopbridge.ErrLoggedOut
	}
	sess, err := svc.ExportCLISession()
	if err != nil {
		if errors.Is(err, state.ErrLocked) {
			return nil, desktopbridge.ErrLocked
		}
		return nil, desktopbridge.ErrLoggedOut
	}
	return &desktopbridge.Session{
		Snapshot:     sess.Snapshot,
		RefreshToken: sess.RefreshToken,
		AccessToken:  sess.AccessToken,
		AccessExpiry: sess.AccessExpiry,
		UserKey:      sess.UserKey,
	}, nil
}

// askUser raises the app so the user can unlock or sign in.
func (b *cliBridge) askUser() {
	shell := b.shell
	if shell == nil || shell.scope == nil {
		return
	}
	shell.scope.Post(func() {
		shell.OpenMainWindow()
		if shell.model != nil {
			shell.model.FocusForCLIUnlock()
		}
	})
}

// Lock implements desktopbridge.Handler.
func (b *cliBridge) Lock() error {
	b.mu.Lock()
	enabled := b.enabled
	b.mu.Unlock()
	if !enabled {
		return desktopbridge.ErrDisabled
	}
	svc := b.shell.service
	if svc == nil {
		return desktopbridge.ErrUnavailable
	}
	if svc.Status() != state.StatusUnlocked {
		return nil
	}
	b.shell.scope.Post(func() {
		if b.shell.model != nil {
			b.shell.model.Lock()
		} else {
			svc.Lock()
		}
	})
	if !b.waitFor(func() bool { return svc.Status() != state.StatusUnlocked }) {
		return desktopbridge.ErrUnavailable
	}
	return nil
}

// Logout implements desktopbridge.Handler.
func (b *cliBridge) Logout() error {
	b.mu.Lock()
	enabled := b.enabled
	b.mu.Unlock()
	if !enabled {
		return desktopbridge.ErrDisabled
	}
	svc := b.shell.service
	if svc == nil {
		return desktopbridge.ErrUnavailable
	}
	if svc.Status() == state.StatusLoggedOut {
		return nil
	}
	b.shell.scope.Post(func() {
		if b.shell.model != nil {
			b.shell.model.LogoutFromCLI()
		} else {
			_ = svc.Logout(b.shell.scope.Context(), nil)
		}
	})
	if !b.waitFor(func() bool { return svc.Status() == state.StatusLoggedOut }) {
		return desktopbridge.ErrUnavailable
	}
	return nil
}

func (b *cliBridge) waitFor(done func() bool) bool {
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	for !done() {
		select {
		case <-b.waitChannel():
		case <-b.done:
			return done()
		case <-timer.C:
			return done()
		}
	}
	return true
}
