package main

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/ch3n4y/govault/internal/vaultcore/desktopbridge"
	"github.com/ch3n4y/govault/internal/vaultcore/state"
	"github.com/ch3n4y/govault/internal/vaultcore/store"
)

const bridgeControlWait = 2 * time.Minute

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

	publishOnce   sync.Once
	publishWake   chan struct{}
	publishFlush  chan chan struct{}
	publishStop   chan struct{}
	publishFailed bool
}

func newCLIBridge(shell *DesktopShell, dataDir string) *cliBridge {
	return &cliBridge{
		shell: shell, dataDir: dataDir,
		changed:      make(chan struct{}),
		done:         make(chan struct{}),
		publishWake:  make(chan struct{}, 1),
		publishFlush: make(chan chan struct{}),
		publishStop:  make(chan struct{}),
	}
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
		return
	}
	b.mu.Lock()
	b.server = srv
	b.started = true
	b.mu.Unlock()
	b.publishOnce.Do(func() { go b.publishLoop() })
	b.publish()
	b.flushPublish(time.Second)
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
		b.flushPublish(2 * time.Second)
		b.publishOnce.Do(func() { go b.publishLoop() })
		close(b.publishStop)
	}
}

// SetEnabled turns the bridge on or off without stopping its listener, so
// a disabled app answers gv with "disabled" and gv falls back. Disabling
// advances the generation, revoking every shared CLI session derived from
// the earlier setting.
func (b *cliBridge) SetEnabled(on bool) {
	if b == nil {
		return
	}
	b.mu.Lock()
	if b.enabled != on {
		b.enabled = on
		if !on && b.started {
			b.generation++
		}
	}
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
	// Never read the credential store from status publication: the UI
	// startup worker primes this cache, and login updates it.
	st.ServerURL = b.shell.service.CachedTrustedServerURL(acct.ID)
	if closed && finalState != "" {
		st.State = finalState
		if finalState == desktopbridge.StateLoggedOut {
			st.AccountID, st.Email, st.ServerURL = "", "", ""
		}
	}
	return st
}

// publish schedules a status write on the serialized background worker.
func (b *cliBridge) publish() {
	if b == nil {
		return
	}
	select {
	case b.publishWake <- struct{}{}:
	default:
	}
}

func (b *cliBridge) publishLoop() {
	for {
		select {
		case <-b.publishWake:
			b.writeStatus()
		case ack := <-b.publishFlush:
			b.writeStatus()
			close(ack)
		case <-b.publishStop:
			b.writeStatus()
			return
		}
	}
}

func (b *cliBridge) flushPublish(timeout time.Duration) {
	ack := make(chan struct{})
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case b.publishFlush <- ack:
	case <-timer.C:
		return
	}
	select {
	case <-ack:
	case <-timer.C:
	}
}

func (b *cliBridge) writeStatus() {
	b.mu.Lock()
	if !b.started {
		b.mu.Unlock()
		return
	}
	enabled, gen := b.enabled, b.generation
	b.mu.Unlock()
	err := desktopbridge.WriteStatus(b.statusPath(), b.buildStatus(enabled, gen))
	b.mu.Lock()
	b.publishFailed = err != nil
	b.mu.Unlock()
}

// Status implements desktopbridge.Handler.
func (b *cliBridge) Status() desktopbridge.Status {
	return b.currentStatus()
}

func (b *cliBridge) waitUntil(done func() bool, timeout time.Duration) bool {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	for {
		// Take the notification channel before testing the predicate, so a
		// state change between the check and the wait cannot be missed.
		ch := b.waitChannel()
		if done() {
			return true
		}
		select {
		case <-ch:
		case <-b.done:
			return done()
		case <-timer.C:
			return done()
		}
	}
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
		ok := b.waitUntil(func() bool {
			cur := svc.Status()
			return cur == state.StatusUnlocked || (initial == state.StatusLocked && cur == state.StatusLoggedOut)
		}, 5*time.Minute)
		if !ok {
			return nil, desktopbridge.ErrUnavailable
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
		AccessToken:  sess.AccessToken,
		AccessExpiry: sess.AccessExpiry,
		UserKey:      sess.UserKey,
	}, nil
}

// Token implements desktopbridge.Handler.
func (b *cliBridge) Token(stale string) (string, time.Time, error) {
	b.mu.Lock()
	enabled := b.enabled
	b.mu.Unlock()
	if !enabled {
		return "", time.Time{}, desktopbridge.ErrDisabled
	}
	svc := b.shell.service
	if svc == nil {
		return "", time.Time{}, desktopbridge.ErrUnavailable
	}
	tok, expiry, err := svc.ExportAccessToken(context.Background(), stale)
	if err != nil {
		switch {
		case errors.Is(err, state.ErrLocked):
			return "", time.Time{}, desktopbridge.ErrLocked
		case errors.Is(err, state.ErrLoggedOut):
			return "", time.Time{}, desktopbridge.ErrLoggedOut
		default:
			return "", time.Time{}, err
		}
	}
	return tok, expiry, nil
}

// ApplySnapshot implements desktopbridge.Handler.
func (b *cliBridge) ApplySnapshot(snapshot *store.Snapshot) error {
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
	err := svc.ApplySharedSnapshot(snapshot)
	switch {
	case errors.Is(err, state.ErrLocked):
		return desktopbridge.ErrLocked
	case errors.Is(err, state.ErrLoggedOut):
		return desktopbridge.ErrLoggedOut
	case errors.Is(err, state.ErrDifferentAccount):
		return desktopbridge.ErrDenied
	default:
		return err
	}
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
	if b.shell.scope != nil {
		b.shell.scope.Post(func() {
			if b.shell.model != nil {
				b.shell.model.Lock()
			} else {
				svc.Lock()
			}
		})
	} else if b.shell.model != nil {
		b.shell.model.Lock()
	} else {
		svc.Lock()
	}
	if !b.waitUntil(func() bool { return svc.Status() != state.StatusUnlocked }, bridgeControlWait) {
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
	if b.shell.scope != nil {
		b.shell.scope.Post(func() {
			if b.shell.model != nil {
				b.shell.model.LogoutFromCLI()
			} else {
				_ = svc.Logout(b.shell.scope.Context(), nil)
			}
		})
	} else if b.shell.model != nil {
		b.shell.model.LogoutFromCLI()
	} else {
		_ = svc.Logout(context.Background(), nil)
	}
	if !b.waitUntil(func() bool { return svc.Status() == state.StatusLoggedOut }, bridgeControlWait) {
		return desktopbridge.ErrUnavailable
	}
	return nil
}
