package main

import (
	"errors"
	"testing"
	"time"

	"github.com/ch3n4y/govault/cmd/govault/demo"
	govaultui "github.com/ch3n4y/govault/cmd/govault/ui"
	"github.com/ch3n4y/govault/internal/vaultcore/state"
	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/nsgotest"
)

func TestCredentialStartupIsResponsiveAndRetryable(t *testing.T) {
	var s *DesktopShell
	block := make(chan struct{})
	app := nsgotest.StartApp(t, func(cx *core.Scope) {
		s = &DesktopShell{scope: cx, ready: core.NewSignal(cx, false), startupError: core.NewSignal(cx, "")}
		s.retry = func() {
			s.initialize(func() (func(), error) {
				return func() {
					s.model = govaultui.NewAppModel(cx, demo.NewService(state.StatusLocked), govaultui.PlatformHooks{})
				}, nil
			})
		}
		s.OpenMainWindow()
		s.initialize(func() (func(), error) { <-block; return nil, errors.New("verification failed") })
	}, nsgotest.Environment(core.Environment{OS: core.OSMacOS, Idiom: core.IdiomDesktop, Lifecycle: core.LifecycleActive}), nsgotest.Size(1100, 720))
	app.Settle()
	win := app.Surface("title:GoVault")
	win.Find("id:keychain-startup")
	if s.model != nil || s.ready.Get() {
		t.Fatal("vault available before storage initialization")
	}
	close(block)
	win.WaitFor("id:keychain-retry", 2*time.Second)
	win.Press("id:keychain-retry")
	win.WaitFor("id:lock-screen", 2*time.Second)
}
