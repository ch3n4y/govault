//go:build !dev

package main

import "github.com/nsgo-dev/nsgo/core"

// newDemoShell is unreachable in release builds, where demoMode is always
// false; the real demo shell is in demo_shell.go behind the dev tag.
func newDemoShell(app *core.Scope) *DesktopShell {
	panic("demo shell requires a dev build (-tags dev)")
}
