package ui

import (
	"testing"
	"time"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/nsgotest"
	"github.com/txchen/govault/internal/vaultcore/state"
)

// startDeviceApprovalApp shows the approval options of an SSO sign-in with
// Trusted Device Encryption, with the poll timer under the test's control.
func startDeviceApprovalApp(t *testing.T, svc *mockVaultService) (*nsgotest.App, *AppModel, chan func()) {
	t.Helper()
	var m *AppModel
	polls := make(chan func(), 4)
	orig := scheduleDeviceApprovalPoll
	scheduleDeviceApprovalPoll = func(poll func()) { polls <- poll }
	t.Cleanup(func() { scheduleDeviceApprovalPoll = orig })

	app := nsgotest.Start(t, func(cx *core.Scope) core.Node {
		m = NewAppModel(cx, svc, PlatformHooks{})
		m.MainWinVisible.Set(true)
		return MainWindowView(cx, m)
	}, nsgotest.Size(1100, 900))
	app.Post(func() {
		m.DeviceApproval.Set(&DeviceApprovalPrompt{})
		m.LockState.Set(state.StatusLocked)
	})
	app.WaitFor("id:device-approval-screen", 2*time.Second)
	return app, m, polls
}

// An SSO sign-in with Trusted Device Encryption shows the approval options:
// another device approves it, or the master password unlocks it. Approving
// waits on the fingerprint phrase and unlocks once the other device agreed.
func TestDeviceApprovalApproveFromOtherDevice(t *testing.T) {
	svc := newMockVaultService(state.StatusLocked)
	svc.approvalOK = true
	svc.approvalOpts = state.DeviceApprovalOptions{OtherDevice: true, MasterPassword: true}
	svc.approvalPollErrs = []error{state.ErrDeviceApprovalPending, nil}
	app, m, polls := startDeviceApprovalApp(t, svc)

	app.WaitFor("id:device-approval-password", 2*time.Second)
	app.Press("id:device-approval-approve")
	app.WaitFor("id:device-approval-waiting-screen", 2*time.Second)
	app.WaitFor("text:alpha-bravo-charlie-delta-echo", 2*time.Second)

	// The first poll finds the request unanswered: the screen keeps waiting.
	select {
	case poll := <-polls:
		app.Post(poll)
	case <-time.After(2 * time.Second):
		t.Fatal("expected a poll to be scheduled")
	}
	app.WaitFor("id:device-approval-waiting-screen", 2*time.Second)

	// The second poll finds it approved: the vault unlocks.
	select {
	case poll := <-polls:
		app.Post(poll)
	case <-time.After(2 * time.Second):
		t.Fatal("expected the next poll to be scheduled")
	}
	app.WaitForGone("id:device-approval-waiting-screen", 2*time.Second)
	if m.LockState.Get() != state.StatusUnlocked {
		t.Fatalf("LockState = %v, want StatusUnlocked", m.LockState.Get())
	}
	if svc.approvalPolls != 2 {
		t.Fatalf("polls = %d, want 2", svc.approvalPolls)
	}
}

// Choosing the master password shows the lock screen; the approval options
// stay one press away.
func TestDeviceApprovalUseMasterPassword(t *testing.T) {
	svc := newMockVaultService(state.StatusLocked)
	svc.approvalOK = true
	svc.approvalOpts = state.DeviceApprovalOptions{OtherDevice: true, MasterPassword: true}
	app, _, _ := startDeviceApprovalApp(t, svc)

	app.Press("id:device-approval-password")
	app.WaitFor("id:lock-screen", 2*time.Second)
	app.Press("id:lock-device-approval")
	app.WaitFor("id:device-approval-screen", 2*time.Second)
	if svc.approvalCancels != 1 {
		t.Fatalf("cancels = %d, want 1", svc.approvalCancels)
	}
}

// A denial from the other device returns to the options with what happened.
func TestDeviceApprovalDeniedShowsWhy(t *testing.T) {
	svc := newMockVaultService(state.StatusLocked)
	svc.approvalOK = true
	svc.approvalOpts = state.DeviceApprovalOptions{OtherDevice: true, MasterPassword: true}
	svc.approvalPollErrs = []error{state.ErrDeviceApprovalDenied}
	app, m, polls := startDeviceApprovalApp(t, svc)

	app.Press("id:device-approval-approve")
	app.WaitFor("id:device-approval-waiting-screen", 2*time.Second)
	select {
	case poll := <-polls:
		app.Post(poll)
	case <-time.After(2 * time.Second):
		t.Fatal("expected a poll to be scheduled")
	}
	app.WaitFor("text:The other device denied this sign-in. Try again.", 2*time.Second)
	if m.LockState.Get() != state.StatusLocked {
		t.Fatalf("LockState = %v, want still locked", m.LockState.Get())
	}
}

// Cancelling the wait goes back to the options and forgets the request.
func TestDeviceApprovalCancel(t *testing.T) {
	svc := newMockVaultService(state.StatusLocked)
	svc.approvalOK = true
	svc.approvalOpts = state.DeviceApprovalOptions{OtherDevice: true, MasterPassword: true}
	app, _, _ := startDeviceApprovalApp(t, svc)

	app.Press("id:device-approval-approve")
	app.WaitFor("id:device-approval-waiting-screen", 2*time.Second)
	app.Press("id:device-approval-cancel")
	app.WaitFor("id:device-approval-screen", 2*time.Second)
	if svc.approvalCancels != 1 {
		t.Fatalf("cancels = %d, want 1", svc.approvalCancels)
	}
}
