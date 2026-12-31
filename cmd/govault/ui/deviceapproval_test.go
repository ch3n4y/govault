package ui

import (
	"sync"
	"testing"
	"time"

	"github.com/ch3n4y/govault/internal/vaultcore/state"
	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/nsgotest"
)

// startDeviceApprovalApp shows the approval options of an SSO sign-in with
// Trusted Device Encryption, with the poll timer under the test's control.
// scheduled reports how many polls have been asked for.
func startDeviceApprovalApp(t *testing.T, svc *mockVaultService) (*nsgotest.App, *AppModel, chan func(), func() int) {
	t.Helper()
	var m *AppModel
	polls := make(chan func(), 4)
	var mu sync.Mutex
	scheduled := 0
	orig := scheduleDeviceApprovalPoll
	scheduleDeviceApprovalPoll = func(poll func()) {
		mu.Lock()
		scheduled++
		mu.Unlock()
		polls <- poll
	}
	t.Cleanup(func() { scheduleDeviceApprovalPoll = orig })
	count := func() int {
		mu.Lock()
		defer mu.Unlock()
		return scheduled
	}

	app := nsgotest.Start(t, func(cx *core.Scope) core.Node {
		m = NewAppModel(cx, svc, PlatformHooks{})
		m.MainWinVisible.Set(true)
		return MainWindowView(cx, m)
	}, nsgotest.Size(1100, 900))
	app.Post(func() {
		m.DeviceApproval.Set(&DeviceApprovalPrompt{Remember: true})
		m.LockState.Set(state.StatusLocked)
	})
	app.WaitFor("id:device-approval-screen", 2*time.Second)
	return app, m, polls, count
}

// An SSO sign-in with Trusted Device Encryption shows the approval options:
// another device approves it, or the master password unlocks it. Approving
// waits on the fingerprint phrase and unlocks once the other device agreed.
func TestDeviceApprovalApproveFromOtherDevice(t *testing.T) {
	svc := newMockVaultService(state.StatusLocked)
	svc.approvalOK = true
	svc.approvalOpts = state.DeviceApprovalOptions{OtherDevice: true, MasterPassword: true}
	svc.approvalPollErrs = []error{state.ErrDeviceApprovalPending, nil}
	app, m, polls, scheduled := startDeviceApprovalApp(t, svc)

	app.WaitFor("id:device-approval-password", 2*time.Second)
	app.Press("id:device-approval-approve")
	app.WaitFor("id:device-approval-waiting-screen", 2*time.Second)
	app.WaitFor("text:alpha-bravo-charlie-delta-echo", 2*time.Second)

	// The first poll finds the request unanswered: the screen keeps waiting
	// and asks again.
	app.WaitUntil(2*time.Second, func() bool { return scheduled() >= 1 })
	app.Post(<-polls)
	app.WaitUntil(2*time.Second, func() bool { return scheduled() >= 2 })
	if !app.Exists("id:device-approval-waiting-screen") {
		t.Fatal("the screen stopped waiting before the other device answered")
	}

	// The second poll finds it approved: the vault unlocks.
	app.Post(<-polls)
	app.WaitForGone("id:device-approval-waiting-screen", 2*time.Second)
	if m.LockState.Get() != state.StatusUnlocked {
		t.Fatalf("LockState = %v, want StatusUnlocked", m.LockState.Get())
	}
	svc.mu.RLock()
	pollCount := svc.approvalPolls
	svc.mu.RUnlock()
	if pollCount != 2 {
		t.Fatalf("polls = %d, want 2", pollCount)
	}
}

// Choosing the master password shows the lock screen; the approval options
// stay one press away.
func TestDeviceApprovalUseMasterPassword(t *testing.T) {
	svc := newMockVaultService(state.StatusLocked)
	svc.approvalOK = true
	svc.approvalOpts = state.DeviceApprovalOptions{OtherDevice: true, MasterPassword: true}
	app, _, _, _ := startDeviceApprovalApp(t, svc)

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
	app, m, polls, scheduled := startDeviceApprovalApp(t, svc)

	app.Press("id:device-approval-approve")
	app.WaitFor("id:device-approval-waiting-screen", 2*time.Second)
	app.WaitUntil(2*time.Second, func() bool { return scheduled() >= 1 })
	app.Post(<-polls)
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
	app, _, _, _ := startDeviceApprovalApp(t, svc)

	app.Press("id:device-approval-approve")
	app.WaitFor("id:device-approval-waiting-screen", 2*time.Second)
	app.Press("id:device-approval-cancel")
	app.WaitFor("id:device-approval-screen", 2*time.Second)
	if svc.approvalCancels != 1 {
		t.Fatalf("cancels = %d, want 1", svc.approvalCancels)
	}
}

// "Remember this device" starts ticked and its choice reaches the service.
func TestDeviceApprovalRememberDeviceChoice(t *testing.T) {
	svc := newMockVaultService(state.StatusLocked)
	svc.approvalOK = true
	svc.approvalOpts = state.DeviceApprovalOptions{OtherDevice: true, MasterPassword: true}
	app, m, _, _ := startDeviceApprovalApp(t, svc)

	app.WaitFor("id:device-approval-remember", 2*time.Second)
	if p := m.DeviceApproval.Get(); p == nil || !p.Remember {
		t.Fatal("\"Remember this device\" did not start ticked")
	}
	app.Press("id:device-approval-remember")
	app.WaitUntil(2*time.Second, func() bool {
		svc.mu.RLock()
		defer svc.mu.RUnlock()
		return len(svc.trustSet) == 1 && !svc.trustSet[0]
	})
	if p := m.DeviceApproval.Get(); p == nil || p.Remember {
		t.Fatal("the unticked choice did not reach the screen's state")
	}
}
