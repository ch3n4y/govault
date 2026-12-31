package ui

import (
	"context"
	"errors"
	"time"

	"github.com/ch3n4y/govault/cmd/govault/locales"
	"github.com/ch3n4y/govault/internal/vaultcore/state"
	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/icons/lucide"
	"github.com/nsgo-dev/nsgo/ui"
)

// DeviceApprovalPrompt is the Trusted Device Encryption screen of an SSO
// sign-in that left the vault locked.
type DeviceApprovalPrompt struct {
	// Waiting: another device was asked and has not answered; Phrase is
	// the fingerprint phrase that device shows too.
	Waiting bool
	Phrase  string
	// UsePassword: the user chose the master password, so the lock screen
	// shows.
	UsePassword bool
	// Busy: the approval request is being made.
	Busy bool
	// Error says why the last attempt did not unlock the vault.
	Error string
	// Remember: trust this device for later SSO sign-ins, the "Remember
	// this device" choice. It starts true.
	Remember bool
}

// deviceApprovalPollInterval is how often the waiting screen asks the
// server whether the other device approved the sign-in.
var deviceApprovalPollInterval = 1500 * time.Millisecond

// scheduleDeviceApprovalPoll runs the next check; tests replace it.
var scheduleDeviceApprovalPoll = func(poll func()) {
	time.AfterFunc(deviceApprovalPollInterval, poll)
}

// setDeviceApproval replaces the screen's state.
func (m *AppModel) setDeviceApproval(p *DeviceApprovalPrompt) { m.DeviceApproval.Set(p) }

// startDeviceApproval asks the account's other devices to approve this
// sign-in.
func (m *AppModel) startDeviceApproval() {
	p := m.DeviceApproval.Get()
	if p == nil || p.Busy || p.Waiting {
		return
	}
	remember := p.Remember
	m.setDeviceApproval(&DeviceApprovalPrompt{Busy: true, Remember: remember})
	ctx := state.WithAuthAttempt(context.Background(), m.Core.AuthAttempt())
	gen := m.LockGeneration()
	go func() {
		req, err := m.Core.BeginDeviceApproval(ctx)
		m.Scope.Post(func() {
			if gen != m.LockGeneration() {
				return
			}
			if err != nil {
				m.setDeviceApproval(&DeviceApprovalPrompt{Error: m.errorText(err), Remember: remember})
				return
			}
			m.setDeviceApproval(&DeviceApprovalPrompt{Waiting: true, Phrase: req.Phrase, Remember: remember})
			m.scheduleDeviceApprovalPoll(gen)
		})
	}()
}

// scheduleDeviceApprovalPoll asks once more after the poll interval, while
// the waiting screen still shows.
func (m *AppModel) scheduleDeviceApprovalPoll(gen uint64) {
	scheduleDeviceApprovalPoll(func() {
		m.Scope.Post(func() { m.pollDeviceApproval(gen) })
	})
}

// pollDeviceApproval checks whether the other device answered the approval
// request, and unlocks the vault when it did.
func (m *AppModel) pollDeviceApproval(gen uint64) {
	p := m.DeviceApproval.Get()
	if p == nil || !p.Waiting || gen != m.LockGeneration() || m.Core.Status() != state.StatusLocked {
		return
	}
	ctx := state.WithAuthAttempt(context.Background(), m.Core.AuthAttempt())
	go func() {
		err := m.Core.PollDeviceApproval(ctx)
		m.Scope.Post(func() {
			if gen != m.LockGeneration() {
				return
			}
			cur := m.DeviceApproval.Get()
			if cur == nil || !cur.Waiting {
				return
			}
			switch {
			case err == nil:
				m.setDeviceApproval(nil)
				m.Route.Set(RouteVault)
				m.finishUnlock()
			case errors.Is(err, state.ErrDeviceApprovalPending):
				m.scheduleDeviceApprovalPoll(gen)
			default:
				m.setDeviceApproval(&DeviceApprovalPrompt{Error: m.errorText(err)})
			}
		})
	}()
}

// cancelDeviceApproval stops waiting for the other device and returns to
// the approval options.
func (m *AppModel) cancelDeviceApproval() {
	m.Core.CancelDeviceApproval()
	m.setDeviceApproval(&DeviceApprovalPrompt{Remember: m.rememberChoice()})
}

// useMasterPasswordForApproval shows the lock screen instead of the
// approval options.
func (m *AppModel) useMasterPasswordForApproval() {
	p := m.DeviceApproval.Get()
	if p == nil {
		return
	}
	np := *p
	np.UsePassword = true
	m.setDeviceApproval(&np)
}

// backToDeviceApproval returns from the lock screen to the approval options.
func (m *AppModel) backToDeviceApproval() {
	if m.DeviceApproval.Get() == nil {
		return
	}
	m.Core.CancelDeviceApproval()
	m.setDeviceApproval(&DeviceApprovalPrompt{Remember: m.rememberChoice()})
}

// rememberChoice is the "Remember this device" value the screen last held.
func (m *AppModel) rememberChoice() bool {
	p := m.DeviceApproval.Get()
	return p != nil && p.Remember
}

// rememberDevice records the "Remember this device" choice for this
// sign-in, whether another device approves it or the master password
// unlocks it.
func (m *AppModel) rememberDevice(remember bool) {
	p := m.DeviceApproval.Get()
	if p == nil {
		return
	}
	np := *p
	np.Remember = remember
	m.setDeviceApproval(&np)
	m.Core.SetDeviceTrust(remember)
}

// deviceApprovalView is the Trusted Device Encryption screen of an SSO
// sign-in: another device approves it, or the master password unlocks it.
func deviceApprovalView(cx *core.Scope, m *AppModel, p *DeviceApprovalPrompt) core.Node {
	if p.Waiting {
		return deviceApprovalWaitingView(cx, m, p)
	}
	opts, _ := m.Core.DeviceApprovalOptions()
	var buttons []core.Node
	if opts.OtherDevice {
		buttons = append(buttons, ui.Button{
			TestID:  "device-approval-approve",
			Text:    locales.ApproveFromOtherDevice(cx),
			Icon:    lucide.MonitorSmartphone,
			Variant: ui.ButtonPrimary,
			Size:    ui.SizeLarge,
			Busy:    func() bool { return p.Busy },
			Style:   core.Style{Width: core.Pct(100)},
			OnPress: m.startDeviceApproval,
		})
	}
	if opts.MasterPassword {
		buttons = append(buttons, ui.Button{
			TestID:   "device-approval-password",
			Text:     locales.UseMasterPassword(cx),
			Variant:  ui.ButtonSecondary,
			Size:     ui.SizeLarge,
			Disabled: func() bool { return p.Busy },
			Style:    core.Style{Width: core.Pct(100)},
			OnPress:  m.useMasterPasswordForApproval,
		})
	}
	buttons = append(buttons, ui.Button{
		TestID:  "device-approval-logout",
		Text:    locales.LogOut(cx),
		Variant: ui.ButtonGhost,
		Size:    ui.SizeLarge,
		Style:   core.Style{Width: core.Pct(100)},
		OnPress: func() { m.Logout(cx) },
	})
	return authScreen("device-approval-screen", []core.Node{
		core.View{
			Class: "items-center gap-2.5 pb-1",
			Children: []core.Node{
				avatar(func() string { return m.Prefs.Get().Email }, 56),
				core.Text{Class: "mt-1.5 text-[19px] font-semibold text-gv-fg text-center", Content: locales.DeviceApprovalTitle(cx)},
				core.Text{Class: "text-[12.5px] text-gv-fg2 text-center", Content: locales.DeviceApprovalSubtitle(cx)},
			},
		},
		core.Show{
			When: func() bool { return p.Error != "" },
			Then: func(cx *core.Scope) core.Node {
				return errorBanner("device-approval-error", func() string { return p.Error })
			},
		},
		core.View{
			Class: "gap-1",
			Children: []core.Node{
				ui.Checkbox{
					TestID:   "device-approval-remember",
					Text:     locales.RememberDevice(cx),
					Checked:  func() bool { return p.Remember },
					OnChange: m.rememberDevice,
					Disabled: func() bool { return p.Busy },
				},
				core.Text{Class: "text-[11.5px] text-gv-fg3", Content: locales.UncheckIfPublicDevice(cx)},
			},
		},
		core.View{Class: "gap-3", Children: buttons},
	}, locales.LockFootnote(cx))
}

// deviceApprovalWaitingView shows the fingerprint phrase while another
// device is asked to approve the sign-in.
func deviceApprovalWaitingView(cx *core.Scope, m *AppModel, p *DeviceApprovalPrompt) core.Node {
	return authScreen("device-approval-waiting-screen", []core.Node{
		core.View{
			Class: "items-center gap-2.5 pb-1",
			Children: []core.Node{
				core.View{
					Class:    "w-[56px] h-[56px] rounded-[16px] items-center justify-center bg-gv-fill border border-gv-line",
					Style:    core.Style{BorderCurve: core.BorderCurveContinuous},
					Children: []core.Node{icon(lucide.MonitorSmartphone(), 24, "text-gv-accent")},
				},
				core.Text{Class: "mt-1.5 text-[19px] font-semibold text-gv-fg text-center", Content: locales.DeviceApprovalWaitingTitle(cx)},
				core.Text{Class: "text-[12.5px] text-gv-fg2 text-center", Content: locales.DeviceApprovalWaitingDetail(cx)},
			},
		},
		core.View{
			Class: "items-center gap-1.5",
			Children: []core.Node{
				core.Text{Class: "text-[11.5px] text-gv-fg3", Content: locales.DeviceApprovalPhraseLabel(cx)},
				core.View{
					Class:    "px-3 py-2 rounded-[8px] bg-gv-fill border border-gv-line",
					Children: []core.Node{core.Text{TestID: "device-approval-phrase", Class: "text-[14px] font-medium text-gv-fg", Content: p.Phrase}},
				},
				core.Text{Class: "text-[11.5px] text-gv-fg3 text-center", Content: locales.DeviceApprovalPhraseHint(cx)},
			},
		},
		core.View{
			Class: "gap-2",
			Children: []core.Node{
				ui.Button{
					TestID:  "device-approval-cancel",
					Text:    locales.Cancel(cx),
					Variant: ui.ButtonSecondary,
					Size:    ui.SizeLarge,
					Style:   core.Style{Width: core.Pct(100)},
					OnPress: m.cancelDeviceApproval,
				},
			},
		},
	}, locales.LockFootnote(cx))
}
