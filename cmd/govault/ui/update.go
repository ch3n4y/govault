package ui

import (
	"fmt"
	"strings"
	"time"

	"github.com/ch3n4y/govault/cmd/govault/locales"
	"github.com/nsgo-dev/nsgo/base"
	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/ui"
	"github.com/nsgo-dev/nsgo/updater"
)

// UpdateService is the updater GoVault presents itself. NSGo's updater
// checks, downloads and installs without a window of its own, so GoVault
// shows what a check found, how far the download is and that the app
// restarts into the new version.
type UpdateService interface {
	// Find checks for a newer release and calls done with the answer, on the
	// UI thread.
	Find(background bool, done func(updater.Update))
	// Download downloads u and calls done with what failed, on the UI thread.
	Download(u updater.Update, done func(error))
	// Install installs the downloaded update and restarts GoVault, calling
	// done with what failed, on the UI thread.
	Install(done func(error))
	// Status is the updater's progress and its last check. Reading it while
	// the dialog shows tracks its changes.
	Status() UpdateStatus
}

// UpdateStatus is what the updater is doing and when it last checked.
type UpdateStatus struct {
	Phase  updater.Phase
	Loaded int64
	Total  int64
	// LastCheck is when the updater last checked, zero before its first
	// check, and CheckInterval how long automatic checks leave between them,
	// 0 for a day.
	LastCheck     time.Time
	CheckInterval time.Duration
}

// Fraction is the download's progress from 0 to 1, 0 when Total or Loaded is
// unknown.
func (s UpdateStatus) Fraction() float64 {
	if s.Total <= 0 || s.Loaded <= 0 {
		return 0
	}
	if s.Loaded >= s.Total {
		return 1
	}
	return float64(s.Loaded) / float64(s.Total)
}

// UpdateStage is what the update dialog shows.
type UpdateStage int

const (
	// UpdateChecking: the check is under way.
	UpdateChecking UpdateStage = iota
	// UpdateFound: a newer release is offered, with Update and Later.
	UpdateFound
	// UpdateUpToDate: the running version is the newest.
	UpdateUpToDate
	// UpdateDownloading: the package downloads, its progress in the dialog.
	UpdateDownloading
	// UpdateInstalling: the downloaded package installs and the app restarts.
	UpdateInstalling
	// UpdateFailed: the check, download or install stopped, or this copy
	// cannot install updates itself.
	UpdateFailed
)

// UpdateFailure says why an update stopped, for the dialog's message.
type UpdateFailure int

const (
	UpdateNoFailure UpdateFailure = iota
	// UpdateCheckFailed: the check for a newer release failed, as when
	// offline.
	UpdateCheckFailed
	// UpdateDownloadFailed: the package could not be downloaded or did not
	// match the signed release manifest.
	UpdateDownloadFailed
	// UpdateInstallFailed: the downloaded package could not be installed.
	UpdateInstallFailed
	// UpdateUnavailable: this copy cannot install updates itself, as a
	// development build or one a store updates.
	UpdateUnavailable
	// UpdateNeedsPage: the release lists no package this copy installs.
	UpdateNeedsPage
)

// UpdatePrompt is what the update dialog shows. Every change makes a new
// one, so the dialog redraws.
type UpdatePrompt struct {
	Stage   UpdateStage
	Version string
	Current string
	// Notes are the release's notes in the plain text the dialog shows.
	Notes string
	// Page is the release's page, which Open Release Page opens.
	Page string
	// Failure is why the update stopped, with Detail, what the updater said,
	// under its message.
	Failure UpdateFailure
	Detail  string
	// update is the release to download, kept for a retry.
	update updater.Update
}

// retryable reports whether the failure offers to try again.
func (p UpdatePrompt) retryable() bool {
	switch p.Failure {
	case UpdateCheckFailed, UpdateDownloadFailed, UpdateInstallFailed:
		return true
	}
	return false
}

// CheckForUpdates checks for a newer release now and shows what it finds:
// the release's notes and Update, that this is the newest version, or why
// the check failed. The Check for Updates menu item and the Settings button
// call it.
func (m *AppModel) CheckForUpdates() {
	if m.Hooks.Updates == nil {
		return
	}
	if p := m.Updates.Get(); p != nil && (p.Stage == UpdateDownloading || p.Stage == UpdateInstalling) {
		return
	}
	m.Updates.Set(&UpdatePrompt{Stage: UpdateChecking})
	m.Hooks.Updates.Find(false, func(u updater.Update) { m.answerUpdateCheck(u, false) })
}

// CheckForUpdatesInBackground checks without a dialog unless it finds a
// newer release, which the dialog offers, at most once per interval.
func (m *AppModel) CheckForUpdatesInBackground() {
	if m.Hooks.Updates == nil || m.Updates.Get() != nil || !m.updateCheckDue() {
		return
	}
	m.Hooks.Updates.Find(true, func(u updater.Update) { m.answerUpdateCheck(u, true) })
}

// StartUpdateChecks checks for a newer release in the background as the app
// starts and as the window comes back to the front, and every hour while it
// runs, at most once per interval.
func (m *AppModel) StartUpdateChecks(cx *core.Scope) {
	if m.Hooks.Updates == nil {
		return
	}
	cx.Effect(func() {
		if cx.Env().Lifecycle() != core.LifecycleActive {
			return
		}
		m.CheckForUpdatesInBackground()
	})
	var hourly func()
	hourly = func() {
		cx.AfterFunc(time.Hour, func() {
			m.CheckForUpdatesInBackground()
			hourly()
		})
	}
	hourly()
}

// updateCheckDue reports whether the last check is old enough for another:
// a day, or nsgo.yaml's updates.interval.
func (m *AppModel) updateCheckDue() bool {
	s := m.Hooks.Updates.Status()
	interval := s.CheckInterval
	if interval <= 0 {
		interval = 24 * time.Hour
	}
	return s.LastCheck.IsZero() || time.Since(s.LastCheck) >= interval
}

// answerUpdateCheck shows what a check found. A background check stays
// quiet unless it found a release to offer, and opens the window for it.
func (m *AppModel) answerUpdateCheck(u updater.Update, background bool) {
	if u.Shown {
		// The platform's own updater showed it, as Google Play's does.
		if !background {
			m.Updates.Set(nil)
		}
		return
	}
	switch {
	case u.Err != nil:
		if background {
			return
		}
		m.Updates.Set(&UpdatePrompt{Stage: UpdateFailed, Failure: UpdateCheckFailed, Detail: u.Err.Error()})
	case u.Managed == updater.ManagedDevelopment || u.Managed == updater.ManagedChannel || u.Managed == updater.ManagedStore:
		if background {
			return
		}
		m.Updates.Set(&UpdatePrompt{Stage: UpdateFailed, Failure: UpdateUnavailable, Current: u.Current})
	case !u.Found():
		if background {
			return
		}
		m.Updates.Set(&UpdatePrompt{Stage: UpdateUpToDate, Current: u.Current})
	case u.Size > 0:
		prompt := &UpdatePrompt{Stage: UpdateFound, Version: u.Version, Current: u.Current, Page: u.Page, update: u}
		if notes := u.Release.Notes.Markdown; notes != "" {
			prompt.Notes = plainNotes(notes)
		}
		m.Updates.Set(prompt)
		if background && m.Hooks.ShowUpdates != nil {
			m.Hooks.ShowUpdates()
		}
	default:
		// The release has nothing this copy installs itself: offer its page.
		if background {
			return
		}
		m.Updates.Set(&UpdatePrompt{Stage: UpdateFailed, Failure: UpdateNeedsPage, Version: u.Version, Page: u.Page})
	}
}

// StartUpdate downloads the release the dialog offers and installs it,
// which restarts GoVault into the new version.
func (m *AppModel) StartUpdate() {
	p := m.Updates.Get()
	if p == nil || p.Stage != UpdateFound {
		return
	}
	m.downloadUpdate(p)
}

// downloadUpdate downloads p's release and then installs it.
func (m *AppModel) downloadUpdate(p *UpdatePrompt) {
	downloading := *p
	downloading.Stage = UpdateDownloading
	downloading.Failure, downloading.Detail = UpdateNoFailure, ""
	m.Updates.Set(&downloading)
	m.Hooks.Updates.Download(p.update, func(err error) {
		if err != nil {
			m.Updates.Set(&UpdatePrompt{Stage: UpdateFailed, Failure: UpdateDownloadFailed, Detail: err.Error(), Version: p.Version, Current: p.Current, Page: p.Page, update: p.update})
			return
		}
		m.installUpdate(p)
	})
}

// installUpdate installs the downloaded release. NSGo restarts the app into
// the new version once it installed, so the dialog stays on Installing until
// the app goes.
func (m *AppModel) installUpdate(p *UpdatePrompt) {
	installing := *p
	installing.Stage = UpdateInstalling
	installing.Failure, installing.Detail = UpdateNoFailure, ""
	m.Updates.Set(&installing)
	m.Hooks.Updates.Install(func(err error) {
		if err != nil {
			m.Updates.Set(&UpdatePrompt{Stage: UpdateFailed, Failure: UpdateInstallFailed, Detail: err.Error(), Version: p.Version, Current: p.Current, Page: p.Page, update: p.update})
		}
	})
}

// retryUpdate tries what failed again: the check, the download of the
// release already found, or its install.
func (m *AppModel) retryUpdate() {
	p := m.Updates.Get()
	if p == nil || p.Stage != UpdateFailed {
		return
	}
	switch p.Failure {
	case UpdateCheckFailed:
		m.CheckForUpdates()
	case UpdateDownloadFailed:
		m.downloadUpdate(p)
	case UpdateInstallFailed:
		m.installUpdate(p)
	}
}

// DismissUpdate closes the dialog, unless the download or the install is
// under way: those run to their end.
func (m *AppModel) DismissUpdate() {
	p := m.Updates.Get()
	if p == nil || p.Stage == UpdateDownloading || p.Stage == UpdateInstalling {
		return
	}
	m.Updates.Set(nil)
}

// OpenUpdatePage opens the release's page in the browser, as a release that
// offers nothing this copy installs itself needs.
func (m *AppModel) OpenUpdatePage(cx *core.Scope) {
	p := m.Updates.Get()
	if p == nil || p.Page == "" {
		return
	}
	m.DismissUpdate()
	if m.Hooks.OpenURL != nil {
		m.Hooks.OpenURL(p.Page)
		return
	}
	if cx != nil {
		cx.OpenURL(p.Page, nil)
	}
}

// updateDialog is the update dialog, which shows over the window whatever
// the vault's state: GoVault updates before sign-in too.
func updateDialog(m *AppModel) core.Node {
	return core.Dynamic(func(cx *core.Scope) core.Node {
		p := m.Updates.Get()
		if p == nil {
			return nil
		}
		return updateDialogFor(cx, m, p)
	})
}

func updateDialogFor(cx *core.Scope, m *AppModel, p *UpdatePrompt) ui.Dialog {
	title, description := updateHeadline(cx, p)
	return ui.Dialog{
		TestID: "update-dialog",
		Open:   func() bool { return m.Updates.Get() != nil },
		OnOpenChange: func(open bool, _ base.Reason) {
			if !open {
				m.DismissUpdate()
			}
		},
		Title:       title,
		Description: description,
		Children:    updateBody(cx, m, p),
		Footer:      updateFooter(cx, m, p),
	}
}

// updateHeadline is the dialog's title and the line under it.
func updateHeadline(cx *core.Scope, p *UpdatePrompt) (title, description string) {
	switch p.Stage {
	case UpdateChecking:
		return locales.UpdateCheckingTitle(cx), locales.UpdateCheckingMessage(cx)
	case UpdateFound:
		return locales.UpdateAvailableTitle(cx, p.Version), locales.UpdateAvailableMessage(cx, p.Current)
	case UpdateUpToDate:
		return locales.UpdateUpToDateTitle(cx), locales.UpdateUpToDateTimeMessage(cx, p.Current)
	case UpdateDownloading:
		return locales.UpdateDownloadingTitle(cx, p.Version), ""
	case UpdateInstalling:
		return locales.UpdateInstallingTitle(cx, p.Version), locales.UpdateInstallingMessage(cx)
	default:
		return locales.UpdateFailedTitle(cx), updateFailureMessage(cx, p)
	}
}

func updateFailureMessage(cx *core.Scope, p *UpdatePrompt) string {
	switch p.Failure {
	case UpdateDownloadFailed:
		return locales.UpdateDownloadFailed(cx)
	case UpdateInstallFailed:
		return locales.UpdateInstallFailed(cx)
	case UpdateUnavailable:
		return locales.UpdateUnavailable(cx)
	case UpdateNeedsPage:
		return locales.UpdateNeedsPage(cx)
	default:
		return locales.UpdateCheckFailed(cx)
	}
}

// updateBody is what the dialog holds under its title: the spinner of a
// check or an install, the release's notes, the download's progress bar, or
// what the updater said when it failed.
func updateBody(cx *core.Scope, m *AppModel, p *UpdatePrompt) []core.Node {
	switch p.Stage {
	case UpdateChecking, UpdateInstalling:
		return []core.Node{ui.Spinner{TestID: "update-spinner", Size: 18, Label: locales.UpdateCheckingTitle(cx)}}
	case UpdateFound:
		if p.Notes == "" {
			return nil
		}
		return []core.Node{core.Scroll{
			TestID: "update-notes",
			Class:  "max-h-[220px]",
			Children: []core.Node{core.Text{
				Class:   "text-[12.5px] leading-[1.5] text-gv-fg2",
				Content: p.Notes,
			}},
		}}
	case UpdateDownloading:
		return []core.Node{updateProgressBar(cx, m, p)}
	case UpdateFailed:
		if p.Detail == "" {
			return nil
		}
		return []core.Node{core.Text{
			TestID:  "update-detail",
			Class:   "text-[12px] text-gv-fg2",
			Content: p.Detail,
		}}
	}
	return nil
}

// updateProgressBar is the download's bar and the bytes it has of the
// package: a bar sweeping while the size is still unknown.
func updateProgressBar(cx *core.Scope, m *AppModel, p *UpdatePrompt) core.Node {
	status := func() UpdateStatus { return m.Hooks.Updates.Status() }
	percent := func() int { return int(status().Fraction()*100 + 0.5) }
	label := func() string {
		s := status()
		if s.Total <= 0 {
			return locales.UpdateProgressUnknown(cx, byteSize(s.Loaded))
		}
		return locales.UpdateProgress(cx, byteSize(s.Loaded), byteSize(s.Total), fmt.Sprint(percent()))
	}
	return core.View{
		Class: "flex-col gap-2 pt-1",
		Children: []core.Node{
			ui.Progress{
				TestID:        "update-progress",
				LabelFunc:     label,
				Value:         func() float32 { return float32(percent()) },
				Indeterminate: func() bool { return status().Total <= 0 },
			},
			core.Text{
				TestID:      "update-progress-text",
				Class:       "text-[12px] text-gv-fg2 tabular-nums",
				ContentFunc: label,
			},
		},
	}
}

// updateFooter is the dialog's actions.
func updateFooter(cx *core.Scope, m *AppModel, p *UpdatePrompt) []core.Node {
	switch p.Stage {
	case UpdateFound:
		return []core.Node{
			ui.Button{TestID: "update-later", Text: locales.UpdateButtonLater(cx), Variant: ui.ButtonSecondary, OnPress: m.DismissUpdate},
			ui.Button{TestID: "update-install", Text: locales.UpdateButtonUpdate(cx), Variant: ui.ButtonPrimary, OnPress: m.StartUpdate},
		}
	case UpdateUpToDate:
		return []core.Node{
			ui.Button{TestID: "update-close", Text: locales.UpdateButtonClose(cx), Variant: ui.ButtonPrimary, OnPress: m.DismissUpdate},
		}
	case UpdateFailed:
		var footer []core.Node
		footer = append(footer, ui.Button{TestID: "update-close", Text: locales.UpdateButtonClose(cx), Variant: ui.ButtonSecondary, OnPress: m.DismissUpdate})
		if p.Page != "" {
			footer = append(footer, ui.Button{TestID: "update-release-page", Text: locales.UpdateButtonReleasePage(cx), Variant: ui.ButtonSecondary, OnPress: func() { m.OpenUpdatePage(cx) }})
		}
		if p.retryable() {
			footer = append(footer, ui.Button{TestID: "update-retry", Text: locales.UpdateButtonRetry(cx), Variant: ui.ButtonPrimary, OnPress: m.retryUpdate})
		}
		return footer
	}
	// A check, download or install under way has nothing to press: it runs
	// to its end.
	return nil
}

// byteSize writes a download's size as "4.2 MB", with the units the
// platform shows files in.
func byteSize(n int64) string {
	const unit = 1000
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for m := n / unit; m >= unit; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %cB", float64(n)/float64(div), "kMGTPE"[exp])
}

// plainNotes turns release notes in Markdown into the lines the dialog
// shows: headings and bullets kept as lines, bold, code and link marks
// removed.
func plainNotes(markdown string) string {
	var lines []string
	for _, line := range strings.Split(strings.ReplaceAll(markdown, "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(line)
		switch {
		case line == "":
			continue
		case strings.HasPrefix(line, "#"):
			line = strings.TrimSpace(strings.TrimLeft(line, "#"))
		case strings.HasPrefix(line, "- "), strings.HasPrefix(line, "* "):
			line = "• " + strings.TrimSpace(line[2:])
		}
		line = strings.NewReplacer("**", "", "__", "", "`", "").Replace(line)
		lines = append(lines, line)
	}
	return strings.Join(lines, "\n")
}
