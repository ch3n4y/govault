package ui

import (
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/ch3n4y/govault/internal/vaultcore/state"
	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/nsgotest"
	"github.com/nsgo-dev/nsgo/updater"
)

// fakeUpdates is GoVault's updater under the test's control: it answers a
// check with answer, and the test finishes the download and the install the
// dialog started.
type fakeUpdates struct {
	status *core.Signal[UpdateStatus]

	mu           sync.Mutex
	answer       updater.Update
	finds        []bool
	downloads    int
	installs     int
	downloadDone func(error)
	installDone  func(error)
}

func (f *fakeUpdates) Find(background bool, done func(updater.Update)) {
	f.mu.Lock()
	f.finds = append(f.finds, background)
	answer := f.answer
	f.mu.Unlock()
	done(answer)
}

func (f *fakeUpdates) Download(u updater.Update, done func(error)) {
	f.mu.Lock()
	f.downloads++
	f.downloadDone = done
	f.mu.Unlock()
	// As NSGo's updater does: the size is known before the first byte.
	f.status.Set(UpdateStatus{Phase: updater.PhaseDownloading, Total: u.Size})
}

func (f *fakeUpdates) Install(done func(error)) {
	f.mu.Lock()
	f.installs++
	f.installDone = done
	f.mu.Unlock()
}

func (f *fakeUpdates) Status() UpdateStatus { return f.status.Get() }

func (f *fakeUpdates) setAnswer(u updater.Update) {
	f.mu.Lock()
	f.answer = u
	f.mu.Unlock()
}

func (f *fakeUpdates) findCalls() []bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]bool(nil), f.finds...)
}

func (f *fakeUpdates) counts() (downloads, installs int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.downloads, f.installs
}

func (f *fakeUpdates) finishDownload(err error) {
	f.mu.Lock()
	done := f.downloadDone
	f.mu.Unlock()
	if done == nil {
		panic("no download under way")
	}
	done(err)
}

func (f *fakeUpdates) finishInstall(err error) {
	f.mu.Lock()
	done := f.installDone
	f.mu.Unlock()
	if done == nil {
		panic("no install under way")
	}
	done(err)
}

// newUpdateApp shows the window with GoVault's update dialog over fake, the
// vault locked: updates work before sign-in.
func newUpdateApp(t *testing.T, fake *fakeUpdates, lastCheck time.Time) (*nsgotest.App, *AppModel) {
	t.Helper()
	svc := newMockVaultService(state.StatusLocked)
	var m *AppModel
	app := nsgotest.Start(t, func(cx *core.Scope) core.Node {
		fake.status = core.NewSignal(cx, UpdateStatus{LastCheck: lastCheck})
		m = NewAppModel(cx, svc, PlatformHooks{Updates: fake})
		m.MainWinVisible.Set(true)
		return MainWindowView(cx, m)
	}, nsgotest.Size(1100, 900))
	return app, m
}

// updateAnswer is a check that found GoVault 0.10.8, with notes and a page.
func updateAnswer() updater.Update {
	return updater.Update{
		App:     "GoVault",
		Current: "0.10.7",
		Release: updater.Release{
			Version: "0.10.8",
			Build:   "0.10.8",
			Page:    "https://github.com/ch3n4y/govault/releases/tag/v0.10.8",
			Notes:   updater.Notes{Markdown: "- **Faster sync**: a sync that resumes\n- Fixed a crash on lock"},
		},
		Size: 10 << 20,
	}
}

// A check that finds a release offers it with its notes; Update downloads
// it with a progress bar that follows the bytes and then installs it.
func TestUpdateDialogShowsDownloadProgress(t *testing.T) {
	fake := &fakeUpdates{answer: updateAnswer()}
	app, m := newUpdateApp(t, fake, time.Now())

	app.Post(m.CheckForUpdates)
	app.WaitFor("id:update-dialog", 2*time.Second)
	app.WaitFor("text:GoVault 0.10.8 is available", 2*time.Second)
	app.WaitFor("text:You have GoVault 0.10.7.", 2*time.Second)
	app.WaitFor("text:• Faster sync: a sync that resumes", 2*time.Second)

	app.Press("id:update-install")
	app.WaitFor("id:update-progress", 2*time.Second)
	// Before the first bytes arrive the size is known and nothing is loaded.
	app.WaitFor("text:0 B of 10.5 MB downloaded (0%)", 2*time.Second)

	app.Post(func() {
		fake.status.Set(UpdateStatus{Phase: updater.PhaseDownloading, Loaded: 4 << 20, Total: 10 << 20})
	})
	app.WaitFor("text:4.2 MB of 10.5 MB downloaded (40%)", 2*time.Second)

	// The download finished: the dialog installs, which restarts the app.
	app.Post(func() { fake.finishDownload(nil) })
	app.WaitFor("text:Installing GoVault 0.10.8", 2*time.Second)
	app.WaitFor("id:update-spinner", 2*time.Second)
	if downloads, installs := fake.counts(); downloads != 1 || installs != 1 {
		t.Fatalf("downloads = %d, installs = %d, want 1 and 1", downloads, installs)
	}

	// Installing keeps the dialog, which the app's restart ends.
	app.Post(m.DismissUpdate)
	app.WaitUntil(2*time.Second, func() bool { return m.Updates.Get() != nil })
	if !app.Exists("id:update-dialog") {
		t.Fatal("the dialog closed while installing")
	}
	app.Post(func() { fake.finishInstall(nil) })
}

// A download that fails says so, keeps the release and offers Try Again,
// which downloads it again.
func TestUpdateDownloadFailureOffersRetry(t *testing.T) {
	fake := &fakeUpdates{answer: updateAnswer()}
	app, m := newUpdateApp(t, fake, time.Now())

	app.Post(m.CheckForUpdates)
	app.WaitFor("id:update-install", 2*time.Second)
	app.Press("id:update-install")
	app.Post(func() { fake.finishDownload(errors.New("no route to the release")) })
	app.WaitFor("text:Update Failed", 2*time.Second)
	app.WaitFor("text:no route to the release", 2*time.Second)

	app.Press("id:update-retry")
	app.WaitFor("id:update-progress", 2*time.Second)
	if downloads, _ := fake.counts(); downloads != 2 {
		t.Fatalf("downloads = %d, want 2", downloads)
	}
	app.Post(func() { fake.finishDownload(nil) })
	app.WaitFor("text:Installing GoVault 0.10.8", 2*time.Second)
}

// A check that finds nothing newer says the version is the newest, and the
// dialog closes with Close.
func TestUpdateDialogUpToDate(t *testing.T) {
	fake := &fakeUpdates{answer: updater.Update{App: "GoVault", Current: "0.10.7"}}
	app, m := newUpdateApp(t, fake, time.Now())

	app.Post(m.CheckForUpdates)
	app.WaitFor("text:You're Up to Date", 2*time.Second)
	app.WaitFor("text:GoVault 0.10.7 is the newest version.", 2*time.Second)
	app.Press("id:update-close")
	app.WaitForGone("id:update-dialog", 2*time.Second)
}

// A check that fails says so and offers Try Again, which checks again.
func TestUpdateCheckFailureOffersRetry(t *testing.T) {
	fake := &fakeUpdates{answer: updater.Update{Err: errors.New("offline")}}
	app, m := newUpdateApp(t, fake, time.Now())

	app.Post(m.CheckForUpdates)
	app.WaitFor("text:GoVault could not check for a newer version.", 2*time.Second)
	app.WaitFor("text:offline", 2*time.Second)

	fake.setAnswer(updater.Update{App: "GoVault", Current: "0.10.7"})
	app.Press("id:update-retry")
	app.WaitFor("text:You're Up to Date", 2*time.Second)
	if finds := fake.findCalls(); len(finds) != 2 || finds[0] || finds[1] {
		t.Fatalf("find calls = %v, want two checks the user asked for", finds)
	}
}

// The background check runs when the last one is a day old and stays quiet
// while nothing newer is found.
func TestUpdateBackgroundCheckRunsOncePerInterval(t *testing.T) {
	fake := &fakeUpdates{answer: updater.Update{App: "GoVault", Current: "0.10.7"}}
	app, m := newUpdateApp(t, fake, time.Now().Add(-25*time.Hour))

	app.Post(m.CheckForUpdatesInBackground)
	app.WaitUntil(2*time.Second, func() bool { return len(fake.findCalls()) == 1 })
	if finds := fake.findCalls(); !finds[0] {
		t.Fatal("the background check was asked for as a check the user asked for")
	}
	if m.Updates.Get() != nil {
		t.Fatalf("the dialog opened for a check that found nothing newer: %+v", m.Updates.Get())
	}

	// A check made now is not due again.
	app.Post(func() { fake.status.Set(UpdateStatus{LastCheck: time.Now()}) })
	app.Post(m.CheckForUpdatesInBackground)
	app.WaitUntil(2*time.Second, func() bool { return len(fake.findCalls()) == 1 })
}

// A background check that finds a release offers it in the dialog and opens
// the window for it.
func TestUpdateBackgroundCheckOffersNewRelease(t *testing.T) {
	fake := &fakeUpdates{answer: updateAnswer()}
	svc := newMockVaultService(state.StatusLocked)
	var m *AppModel
	shown := make(chan struct{}, 1)
	app := nsgotest.Start(t, func(cx *core.Scope) core.Node {
		fake.status = core.NewSignal(cx, UpdateStatus{})
		m = NewAppModel(cx, svc, PlatformHooks{Updates: fake, ShowUpdates: func() { shown <- struct{}{} }})
		m.MainWinVisible.Set(true)
		return MainWindowView(cx, m)
	}, nsgotest.Size(1100, 900))

	app.Post(m.CheckForUpdatesInBackground)
	app.WaitFor("text:GoVault 0.10.8 is available", 2*time.Second)
	select {
	case <-shown:
	default:
		t.Fatal("the window was not asked to show the offer")
	}
}

// Sizes read as the units a download shows, and notes lose their Markdown.
func TestUpdateFormatting(t *testing.T) {
	for _, tc := range []struct {
		n    int64
		want string
	}{
		{512, "512 B"},
		{10 << 20, "10.5 MB"},
		{4 << 20, "4.2 MB"},
		{10452259, "10.5 MB"},
	} {
		if got := byteSize(tc.n); got != tc.want {
			t.Errorf("byteSize(%d) = %q, want %q", tc.n, got, tc.want)
		}
	}
	if got, want := plainNotes("## 0.10.8\n- **Faster** `sync`\n\n* Fixed\n"), "0.10.8\n• Faster sync\n• Fixed"; got != want {
		t.Errorf("plainNotes = %q, want %q", got, want)
	}
}
