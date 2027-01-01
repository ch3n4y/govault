package main

import (
	"context"
	_ "embed"
	"errors"
	"path/filepath"
	"runtime"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/desktop"
	"github.com/nsgo-dev/nsgo/ui"
	"github.com/nsgo-dev/nsgo/updater"

	"github.com/ch3n4y/govault/cmd/govault/clitool"
	"github.com/ch3n4y/govault/cmd/govault/locales"
	govaultui "github.com/ch3n4y/govault/cmd/govault/ui"
	"github.com/ch3n4y/govault/internal/vaultcore/keyring"
	"github.com/ch3n4y/govault/internal/vaultcore/state"
	"github.com/ch3n4y/govault/internal/vaultcore/store"
)

// trayTemplatePNG is the app icon shield and keyhole as a 32x36 template
// image, drawn 18 points tall in the menu bar colors.
//
//go:embed assets/TrayTemplate.png
var trayTemplatePNG []byte

// trayColorPNG is the app icon at 64x64 for the Windows notification area,
// which draws icons as they are, so a black template glyph would vanish on
// a dark taskbar.
//
//go:embed assets/TrayIcon.png
var trayColorPNG []byte

type credentialStores struct {
	secrets store.SecretStore
	ring    func() (keyring.Store, error)
	warning error
}

type DesktopShell struct {
	ready        *core.Signal[bool]
	startupError *core.Signal[string]
	retry        func()
	placement    *govaultui.WindowState
	scope        *core.Scope
	dataDir      string
	clipboard    *ClipboardAdapter
	favicons     *govaultui.FaviconStore
	sshAgent     *sshAgentHost
	service      *state.Service
	model        *govaultui.AppModel
	bridge       *cliBridge

	mainWin     *desktop.Window
	windowScope *core.Scope
	winTrack    *govaultui.WindowTracker
	trayScope   *core.Scope
	tray        trayIcon
	// newTray adds the tray icon; tests record it instead.
	newTray func(cx *core.Scope, opts desktop.TrayOptions) trayIcon
}

func NewDesktopShell(app *core.Scope, demoMode bool) *DesktopShell {
	desktop.SetShutdownMode(app, desktop.ShutdownOnExplicit)
	if demoMode {
		return newDemoShell(app)
	}

	dataDir := ensureDataDir(app)
	clip := NewClipboardAdapter(app)
	shell := &DesktopShell{
		scope:     app,
		dataDir:   dataDir,
		clipboard: clip,
		sshAgent:  newSSHAgentHost(runtime.GOOS, dataDir),
	}
	shell.bridge = newCLIBridge(shell, dataDir)
	if cacheDir := app.CacheDir(); cacheDir != "" {
		shell.favicons = govaultui.NewFaviconStore(govaultui.FaviconStoreConfig{CacheDir: filepath.Join(cacheDir, "icons")})
	}

	tempPrefs := core.NewPersisted(app, govaultui.DefaultPrefsKey, govaultui.DefaultUserPrefs(), core.PersistOptions{Version: 1})
	initialPrefs := govaultui.EnsureDeviceID(tempPrefs)

	if initialPrefs.Language != "" {
		app.SetLocale(initialPrefs.Language)
	}
	shell.placement = initialPrefs.MainWindow
	shell.ready = core.NewSignal(app, false)
	shell.startupError = core.NewSignal(app, "")
	own, ctx := app.Secrets(), app.Context()
	shell.retry = func() {
		shell.initialize(func() (func(), error) {
			attempt, cancel := context.WithCancel(ctx)
			stores, err := platformSecrets(attempt, own, dataDir)
			if err != nil {
				cancel()
				return nil, err
			}
			complete, err := shell.prepare(initialPrefs, stores)
			if err != nil {
				cancel()
				return nil, err
			}
			return func() { app.Cleanup(cancel); complete() }, nil
		})
	}
	desktop.OnReopen(app, shell.OpenMainWindow)
	if !desktop.LaunchedAtLogin(app) || !initialPrefs.ShowTrayIcon {
		shell.OpenMainWindow()
	}
	shell.retry()
	return shell
}

// The worker must finish installing and migrating before any vault action
// or menu is available. A failed attempt leaves only Retry and Quit.
func (s *DesktopShell) initialize(prepare func() (func(), error)) {
	s.startupError.Set("")
	go func() {
		complete, err := prepare()
		s.scope.Post(func() {
			if err != nil {
				s.startupError.Set(err.Error())
				s.OpenMainWindow()
				return
			}
			complete()
			s.ready.Set(true)
			if s.bridge != nil && s.model != nil {
				s.bridge.Start(s.model.Prefs.Get().CLIIntegrationEnabled())
			}
		})
	}()
}

func (shell *DesktopShell) prepare(initialPrefs govaultui.UserPrefs, stores credentialStores) (func(), error) {
	app, dataDir := shell.scope, shell.dataDir
	ownSecrets, localUnlockStore := stores.secrets, stores.ring
	keychain := NewBiometricSecretStore(ownSecrets, newHardwareKeychain())
	var secrets store.SecretStore = keychain
	var session *sessionKeys
	if runtime.GOOS == "windows" {
		session = &sessionKeys{credentials: keychain.fallback}
		secrets = session
	}
	accounts := append([]govaultui.AccountSnapshotMeta{}, ListAccountSnapshots(dataDir)...)
	meta := govaultui.PreferredSnapshot(accounts, initialPrefs.AccountID)
	accountID := initialPrefs.AccountID
	if meta != nil {
		accountID = meta.AccountID
	}

	svc, err := state.NewService(state.ServiceConfig{
		LocalUnlockStore: localUnlockStore,
		Store:            store.NewFileStore(dataDir),
		Secrets:          secrets,
		AccountID:        accountID,
		DeviceID:         initialPrefs.DeviceID,
		DeviceName:       "GoVault Desktop",
		DeviceType:       deviceTypeForOS(),
		OnStatusChange: func(st state.LockStatus, attempt uint64) {
			if shell.service.AuthAttempt() != attempt {
				return
			}
			if st != state.StatusUnlocked {
				if m := shell.model; m != nil {
					m.RevokePending()
				}
				if st == state.StatusLocked {
					shell.sshAgent.Lock()
				} else {
					shell.sshAgent.Clear()
				}
			}
			app.Post(func() {
				if shell.model == nil || shell.service.Status() != st || shell.service.AuthAttempt() != attempt {
					return
				}
				if st != state.StatusUnlocked {
					if shell.model.LockState.Get() != st {
						shell.model.ServiceLeftUnlocked(st)
					}
					return
				}
				if !shell.model.AddingAccount.Get() {
					shell.model.LockState.Set(st)
				}
				_ = shell.service.StartRealtime(context.Background())
			})
			// Revoke the shared CLI session and publish the new state on a
			// serialized background task after local lock/UI cleanup above.
			if shell.bridge != nil {
				shell.bridge.ServiceChanged(st)
			}
		},
		OnVaultUpdated: func() {
			attempt := shell.service.AuthAttempt()
			app.Post(func() {
				if shell.model != nil && shell.service.AuthAttempt() == attempt && shell.model.LockState.Get() == state.StatusUnlocked {
					shell.model.RefreshVaultData()
				}
			})
		},
	})
	if err != nil {
		return nil, err
	}
	for _, a := range accounts {
		if err := svc.LoadTrustedServer(a.AccountID); err != nil {
			if errors.Is(err, errBrokerUnavailable) {
				return nil, err
			}
			stores.warning = errors.Join(stores.warning, err)
		}
	}
	return func() {
		app.Effect(func() { keychain.SetPrompt(locales.For(app).KeychainPromptReason()) })
		if session != nil {
			app.Cleanup(session.Clear)
		}
		shell.service = svc

		hooks := shell.platformHooks(secrets)
		hooks.LocalUnlock = svc
		hooks.InitialAccounts = accounts
		hooks.BiometricHardwareBound = keychain.HardwareBound
		if session != nil {
			session.hello = platformHelloStore(svc.TrustedServerURL)
			if h := session.hello; h != nil {
				hooks.EnrollHello = func(id string, attempt uint64, reason string) error {
					return svc.EnrollUserKey(id, attempt, func(raw []byte, commit func(func() error) error) error { return h.enroll(id, raw, reason, commit) })
				}
				hooks.UnlockHello = h.unlock
				hooks.HasPersistentHello = h.hasReceipt
			}
			hooks.SessionKeyAvailable = session.Has
			hooks.ClearSessionKey = session.Clear
		}
		hooks.ListAccounts = func() []govaultui.AccountSnapshotMeta { return ListAccountSnapshots(dataDir) }
		hooks.SwitchAccount = svc.SwitchAccount
		hooks.ClearSessionEnrollment = svc.ClearSessionEnrollment
		hooks.SetAccountBiometric = svc.SetAccountBiometric
		hooks.VerifyMasterPassword = func(accountID string, password []byte) error {
			return VerifyMasterPasswordOffline(dataDir, accountID, password)
		}

		shell.model = govaultui.NewAppModel(app, svc, hooks)
		if meta != nil {
			shell.model.ApplySnapshotMeta(meta)
		}
		if session != nil && session.hello != nil && accountID != "" && session.hello.hasReceipt(accountID) {
			shell.model.UpdatePrefs(func(p govaultui.UserPrefs) govaultui.UserPrefs {
				if p.AccountID == accountID {
					p.PersistentHello = true
					p.BiometricEnabled = true
				}
				return p
			})
		}
		shell.finishSetup()
		if stores.warning != nil {
			shell.OpenMainWindow()
			app.Post(func() { shell.model.ShowToast(ui.ToastError, locales.KeychainIncomplete(app), stores.warning.Error()) })
		}
	}, nil
}

func (s *DesktopShell) platformHooks(secrets store.SecretStore) govaultui.PlatformHooks {
	app := s.scope
	hooks := govaultui.PlatformHooks{
		Secrets:              secrets,
		CopySecret:           s.clipboard.CopySecret,
		CopyPlain:            s.clipboard.CopyPlain,
		IsClipboardConcealed: s.clipboard.IsConcealed,
		SetLaunchAtLogin: func(on bool) {
			desktop.SetLaunchAtLogin(app, on)
		},
		SetDockVisible: func(on bool) {
			if runtime.GOOS == "darwin" {
				desktop.SetDockVisible(app, on)
			}
		},
		SetTrayVisible:     s.SetTrayVisible,
		ReleaseSecureInput: ReleaseSecureInput,
		OnCLIIntegrationChanged: func(on bool) {
			if s.bridge != nil {
				s.bridge.SetEnabled(on)
			}
		},
		SleepLockSupported: sleepLockSupported,
		Favicons:           s.favicons,
		Updates:            desktopUpdates{scope: app},
		ShowUpdates:        s.OpenMainWindow,
	}
	if s.sshAgent != nil {
		hooks.SSHAgent = s.sshAgent
		hooks.ShowSSHApproval = s.OpenMainWindow
	}
	if runtime.GOOS == "darwin" {
		if tool, err := clitool.New(); err == nil {
			hooks.CommandLineTool = tool
		}
	}
	return hooks
}

func (s *DesktopShell) finishSetup() {
	app := s.scope
	shell := s
	clip := s.clipboard

	installApplicationMenu(app, runtime.GOOS, shell.checkForUpdates, shell.accountMenu)
	shell.model.StartUpdateChecks(app)

	p := shell.model.Prefs.Get()
	shell.restoreHiddenDock()
	shell.SetTrayVisible(p.ShowTrayIcon)
	shell.model.BindGlobalShortcut(app, shell.toggleMainWindow)

	if shell.ready == nil {
		desktop.OnReopen(app, shell.OpenMainWindow)
	}

	app.Effect(func() {
		if app.Env().Lifecycle() != core.LifecycleActive {
			ReleaseSecureInput(true)
		}
	})

	if stop, err := startSleepLockListener(func() {
		app.Post(func() { shell.model.LockOnSystemEvent() })
	}); err == nil {
		app.Cleanup(stop)
	}

	if stop, err := startMouseNavigation(
		func() { app.Post(shell.model.GoBackFromSystem) },
		func() { app.Post(shell.model.GoForwardFromSystem) },
	); err == nil {
		app.Cleanup(stop)
	}

	app.Cleanup(func() {
		if shell.winTrack != nil {
			shell.winTrack.Flush()
		}
		if shell.bridge != nil {
			shell.bridge.Shutdown()
		}
		clip.ClearOnQuit()
		shell.removeTray()
	})

	if shell.ready == nil && (!desktop.LaunchedAtLogin(app) || !p.ShowTrayIcon) {
		shell.OpenMainWindow()
	}
}

func (s *DesktopShell) trayMenu() []desktop.MenuItem {
	unlocked := s.model.LockState.Get() == state.StatusUnlocked
	offline := s.model.SyncState.Get() == govaultui.SyncOffline
	msgs := locales.For(s.scope)
	items := []desktop.MenuItem{
		{Label: msgs.OpenGoVault(), OnSelect: s.OpenMainWindow},
		{Label: msgs.CheckForUpdatesMenu(), OnSelect: s.checkForUpdates},
		{Separator: true},
		{
			Label:    msgs.SyncNowMenu(),
			Disabled: !unlocked || offline,
			OnSelect: func() { s.model.SyncNow(false) },
		},
	}
	if unlocked {
		items = append(items, desktop.MenuItem{
			Label:    msgs.LockNow(),
			OnSelect: s.model.Lock,
		})
	}
	if accounts := s.accountMenu(); accounts != nil {
		items = append(items, desktop.MenuItem{Label: msgs.Account(), Items: accounts})
	}
	items = append(items,
		desktop.MenuItem{Separator: true},
		desktop.MenuItem{Label: msgs.QuitGoVault(), OnSelect: s.scope.Quit},
	)
	return items
}

func (s *DesktopShell) accountMenu() []desktop.MenuItem {
	items := s.model.AccountMenuItems()
	for i := range items {
		if selected := items[i].OnSelect; selected != nil {
			items[i].OnSelect = func() {
				s.OpenMainWindow()
				selected()
			}
		}
	}
	return items
}

func (s *DesktopShell) toggleMainWindow() {
	cx := s.windowScope
	if cx != nil && s.mainWin.Visible() && !desktop.Minimized(cx) && cx.Env().Lifecycle() == core.LifecycleActive {
		if cx.Env().OS() != core.OSMacOS && !s.model.Prefs.Get().ShowTrayIcon {
			desktop.MinimizeWindow(cx)
		} else {
			s.mainWin.Hide()
			s.restoreHiddenDock()
		}
		return
	}
	s.OpenMainWindow()
	s.scope.Post(s.model.FocusShortcutTarget)
}

// LaunchServices can promote a running accessory app when reopening its bundle.
func (s *DesktopShell) restoreHiddenDock() {
	if s.model == nil {
		return
	}
	p := s.model.Prefs.Get()
	if p.HideDockIcon && p.ShowTrayIcon && s.model.Hooks.SetDockVisible != nil {
		s.model.Hooks.SetDockVisible(false)
	}
}

func (s *DesktopShell) OpenMainWindow() {
	s.restoreHiddenDock()
	if s.mainWin != nil && !s.mainWin.Closed() {
		s.mainWin.Focus()
		return
	}

	placement := s.placement
	if s.model != nil {
		placement = s.model.Prefs.Get().MainWindow
	}
	frame, width, height, maximize := govaultui.MainWindowPlacement(placement)
	track := govaultui.NewWindowTracker(func(st govaultui.WindowState) {
		if s.model != nil {
			s.model.SaveMainWindow(st)
		}
	}, s.scope.Post)
	s.winTrack = track
	s.mainWin = desktop.OpenWindow(s.scope, desktop.WindowOptions{
		Title:  "GoVault",
		Key:    "main",
		Width:  width,
		Height: height,
		Frame:  frame,
		Constraints: desktop.WindowConstraints{
			MinWidth:  govaultui.MainWindowMinWidth,
			MinHeight: govaultui.MainWindowMinHeight,
		},
	}, func(cx *core.Scope) core.Node {
		s.windowScope = cx
		cx.Cleanup(func() { s.windowScope = nil })
		win := desktop.CurrentWindow(cx)
		if runtime.GOOS != "darwin" {
			desktop.SetMenuBar(cx, desktop.MenuBarAutoHide)
		}
		cx.Effect(func() {
			track.Observe(desktop.Frame(cx), desktop.Maximized(cx), desktop.FullScreen(cx))
		})
		if maximize {
			cx.Post(func() {
				if !desktop.Maximized(cx) {
					desktop.ToggleMaximize(cx)
				}
			})
		}
		cx.Effect(func() {
			if s.ready != nil && !s.ready.Get() {
				return
			}
			vis := win.Visible() && !desktop.Minimized(cx)
			s.model.SetMainWindowVisible(vis)
		})
		cx.Effect(func() {
			if cx.Env().Lifecycle() != core.LifecycleActive {
				ReleaseSecureInput(true)
			}
		})
		win.OnClosing(cx, func(ev *desktop.WindowClosing) {
			if s.model == nil {
				s.scope.Quit()
				return
			}
			if s.model.EditMode.Get() && s.model.EditDirty.Get() {
				ev.Cancel()
				s.model.GuardDirty(cx, func() {
					win.Close()
				})
			}
		})
		cx.Cleanup(func() {
			track.Flush()
			if s.model != nil {
				s.model.SetMainWindowVisible(false)
			}
			s.restoreHiddenDock()
		})
		if s.ready == nil {
			return govaultui.MainWindowView(cx, s.model)
		}
		return core.Dynamic(func(cx *core.Scope) core.Node {
			if s.ready.Get() {
				return core.Func(func(cx *core.Scope) core.Node { return govaultui.MainWindowView(cx, s.model) })
			}
			return s.startupView(cx)
		})
	})
	desktop.SetMainWindow(s.scope, s.mainWin)
}

func (s *DesktopShell) SetTrayVisible(on bool) {
	mode := desktop.ShutdownOnExplicit
	if !on && runtime.GOOS != "darwin" {
		mode = desktop.ShutdownOnLastWindowClose
	}
	desktop.SetShutdownMode(s.scope, mode)
	if on == (s.trayScope != nil) {
		return
	}
	if !on {
		s.removeTray()
		return
	}
	// NSGo gives a new scope, and a tray icon, to the owner running as they
	// are made, not to the scope they are made from. The Settings switch
	// runs under its own row, which a re-render of Settings disposes, so
	// the scope is made under the app scope and the icon under that scope.
	s.scope.Run(func() { s.trayScope = s.scope.Child() })
	icon, template := trayColorPNG, false
	if runtime.GOOS == "darwin" {
		icon, template = trayTemplatePNG, true
	}
	opts := desktop.TrayOptions{
		Icon:     icon,
		Template: template,
		Tooltip:  "GoVault",
		OnClick:  s.OpenMainWindow,
		Menu:     s.trayMenu,
	}
	newTray := s.newTray
	if newTray == nil {
		newTray = addTray
	}
	scope := s.trayScope
	scope.Run(func() { s.tray = newTray(scope, opts) })
}

type trayIcon interface{ Remove() }

func addTray(cx *core.Scope, opts desktop.TrayOptions) trayIcon {
	if tr := desktop.NewTray(cx, opts); tr != nil {
		return tr
	}
	return nil
}

func (s *DesktopShell) removeTray() {
	if s.tray != nil {
		s.tray.Remove()
		s.tray = nil
	}
	if s.trayScope != nil {
		s.trayScope.Dispose()
		s.trayScope = nil
	}
}

// checkForUpdates checks for a newer release from the menu, showing the
// window the update dialog appears in.
func (s *DesktopShell) checkForUpdates() {
	s.OpenMainWindow()
	s.model.CheckForUpdates()
}

// desktopUpdates is GoVault's update dialog over NSGo's updater: the dialog
// shows what a check found and how far the download is, which the updater
// itself has no window for.
type desktopUpdates struct{ scope *core.Scope }

func (u desktopUpdates) Find(background bool, done func(updater.Update)) {
	updater.Find(u.scope, background, done)
}

func (u desktopUpdates) Download(update updater.Update, done func(error)) {
	updater.Download(u.scope, update, done)
}

func (u desktopUpdates) Install(done func(error)) { updater.Install(u.scope, done) }

func (u desktopUpdates) Status() govaultui.UpdateStatus {
	s := core.UpdaterStatus(u.scope)
	return govaultui.UpdateStatus{Phase: s.Phase, Loaded: s.Loaded, Total: s.Total, LastCheck: s.LastCheck, CheckInterval: s.CheckInterval}
}

func (s *DesktopShell) startupView(cx *core.Scope) core.Node {
	body := []core.Node{core.Text{Content: locales.KeychainPreparing(cx)}}
	if message := s.startupError.Get(); message != "" {
		body = []core.Node{
			core.Text{Content: locales.KeychainUnavailable(cx), Class: "font-semibold"},
			core.Text{Content: message, Class: "text-center"},
			core.Text{Content: locales.KeychainRetry(cx), Class: "text-center"},
			ui.Button{TestID: "keychain-retry", Text: locales.UpdateButtonRetry(cx), OnPress: s.retry},
		}
	}
	return core.View{TestID: "keychain-startup", Class: "flex-1 items-center justify-center gap-3 px-12", Children: body}
}
