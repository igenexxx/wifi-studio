package ui

import (
	"context"
	"time"

	"wifi-studio/internal/config"
	"wifi-studio/internal/fb"
	"wifi-studio/internal/input"
	"wifi-studio/internal/wifiengine"
)

const (
	frameInterval = 55 * time.Millisecond
	toastTicks    = 36
)

// App coordinates the 320x170 CardputerZero wifi-studio UI state machine and render loop.
type App struct {
	engine *wifiengine.Engine
	canvas *fb.Canvas
	keys   input.Reader
	beeper audioBeeper

	Chrome      ChromeState
	Home        HomeState
	Missions    MissionState
	Spectrum    SpectrumState
	Radar       RadarState
	Foxhunt     FoxhuntState
	Link        LinkState
	Saved       SavedState
	Set         SettingsState
	IEForensics IEForensicsState
	WIDS        WIDSState
	LAN         LANState
	Motion      MotionState
	NetTools    NetToolsState
	Heatmap     HeatmapState

	snap wifiengine.EngineSnapshot
	quit bool
}

// NewApp constructs a wifi-studio UI coordinator with injected engine, canvas, input, and settings.
func NewApp(eng *wifiengine.Engine, canvas *fb.Canvas, keys input.Reader, cfg config.Settings, cfgPath string) *App {
	cfg.Sanitize()
	a := &App{
		engine: eng,
		canvas: canvas,
		keys:   keys,
		Chrome: ChromeState{
			Tab: TabHome,
		},
		Set: SettingsState{
			Settings:   cfg,
			ConfigPath: cfgPath,
		},
		NetTools: NetToolsState{
			Mode:      NetToolPing,
			TargetBuf: "192.168.1.1",
		},
	}
	a.RefreshSnapshot()
	a.reloadSaved()
	return a
}

// RefreshSnapshot pulls the latest concurrency-safe EngineSnapshot and updates spectrum waterfall history.
func (a *App) RefreshSnapshot() {
	if a.engine == nil {
		return
	}
	snap := a.engine.Snapshot()
	a.snap = snap
	a.Chrome.SimMode = snap.Adapter.IsSim
	if snap.Adapter.GatewayIP != "" && a.NetTools.TargetBuf == "192.168.1.1" && !a.NetTools.EditMode {
		a.NetTools.mu.Lock()
		if a.NetTools.Mode == NetToolPing {
			a.NetTools.TargetBuf = snap.Adapter.GatewayIP
		}
		a.NetTools.mu.Unlock()
	}
	a.recordWaterfallRow(snap)
}

// Run executes the non-blocking 55 ms UI event and render loop until context cancellation or quit.
func (a *App) Run(ctx context.Context) error {
	ticker := time.NewTicker(frameInterval)
	defer ticker.Stop()

	var keyCh <-chan input.KeyAction
	var evCh <-chan input.KeyEvent
	if er, ok := a.keys.(input.EventReader); ok {
		evCh = er.KeyEvents()
	} else if a.keys != nil {
		keyCh = a.keys.Events()
	}

	a.RefreshSnapshot()
	a.Render(a.canvas)
	_ = a.canvas.Flush()

	for !a.quit {
		select {
		case <-ctx.Done():
			return nil
		case ev, ok := <-evCh:
			if ok {
				a.HandleEvent(ctx, ev)
				a.RefreshSnapshot()
				a.Render(a.canvas)
				_ = a.canvas.Flush()
			}
		case k, ok := <-keyCh:
			if ok {
				a.HandleKey(ctx, k)
				a.RefreshSnapshot()
				a.Render(a.canvas)
				_ = a.canvas.Flush()
			}
		case <-ticker.C:
			if a.Chrome.ToastTicks > 0 {
				a.Chrome.ToastTicks--
			}
			a.RefreshSnapshot()
			a.tickAudio()
			a.Render(a.canvas)
			_ = a.canvas.Flush()
		}
	}
	return nil
}

// SetTab switches screens while resetting transient overlays and initializing screen context.
func (a *App) SetTab(t Tab) {
	a.Chrome.ExitConfirm = false
	a.Chrome.DisclaimerOpen = false
	a.Chrome.PendingAction = nil
	a.Radar.ActionSheet = false
	a.Radar.Inspecting = false
	a.Saved.ConfirmDelete = false
	a.Saved.Inspecting = false
	clear(a.Saved.Selected)
	a.LAN.mu.Lock()
	a.LAN.Inspecting = false
	a.LAN.mu.Unlock()
	a.NetTools.mu.Lock()
	a.NetTools.EditMode = false
	a.NetTools.mu.Unlock()
	a.Chrome.Tab = t
	a.onTabEntered(t)
}

// ShouldQuit reports whether the user requested application exit.
func (a *App) ShouldQuit() bool { return a.quit }

// HandleEvent routes a Shift-aware KeyEvent (supporting QWERTY typing in Pocket Net-Tools).
func (a *App) HandleEvent(ctx context.Context, ev input.KeyEvent) {
	if a.Chrome.Tab == TabNetTools && !a.Chrome.HelpOpen && !a.Chrome.DisclaimerOpen && !a.Chrome.ExitConfirm && a.isNetToolsEditing() {
		a.handleNetToolsEvent(ctx, ev)
		return
	}
	if ev.Action != input.KeyNone {
		a.HandleKey(ctx, ev.Action)
	}
}

// HandleKey routes one CardputerZero KeyAction.
func (a *App) HandleKey(ctx context.Context, k input.KeyAction) {
	if k == input.KeyQuit {
		a.quit = true
		return
	}
	if a.Chrome.HelpOpen {
		a.handleHelpKey(k)
		return
	}
	if a.Chrome.DisclaimerOpen {
		a.handleDisclaimerKey(k)
		return
	}
	if k == input.KeyH {
		a.Chrome.HelpOpen = true
		a.Chrome.HelpPage = 0
		return
	}
	if k == input.KeyR && a.Chrome.SimMode {
		a.cycleSimScene()
		return
	}
	if a.Chrome.ExitConfirm {
		if k == input.KeyEnter || k == input.KeyBack {
			a.quit = true
		} else {
			a.Chrome.ExitConfirm = false
		}
		return
	}
	if k == input.KeyBack {
		a.handleBackKey()
		return
	}
	a.dispatchTabKey(ctx, k)
}

func (a *App) handleBackKey() {
	switch a.Chrome.Tab {
	case TabRadar:
		if a.Radar.Inspecting {
			a.Radar.Inspecting = false
			return
		}
		if a.Radar.ActionSheet {
			a.Radar.ActionSheet = false
			return
		}
	case TabMissions:
		if a.missionStage() != StageMenu {
			a.setMissionStage(StageMenu)
			return
		}
	case TabSaved:
		if a.handleSavedBack() {
			return
		}
	case TabLAN:
		if a.handleLANBack() {
			return
		}
	case TabHome:
		a.Chrome.ExitConfirm = true
		return
	}
	a.SetTab(TabHome)
}

func (a *App) dispatchTabKey(ctx context.Context, k input.KeyAction) {
	switch a.Chrome.Tab {
	case TabHome:
		a.handleHomeKey(k)
	case TabMissions:
		a.handleMissionsKey(ctx, k)
	case TabSpectrum:
		a.handleSpectrumKey(ctx, k)
	case TabRadar:
		a.handleRadarKey(ctx, k)
	case TabFoxhunt:
		a.handleFoxhuntKey(k)
	case TabLink:
		a.handleLinkKey(ctx, k)
	case TabSaved:
		a.handleSavedKey(k)
	case TabSettings:
		a.handleSettingsKey(ctx, k)
	case TabIEForensics:
		a.handleIEForensicsKey(k)
	case TabWIDS:
		a.handleWIDSKey(ctx, k)
	case TabLAN:
		a.handleLANKey(ctx, k)
	case TabMotion:
		a.handleMotionKey(ctx, k)
	case TabNetTools:
		a.handleNetToolsKey(ctx, k)
	case TabHeatmap:
		a.handleHeatmapKey(ctx, k)
	}
}

// Render paints the active 320x170 screen onto canvas c.
func (a *App) Render(c *fb.Canvas) {
	if c == nil {
		return
	}
	c.Clear(fb.ColBg)
	a.drawHeader(c)
	switch a.Chrome.Tab {
	case TabHome:
		a.drawHome(c)
	case TabMissions:
		a.drawMissions(c)
	case TabSpectrum:
		a.drawSpectrum(c)
	case TabRadar:
		a.drawRadar(c)
	case TabFoxhunt:
		a.drawFoxhunt(c)
	case TabLink:
		a.drawLink(c)
	case TabSaved:
		a.drawSaved(c)
	case TabSettings:
		a.drawSettings(c)
	case TabIEForensics:
		a.drawIEForensics(c)
	case TabWIDS:
		a.drawWIDS(c)
	case TabLAN:
		a.drawLAN(c)
	case TabMotion:
		a.drawMotion(c)
	case TabNetTools:
		a.drawNetTools(c)
	case TabHeatmap:
		a.drawHeatmap(c)
	}
	if a.Chrome.ExitConfirm {
		drawConfirmBanner(c, "Exit WiFi Studio? [Enter/Esc=YES]")
	}
	a.drawToast(c)
	if a.Chrome.DisclaimerOpen {
		a.drawDisclaimerModal(c)
	}
	if a.Chrome.HelpOpen {
		a.drawHelpModal(c)
	}
}
