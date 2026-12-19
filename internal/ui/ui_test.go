package ui

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"wifi-studio/internal/config"
	"wifi-studio/internal/fb"
	"wifi-studio/internal/input"
	"wifi-studio/internal/wifidrv"
	"wifi-studio/internal/wifiengine"
	"wifi-studio/internal/wifiml"
	"wifi-studio/internal/wifistore"
)

type fakeEventReader struct {
	ch   chan input.KeyAction
	evCh chan input.KeyEvent
}

func newFakeEventReader() *fakeEventReader {
	return &fakeEventReader{
		ch:   make(chan input.KeyAction, 32),
		evCh: make(chan input.KeyEvent, 32),
	}
}

func (f *fakeEventReader) Events() <-chan input.KeyAction  { return f.ch }
func (f *fakeEventReader) KeyEvents() <-chan input.KeyEvent { return f.evCh }
func (f *fakeEventReader) Close() error                    { return nil }

func newTestApp(t *testing.T, scene wifidrv.SimScene) (*App, *wifiengine.Engine, *fb.Canvas, string) {
	t.Helper()
	tmp := t.TempDir()
	suite, err := wifiml.LoadSuite("")
	if err != nil {
		t.Fatalf("LoadSuite: %v", err)
	}
	sim := wifidrv.NewSimTransport(scene)
	caps := wifistore.NewCaptureStore(filepath.Join(tmp, "captures"))
	known := wifistore.NewKnownEnvStore(filepath.Join(tmp, "known_env.json"))
	alerts := wifistore.NewAlertLogStore(filepath.Join(tmp, "alerts.jsonl"), 50)
	motionLog := wifistore.NewMotionLogStore(filepath.Join(tmp, "motion.jsonl"), 50)
	cfgPath := filepath.Join(tmp, "config.json")
	cfg := config.DefaultSettings()

	eng := wifiengine.NewEngine(sim, suite, caps, known, alerts, motionLog, filepath.Join(tmp, "exports"), cfg)
	ctx := context.Background()
	_, _ = eng.ScanNow(ctx, false)
	_, _ = eng.RefreshLAN(ctx)

	canvas, err := fb.NewCanvas("")
	if err != nil {
		t.Fatalf("NewCanvas: %v", err)
	}
	app := NewApp(eng, canvas, nil, cfg, cfgPath)
	return app, eng, canvas, cfgPath
}

func waitUntil(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("condition did not become true within timeout")
}

func TestRenderAllTabsAndLayoutBounds(t *testing.T) {
	app, _, canvas, _ := newTestApp(t, wifidrv.SceneOfficeMix)
	app.Set.Settings.ExpertMode = true

	tabs := []Tab{
		TabHome, TabMissions, TabSpectrum, TabRadar, TabFoxhunt, TabLink,
		TabSaved, TabSettings, TabIEForensics, TabWIDS, TabLAN, TabMotion,
		TabNetTools, TabHeatmap,
	}
	for _, tab := range tabs {
		t.Run(tab.Title(), func(t *testing.T) {
			app.SetTab(tab)
			app.Render(canvas)
			// Verify header divider (y=17) and softkey divider (y=143) are intact.
			if got := canvas.PixelAt(160, 17); got != fb.ColBorder {
				t.Errorf("tab %v overwrote header border at (160,17): got %#x want %#x", tab, got, fb.ColBorder)
			}
			if got := canvas.PixelAt(160, 143); got != fb.ColBorder {
				t.Errorf("tab %v overwrote nav border at (160,143): got %#x want %#x", tab, got, fb.ColBorder)
			}
		})
	}

	// Render with nil canvas and nil engine must never panic.
	app.Render(nil)
	nilApp := NewApp(nil, canvas, nil, config.DefaultSettings(), "")
	for _, tab := range tabs {
		nilApp.SetTab(tab)
		nilApp.Render(canvas)
	}
}

func TestHomeSimpleVsExpertAndChromeModals(t *testing.T) {
	app, _, canvas, cfgPath := newTestApp(t, wifidrv.SceneOfficeMix)
	ctx := context.Background()

	if got := len(app.homeItems()); got != 7 {
		t.Fatalf("Simple Mode homeItems=%d, want 7", got)
	}
	// Toggle Expert Mode via Soft7.
	app.HandleKey(ctx, input.KeySoft7)
	if !app.Set.Settings.ExpertMode {
		t.Fatalf("expected ExpertMode=true after Soft7")
	}
	if got := len(app.homeItems()); got != 13 {
		t.Fatalf("Expert Mode homeItems=%d, want 13", got)
	}
	loaded, err := config.Load(cfgPath)
	if err != nil || !loaded.ExpertMode || loaded.MCPEnabled {
		t.Fatalf("persisted config mismatch: loaded=%+v err=%v", loaded, err)
	}

	// Context-aware Help modal paging and close.
	app.HandleKey(ctx, input.KeyH)
	if !app.Chrome.HelpOpen {
		t.Fatalf("expected HelpOpen=true")
	}
	for range app.ActiveScreenHelp().PageCount() + 1 {
		app.Render(canvas)
		app.HandleKey(ctx, input.KeyRight)
	}
	app.HandleKey(ctx, input.KeyLeft)
	app.HandleKey(ctx, input.KeyBack)
	if app.Chrome.HelpOpen {
		t.Fatalf("expected HelpOpen=false after Back")
	}

	// Cycle SIM scenes via R key.
	beforeScene := app.snap.SimScene
	app.HandleKey(ctx, input.KeyR)
	if app.snap.SimScene == beforeScene {
		t.Fatalf("expected SimScene to advance on R key")
	}

	// Back on Home triggers exit confirm; non-confirm cancels; Enter confirms quit.
	app.HandleKey(ctx, input.KeyBack)
	if !app.Chrome.ExitConfirm {
		t.Fatalf("expected ExitConfirm=true")
	}
	app.Render(canvas)
	app.HandleKey(ctx, input.KeyDown)
	if app.Chrome.ExitConfirm {
		t.Fatalf("expected ExitConfirm=false after cancel key")
	}
	app.HandleKey(ctx, input.KeyBack)
	app.HandleKey(ctx, input.KeyEnter)
	if !app.ShouldQuit() {
		t.Fatalf("expected ShouldQuit=true after ExitConfirm Enter")
	}
}

func TestSettingsMCPOptInPersistence(t *testing.T) {
	app, _, canvas, cfgPath := newTestApp(t, wifidrv.SceneCleanHome)
	ctx := context.Background()

	if app.Set.Settings.MCPEnabled {
		t.Fatalf("MCP must be disabled by default")
	}
	app.SetTab(TabSettings)
	// Navigate to row 7 (MCP Server) and toggle ON.
	for range 7 {
		app.HandleKey(ctx, input.KeyDown)
	}
	app.HandleKey(ctx, input.KeyEnter)
	app.Render(canvas)

	loaded, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	if !loaded.MCPEnabled {
		t.Fatalf("expected MCPEnabled=true persisted to %s", cfgPath)
	}

	// Cycle other settings and test Soft5 reset (must reset MCPEnabled back to false!).
	app.Set.Cursor = 1
	app.HandleKey(ctx, input.KeyRight)
	app.Set.Cursor = 4
	app.HandleKey(ctx, input.KeyLeft)
	app.Set.Cursor = 6
	app.HandleKey(ctx, input.KeyRight) // Learn baseline
	app.HandleKey(ctx, input.KeyLeft)  // Clear baseline
	app.HandleKey(ctx, input.KeySoft5) // Reset defaults
	loaded, _ = config.Load(cfgPath)
	if loaded.MCPEnabled || loaded.ExpertMode {
		t.Fatalf("reset defaults should restore MCPEnabled=false, ExpertMode=false: %+v", loaded)
	}
}

func TestSpectrumModesAndWaterfall(t *testing.T) {
	app, eng, canvas, _ := newTestApp(t, wifidrv.SceneCongestedCh6)
	ctx := context.Background()
	_, _ = eng.ScanNow(ctx, false)
	app.RefreshSnapshot()
	app.SetTab(TabSpectrum)

	for _, want := range []SpectrumMode{SpecBellCurves, SpecCongestionBars, SpecWaterfall} {
		if app.Spectrum.Mode != want {
			t.Fatalf("Spectrum.Mode=%v want %v", app.Spectrum.Mode, want)
		}
		app.Render(canvas)
		app.HandleKey(ctx, input.KeySoft6)
	}
	app.HandleKey(ctx, input.KeySoft5) // Best callout toast
	app.HandleKey(ctx, input.KeySoft4) // Trigger scan
	app.HandleKey(ctx, input.KeySoft7) // Jump to Radar
	if app.Chrome.Tab != TabRadar {
		t.Fatalf("expected TabRadar after Soft7, got %v", app.Chrome.Tab)
	}
}

func TestRadarFiltersActionSheetAndDossier(t *testing.T) {
	app, _, canvas, _ := newTestApp(t, wifidrv.SceneEvilTwinAttack)
	ctx := context.Background()
	app.SetTab(TabRadar)

	// Cycle all 6 filters and render each cleanly.
	for range 6 {
		app.Render(canvas)
		app.HandleKey(ctx, input.KeySoft4)
	}
	// Open Smart Action Sheet via Enter.
	app.HandleKey(ctx, input.KeyEnter)
	if !app.Radar.ActionSheet {
		t.Fatalf("expected ActionSheet=true")
	}
	app.Render(canvas)
	app.HandleKey(ctx, input.KeyDown)
	// Switch to AP Dossier via Soft5.
	app.HandleKey(ctx, input.KeySoft5)
	if !app.Radar.Inspecting {
		t.Fatalf("expected Inspecting=true")
	}
	app.Render(canvas)
	// Trust AP + export PCAP + jump to IE Forensics.
	app.HandleKey(ctx, input.KeySoft6)
	app.HandleKey(ctx, input.KeySoft7)
	app.HandleKey(ctx, input.KeySoft5)
	if app.Chrome.Tab != TabIEForensics {
		t.Fatalf("expected TabIEForensics from dossier Soft5, got %v", app.Chrome.Tab)
	}
	app.Render(canvas)
	// Toggle audit findings vs raw IE tags and cycle APs.
	app.HandleKey(ctx, input.KeySoft4)
	app.Render(canvas)
	app.HandleKey(ctx, input.KeySoft5)
	app.HandleKey(ctx, input.KeyDown)
	app.HandleKey(ctx, input.KeyUp)
	app.HandleKey(ctx, input.KeySoft6)
}

func TestSixQuickMissionsLifecycle(t *testing.T) {
	app, _, canvas, _ := newTestApp(t, wifidrv.SceneHotelSpyCam)
	app.Set.Settings.ResearchAck = true
	ctx := context.Background()

	cases := []struct {
		name   string
		cursor int
		kind   MissionKind
	}{
		{"BestChannel", 0, MissionBestChannel},
		{"RoomHeatmap", 1, MissionRoomHeatmap},
		{"PublicSafety", 2, MissionPublicSafety},
		{"HiddenCam", 3, MissionHiddenCam},
		{"MotionTripwire", 4, MissionMotionTripwire},
		{"LearnHome", 5, MissionLearnHome},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			app.SetTab(TabMissions)
			app.setMissionStage(StageMenu)
			app.Missions.mu.Lock()
			app.Missions.Cursor = tc.cursor
			app.Missions.mu.Unlock()
			app.Render(canvas)

			app.HandleKey(ctx, input.KeyEnter)
			waitUntil(t, func() bool { return app.missionStage() == StageDone })
			app.RefreshSnapshot()
			app.Render(canvas)

			switch tc.kind {
			case MissionRoomHeatmap:
				app.HandleKey(ctx, input.KeyRight)
				app.HandleKey(ctx, input.KeySoft4) // sample room
				app.Render(canvas)
			case MissionHiddenCam:
				app.HandleKey(ctx, input.KeyDown)
				app.HandleKey(ctx, input.KeySoft5) // jump to foxhunt
				if app.Chrome.Tab != TabFoxhunt {
					t.Errorf("expected jump to TabFoxhunt, got %v", app.Chrome.Tab)
				}
			case MissionMotionTripwire:
				app.HandleKey(ctx, input.KeySoft4) // calibrate + arm + open TabMotion
				if app.Chrome.Tab != TabMotion || !app.snap.Motion.Armed {
					t.Errorf("expected TabMotion armed, tab=%v armed=%v", app.Chrome.Tab, app.snap.Motion.Armed)
				}
			}
		})
	}
}

func TestResearchDisclaimerGateAndActiveLabs(t *testing.T) {
	app, _, canvas, cfgPath := newTestApp(t, wifidrv.SceneOfficeMix)
	ctx := context.Background()

	// ResearchAck starts false; active probe on Link must open Disclaimer modal first.
	if app.Set.Settings.ResearchAck {
		t.Fatalf("expected ResearchAck=false initially")
	}
	app.SetTab(TabLink)
	app.HandleKey(ctx, input.KeySoft4)
	if !app.Chrome.DisclaimerOpen {
		t.Fatalf("expected DisclaimerOpen=true on first active probe")
	}
	app.Render(canvas)
	// Cancel first.
	app.HandleKey(ctx, input.KeyBack)
	if app.Chrome.DisclaimerOpen || app.Set.Settings.ResearchAck {
		t.Fatalf("expected cancel to keep ResearchAck=false")
	}
	// Trigger again and acknowledge via Enter.
	app.HandleKey(ctx, input.KeySoft4)
	app.HandleKey(ctx, input.KeyEnter)
	if !app.Set.Settings.ResearchAck {
		t.Fatalf("expected ResearchAck=true after acknowledgement")
	}
	loaded, _ := config.Load(cfgPath)
	if !loaded.ResearchAck {
		t.Fatalf("expected ResearchAck persisted to config.json")
	}
	waitUntil(t, func() bool {
		app.Link.mu.Lock()
		defer app.Link.mu.Unlock()
		return !app.Link.Probing && app.Link.Ping != nil && app.Link.Captive != nil && app.Link.DNS != nil
	})
	app.Render(canvas)

	// LAN Recon: Port Audit + Save WoL + Send WoL.
	app.SetTab(TabLAN)
	app.Render(canvas)
	app.HandleKey(ctx, input.KeySoft7) // Save WoL host
	app.HandleKey(ctx, input.KeySoft6) // Send WoL
	app.HandleKey(ctx, input.KeyEnter) // Port audit
	waitUntil(t, func() bool {
		app.LAN.mu.Lock()
		defer app.LAN.mu.Unlock()
		return !app.LAN.Auditing && len(app.LAN.Findings) > 0
	})
	app.Render(canvas)
	app.HandleKey(ctx, input.KeyBack) // Closes port audit overlay, stays on TabLAN
	if app.Chrome.Tab != TabLAN {
		t.Fatalf("expected Back to close overlay and remain on TabLAN")
	}
}

func TestMotionCrowdHeatmapSavedWIDSAndNetToolsQWERTY(t *testing.T) {
	app, _, canvas, _ := newTestApp(t, wifidrv.SceneEvilTwinAttack)
	app.Set.Settings.ResearchAck = true
	ctx := context.Background()

	// WIDS: inspect, learn, pcap, clear.
	app.SetTab(TabWIDS)
	app.Render(canvas)
	app.HandleKey(ctx, input.KeySoft6)
	app.HandleKey(ctx, input.KeySoft7)
	app.Render(canvas)
	app.HandleKey(ctx, input.KeySoft4)

	// Motion & Crowd Pulse sub-tabs.
	app.SetTab(TabMotion)
	app.HandleKey(ctx, input.KeySoft5) // Calibrate
	app.HandleKey(ctx, input.KeySoft4) // Arm
	app.Render(canvas)
	app.HandleKey(ctx, input.KeyTab) // Switch to Crowd Pulse
	if !app.Motion.CrowdSubTab {
		t.Fatalf("expected CrowdSubTab=true")
	}
	app.Render(canvas)

	// Heatmap walkthrough + save + reset.
	app.SetTab(TabHeatmap)
	app.HandleKey(ctx, input.KeySoft4)
	app.HandleKey(ctx, input.KeySoft5)
	app.HandleKey(ctx, input.KeySoft4)
	app.Render(canvas)
	app.HandleKey(ctx, input.KeySoft6) // Save capture
	app.HandleKey(ctx, input.KeySoft7) // Reset heatmap

	// Saved captures: save, mark, inspect, PCAP, two-step delete.
	app.SetTab(TabSaved)
	app.HandleKey(ctx, input.KeySoft4) // Save another
	app.Render(canvas)
	app.HandleKey(ctx, input.KeyEnter) // Inspect
	app.Render(canvas)
	app.HandleKey(ctx, input.KeyBack)
	app.HandleKey(ctx, input.KeySoft5) // Mark
	app.HandleKey(ctx, input.KeySoft6) // PCAP
	app.HandleKey(ctx, input.KeySoft7) // Confirm delete
	app.Render(canvas)
	app.HandleKey(ctx, input.KeyEnter) // Execute batch delete

	// Pocket Net-Tools: Shift-aware QWERTY typing across PING, HTTP/TLS, DNS, WOL.
	app.SetTab(TabNetTools)
	app.HandleKey(ctx, input.KeySoft4) // Enter TYPE mode
	app.HandleEvent(ctx, input.KeyEvent{TextNav: input.KeyBack}) // Clear buffer
	for _, r := range "10.0.0.1" {
		app.HandleEvent(ctx, input.KeyEvent{Rune: r})
	}
	app.HandleEvent(ctx, input.KeyEvent{TextNav: input.KeyDel})
	app.HandleEvent(ctx, input.KeyEvent{Rune: '1'})
	app.HandleEvent(ctx, input.KeyEvent{TextNav: input.KeyEnter}) // Runs PING
	waitUntil(t, func() bool {
		app.NetTools.mu.Lock()
		defer app.NetTools.mu.Unlock()
		return !app.NetTools.Running && app.NetTools.LastPing != nil
	})
	app.Render(canvas)

	// Cycle HTTP/TLS, DNS, WOL and execute each.
	for _, want := range []NetToolMode{NetToolHTTPTLS, NetToolDNS, NetToolWoL} {
		app.HandleKey(ctx, input.KeyTab)
		app.NetTools.mu.Lock()
		got := app.NetTools.Mode
		app.NetTools.mu.Unlock()
		if got != want {
			t.Fatalf("NetToolMode=%v want %v", got, want)
		}
		app.HandleKey(ctx, input.KeySoft6) // preset
		app.HandleKey(ctx, input.KeyEnter)
		waitUntil(t, func() bool {
			app.NetTools.mu.Lock()
			defer app.NetTools.mu.Unlock()
			return !app.NetTools.Running
		})
		app.Render(canvas)
	}
}

func TestAppRunLoopWithEventReader(t *testing.T) {
	app, _, canvas, _ := newTestApp(t, wifidrv.SceneOfficeMix)
	reader := newFakeEventReader()
	app.keys = reader
	app.canvas = canvas

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	errCh := make(chan error, 1)
	go func() { errCh <- app.Run(ctx) }()

	reader.evCh <- input.KeyEvent{Action: input.KeySoft6} // Jump to Spectrum
	reader.evCh <- input.KeyEvent{Action: input.KeySoft6} // Switch Spectrum mode
	time.Sleep(80 * time.Millisecond)
	reader.evCh <- input.KeyEvent{Action: input.KeyQuit}

	if err := <-errCh; err != nil {
		t.Fatalf("App.Run returned error: %v", err)
	}
	if !app.ShouldQuit() {
		t.Fatalf("expected ShouldQuit=true")
	}
}

func TestHelpersEdgeCases(t *testing.T) {
	if got := truncate("abcdef", 0); got != "" {
		t.Errorf("truncate(0)=%q want empty", got)
	}
	if got := truncate("abcdef", 1); got != "a" {
		t.Errorf("truncate(1)=%q want a", got)
	}
	if got := truncate("abcdef", 4); got != "abc." {
		t.Errorf("truncate(4)=%q want abc.", got)
	}
	if got := asciiClean("A\u2014B\u2192C\u0394D\x01"); got != "A-B->CdD" {
		t.Errorf("asciiClean=%q want A-B->CdD", got)
	}
	if len(synthPipPCM16(16000, 880, 0.01, 0.3)) == 0 {
		t.Errorf("expected non-empty PCM buffer")
	}
	if got := computeRSSIDeltas([]float32{-50, -54, -46}, false, 0); len(got) != 3 {
		t.Errorf("computeRSSIDeltas len=%d want 3", len(got))
	}
}
