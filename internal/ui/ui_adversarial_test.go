package ui

import (
	"context"
	"testing"
	"time"

	"wifi-studio/internal/ieparse"
	"wifi-studio/internal/input"
	"wifi-studio/internal/lanprobe"
	"wifi-studio/internal/wifidrv"
	"wifi-studio/internal/wifiengine"
)

type fakeActionOnlyReader struct {
	ch chan input.KeyAction
}

func (f *fakeActionOnlyReader) Events() <-chan input.KeyAction { return f.ch }
func (f *fakeActionOnlyReader) Close() error                   { return nil }

func TestFoxhuntControlsAndRenderStates(t *testing.T) {
	app, _, canvas, _ := newTestApp(t, wifidrv.SceneOfficeMix)
	ctx := context.Background()
	app.SetTab(TabFoxhunt)

	// Toggle Geiger audio ON/OFF, cycle APs Left/Right/Soft5, reset Kalman, jump to Radar and Home.
	for _, k := range []input.KeyAction{
		input.KeySoft4, input.KeySoft4,
		input.KeyRight, input.KeyLeft, input.KeySoft5,
		input.KeySoft6,
	} {
		app.HandleKey(ctx, k)
		app.Render(canvas)
	}
	app.HandleKey(ctx, input.KeySoft7)
	if app.Chrome.Tab != TabRadar {
		t.Fatalf("expected TabRadar after Foxhunt Soft7, got %v", app.Chrome.Tab)
	}
	app.SetTab(TabFoxhunt)
	app.HandleKey(ctx, input.KeySoft8)
	if app.Chrome.Tab != TabHome {
		t.Fatalf("expected TabHome after Foxhunt Soft8, got %v", app.Chrome.Tab)
	}
}

func TestExecuteAllSmartAPActionsAndBackNavigation(t *testing.T) {
	app, _, canvas, _ := newTestApp(t, wifidrv.SceneEvilTwinAttack)
	ctx := context.Background()
	if len(app.snap.APs) == 0 {
		t.Fatalf("expected APs in SceneEvilTwinAttack")
	}
	ap := app.snap.APs[0]

	actions := []struct {
		id      string
		wantTab Tab
	}{
		{"wids_inspect", TabWIDS},
		{"foxhunt", TabFoxhunt},
		{"ie_forensics", TabIEForensics},
		{"security_audit", TabIEForensics},
		{"trust_ap", TabRadar},
		{"export_pcap", TabRadar},
	}
	for _, tc := range actions {
		t.Run(tc.id, func(t *testing.T) {
			app.SetTab(TabRadar)
			app.Radar.SelectedMAC = ap.BSSID
			app.Radar.ActionSheet = true
			app.executeAPAction(ap, wifiengine.APAction{ID: tc.id, Label: tc.id})
			if app.Chrome.Tab != tc.wantTab {
				t.Errorf("action %s: tab=%v want %v", tc.id, app.Chrome.Tab, tc.wantTab)
			}
			app.Render(canvas)
		})
	}

	// Test ActionSheet key handling (Up/Down/Enter/Soft6/Back) + Dossier key handling (Soft4/Back).
	app.SetTab(TabRadar)
	app.HandleKey(ctx, input.KeyDown)
	app.HandleKey(ctx, input.KeyUp)
	app.HandleKey(ctx, input.KeySoft6) // Direct hunt
	if app.Chrome.Tab != TabFoxhunt {
		t.Fatalf("expected TabFoxhunt from Radar Soft6")
	}
	app.SetTab(TabRadar)
	app.HandleKey(ctx, input.KeySoft7) // Save snapshot
	app.HandleKey(ctx, input.KeyEnter) // Open Action Sheet
	app.HandleKey(ctx, input.KeyUp)
	app.HandleKey(ctx, input.KeyDown)
	app.HandleKey(ctx, input.KeyBack) // Close Action Sheet via Back
	if app.Radar.ActionSheet || app.Chrome.Tab != TabRadar {
		t.Fatalf("expected Back to close ActionSheet and remain on TabRadar")
	}
	app.HandleKey(ctx, input.KeyEnter)
	app.HandleKey(ctx, input.KeySoft6) // Hunt from Action Sheet
	if app.Chrome.Tab != TabFoxhunt {
		t.Fatalf("expected TabFoxhunt from ActionSheet Soft6")
	}
	app.SetTab(TabRadar)
	app.HandleKey(ctx, input.KeySoft5) // Open Dossier
	app.HandleKey(ctx, input.KeyBack)  // Close Dossier via Back
	if app.Radar.Inspecting || app.Chrome.Tab != TabRadar {
		t.Fatalf("expected Back to close Dossier and remain on TabRadar")
	}
	app.HandleKey(ctx, input.KeySoft5)
	app.HandleKey(ctx, input.KeySoft4) // Hunt from Dossier
	if app.Chrome.Tab != TabFoxhunt {
		t.Fatalf("expected TabFoxhunt from Dossier Soft4")
	}
	app.HandleKey(ctx, input.KeyBack) // Back from non-Home tab returns to TabHome
	if app.Chrome.Tab != TabHome {
		t.Fatalf("expected Back from Foxhunt to return to TabHome, got %v", app.Chrome.Tab)
	}
}

func TestHomeLinkWIDSAndLANCompleteNavigation(t *testing.T) {
	app, _, canvas, _ := newTestApp(t, wifidrv.SceneOfficeMix)
	app.Set.Settings.ResearchAck = true
	ctx := context.Background()

	// Home keys: Up/Down/Soft4/Soft5/Soft6/Soft8.
	app.SetTab(TabHome)
	app.HandleKey(ctx, input.KeyDown)
	app.HandleKey(ctx, input.KeyUp)
	app.HandleKey(ctx, input.KeySoft5)
	if app.Chrome.Tab != TabMissions {
		t.Fatalf("Home Soft5 -> TabMissions, got %v", app.Chrome.Tab)
	}
	app.SetTab(TabHome)
	app.HandleKey(ctx, input.KeySoft6)
	if app.Chrome.Tab != TabSpectrum {
		t.Fatalf("Home Soft6 -> TabSpectrum, got %v", app.Chrome.Tab)
	}
	app.SetTab(TabHome)
	app.HandleKey(ctx, input.KeySoft8)
	if !app.Chrome.HelpOpen {
		t.Fatalf("Home Soft8 -> HelpOpen")
	}
	app.HandleKey(ctx, input.KeyBack)
	app.HandleKey(ctx, input.KeySoft4)
	if app.Chrome.Tab != TabMissions {
		t.Fatalf("Home Soft4 on cursor 0 -> TabMissions, got %v", app.Chrome.Tab)
	}

	// Link softkeys Soft5/Soft6/Soft7/Soft8 + error/captive/hijack footer render states.
	for _, tc := range []struct {
		key input.KeyAction
		tab Tab
	}{
		{input.KeySoft5, TabMotion},
		{input.KeySoft6, TabHeatmap},
		{input.KeySoft7, TabSpectrum},
		{input.KeySoft8, TabHome},
	} {
		app.SetTab(TabLink)
		app.HandleKey(ctx, tc.key)
		if app.Chrome.Tab != tc.tab {
			t.Errorf("Link key %v -> %v want %v", tc.key, app.Chrome.Tab, tc.tab)
		}
	}
	app.SetTab(TabLink)
	app.Link.mu.Lock()
	app.Link.Ping = &lanprobe.PingResult{Reachable: false}
	app.Link.Captive = &lanprobe.HTTPProbeResult{CaptivePortal: true}
	app.Link.DNS = &lanprobe.DNSCheckResult{HijackSuspect: true}
	app.Link.mu.Unlock()
	app.Render(canvas)

	// WIDS: Up/Down/Enter/Soft5 learn/Soft8 home.
	app.SetTab(TabWIDS)
	app.HandleKey(ctx, input.KeyDown)
	app.HandleKey(ctx, input.KeyUp)
	app.HandleKey(ctx, input.KeySoft5) // Learn baseline
	app.HandleKey(ctx, input.KeyEnter) // Open IE Forensics on alert
	app.SetTab(TabWIDS)
	app.HandleKey(ctx, input.KeySoft8)
	if app.Chrome.Tab != TabHome {
		t.Fatalf("WIDS Soft8 -> TabHome")
	}

	// LAN: Up/Down/Soft5 scan, isHostNew with baseline, Port audit overlay scrolling + empty findings.
	app.SetTab(TabLAN)
	app.HandleKey(ctx, input.KeyDown)
	app.HandleKey(ctx, input.KeyUp)
	app.HandleKey(ctx, input.KeySoft5)
	_ = app.isHostNew("FF:EE:DD:CC:BB:AA")
	app.LAN.mu.Lock()
	app.LAN.Inspecting = true
	app.LAN.Auditing = false
	app.LAN.AuditIP = "192.168.1.99"
	app.LAN.AuditName = "test-cam"
	app.LAN.Findings = []lanprobe.PortFinding{
		{Port: 22, Service: "SSH", Open: true, Risk: "INFO"},
		{Port: 23, Service: "Telnet", Open: true, Risk: "HIGH"},
		{Port: 80, Service: "HTTP", Open: true, Risk: "INFO"},
		{Port: 554, Service: "RTSP", Open: true, Risk: "HIGH"},
		{Port: 1883, Service: "MQTT", Open: true, Risk: "WARN"},
		{Port: 8080, Service: "HTTP-Alt", Open: true, Risk: "INFO"},
	}
	app.LAN.mu.Unlock()
	app.Render(canvas)
	app.HandleKey(ctx, input.KeyDown)
	app.HandleKey(ctx, input.KeyUp)
	app.HandleKey(ctx, input.KeyEnter) // Close overlay
	app.HandleKey(ctx, input.KeySoft8)
	if app.Chrome.Tab != TabHome {
		t.Fatalf("LAN Soft8 -> TabHome")
	}
}

func TestMissionsMotionSavedNetToolsAndHeatmapExtraBranches(t *testing.T) {
	app, _, canvas, _ := newTestApp(t, wifidrv.SceneHotelSpyCam)
	app.Set.Settings.ResearchAck = true
	ctx := context.Background()

	// Mission menu navigation + running + error + retry + Back.
	app.SetTab(TabMissions)
	app.HandleKey(ctx, input.KeyDown)
	app.HandleKey(ctx, input.KeyUp)
	app.HandleKey(ctx, input.KeySoft5) // Spectrum
	app.SetTab(TabMissions)
	app.HandleKey(ctx, input.KeySoft6) // Radar
	app.SetTab(TabMissions)
	app.HandleKey(ctx, input.KeySoft8) // Home
	app.SetTab(TabMissions)

	// Render StageRunning directly and error retry path.
	app.Missions.mu.Lock()
	app.Missions.Active = MissionBestChannel
	app.Missions.Stage = StageRunning
	app.Missions.StartedAt = time.Now()
	app.Missions.mu.Unlock()
	app.Render(canvas)
	app.HandleKey(ctx, input.KeyBack) // Returns to StageMenu
	if app.missionStage() != StageMenu {
		t.Fatalf("expected StageMenu after Back from StageRunning")
	}
	app.Missions.mu.Lock()
	app.Missions.Active = MissionBestChannel
	app.Missions.Stage = StageDone
	app.Missions.ErrText = "simulated scan timeout"
	app.Missions.mu.Unlock()
	app.Render(canvas)
	app.HandleKey(ctx, input.KeySoft4) // Retry
	waitUntil(t, func() bool { return app.missionStage() == StageDone })
	app.HandleKey(ctx, input.KeySoft4) // Jump to Spectrum from BestChannel Done
	if app.Chrome.Tab != TabSpectrum {
		t.Fatalf("expected TabSpectrum from BestChannel Soft4")
	}

	// HiddenCam RTSP authorized sweep + LearnHome Soft4/Soft5 + PublicSafety Soft5/Soft6.
	app.SetTab(TabMissions)
	app.startMission(ctx, MissionHiddenCam)
	waitUntil(t, func() bool { return app.missionStage() == StageDone })
	app.HandleKey(ctx, input.KeyUp)
	app.HandleKey(ctx, input.KeySoft4) // RTSP LAN sweep
	waitUntil(t, func() bool { return app.missionStage() == StageDone })
	app.RefreshSnapshot()
	app.Render(canvas)

	app.startMission(ctx, MissionPublicSafety)
	waitUntil(t, func() bool { return app.missionStage() == StageDone })
	app.HandleKey(ctx, input.KeySoft5) // Jump to WIDS
	if app.Chrome.Tab != TabWIDS {
		t.Fatalf("expected TabWIDS from PublicSafety Soft5")
	}

	app.SetTab(TabMissions)
	app.startMission(ctx, MissionLearnHome)
	waitUntil(t, func() bool { return app.missionStage() == StageDone })
	app.HandleKey(ctx, input.KeySoft5) // Clear baseline

	// Motion + Crowd sub-tab keys.
	app.SetTab(TabMotion)
	app.HandleKey(ctx, input.KeySoft7) // Clear motion display
	app.HandleKey(ctx, input.KeySoft6) // Switch to Crowd
	app.HandleKey(ctx, input.KeySoft4) // Scan
	app.HandleKey(ctx, input.KeySoft5) // Spec
	app.SetTab(TabMotion)
	app.Motion.CrowdSubTab = true
	app.HandleKey(ctx, input.KeySoft7) // Radar
	app.SetTab(TabMotion)
	app.Motion.CrowdSubTab = true
	app.HandleKey(ctx, input.KeySoft8) // Home

	// Saved back-clears-selection & cancel-delete paths.
	app.SetTab(TabSaved)
	app.HandleKey(ctx, input.KeySoft4) // Save
	app.HandleKey(ctx, input.KeySoft5) // Mark
	app.HandleKey(ctx, input.KeyBack)  // Clears marks, stays on TabSaved
	if app.Chrome.Tab != TabSaved || app.selectedSavedCount() != 0 {
		t.Fatalf("expected Back to clear saved marks")
	}
	app.HandleKey(ctx, input.KeySoft7) // ConfirmDelete
	app.HandleKey(ctx, input.KeyBack)  // Cancel ConfirmDelete
	if app.Saved.ConfirmDelete {
		t.Fatalf("expected ConfirmDelete=false after Back")
	}
	app.HandleKey(ctx, input.KeySoft8) // Home

	// Heatmap Left/Up/Down/Soft8.
	app.SetTab(TabHeatmap)
	app.HandleKey(ctx, input.KeyLeft)
	app.HandleKey(ctx, input.KeyRight)
	app.HandleKey(ctx, input.KeyUp)
	app.HandleKey(ctx, input.KeyDown)
	app.HandleKey(ctx, input.KeySoft8)

	// Settings Soft6/Soft7/Soft8 + all remaining rows.
	app.SetTab(TabSettings)
	for row := range settingsRows {
		app.Set.Cursor = row
		app.HandleKey(ctx, input.KeyRight)
		app.Render(canvas)
	}
	app.HandleKey(ctx, input.KeySoft6)
	app.HandleKey(ctx, input.KeySoft7)
	app.HandleKey(ctx, input.KeySoft8)

	// NetTools extra keys (Left/Right/Tab exit TYPE/Clear/WoL Up&Down/Soft8 + error renders).
	app.SetTab(TabNetTools)
	app.HandleKey(ctx, input.KeySoft4) // Enter edit
	app.HandleEvent(ctx, input.KeyEvent{TextNav: input.KeyTab})
	app.HandleKey(ctx, input.KeyLeft)  // Wraps to WOL
	app.HandleKey(ctx, input.KeyDown)
	app.HandleKey(ctx, input.KeyUp)
	app.HandleKey(ctx, input.KeySoft4) // Wake
	app.HandleKey(ctx, input.KeyRight) // Back to PING
	app.HandleKey(ctx, input.KeySoft7) // Clear
	app.NetTools.mu.Lock()
	app.NetTools.Mode = NetToolHTTPTLS
	app.NetTools.LastHTTP = &lanprobe.HTTPProbeResult{Error: "connection refused"}
	app.NetTools.mu.Unlock()
	app.Render(canvas)
	app.NetTools.mu.Lock()
	app.NetTools.Mode = NetToolDNS
	app.NetTools.LastDNS = &lanprobe.DNSCheckResult{Domain: "example.com", HijackSuspect: true, SystemIPs: []string{"10.0.0.5"}, DirectIPs: []string{"93.184.216.34"}}
	app.NetTools.mu.Unlock()
	app.Render(canvas)
	app.NetTools.mu.Lock()
	app.NetTools.Mode = NetToolPing
	app.NetTools.LastPing = &lanprobe.PingResult{Host: "10.0.0.9", Reachable: false, Error: "timeout"}
	app.NetTools.mu.Unlock()
	app.Render(canvas)
	app.HandleKey(ctx, input.KeySoft8)
}

func TestAppRunPlainReaderAndColorLookupTables(t *testing.T) {
	app, _, canvas, _ := newTestApp(t, wifidrv.SceneCleanHome)
	reader := &fakeActionOnlyReader{ch: make(chan input.KeyAction, 8)}
	app.keys = reader
	app.canvas = canvas

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() { errCh <- app.Run(ctx) }()

	reader.ch <- input.KeyDown
	time.Sleep(75 * time.Millisecond)
	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("Run returned err: %v", err)
	}

	// Table-driven coverage for pure formatting & color helpers.
	for _, rssi := range []int{-40, -60, -72, -90} {
		_ = rssiCol(rssi)
	}
	for _, g := range []string{"A", "B", "C", "D", "F"} {
		_ = gradeCol(g)
	}
	for _, z := range []string{wifiengine.ZoneTouch, wifiengine.ZoneNear, wifiengine.ZoneRoom, wifiengine.ZoneFar} {
		_ = zoneShort(z)
		_ = zoneCol(z)
	}
	for _, tag := range []string{"[CAM]", "[RTR]", "[IOT]", "[PRT]", "[NAS]", "[TV]", "[DEV]"} {
		_ = roleTagCol(tag)
	}
	for _, sev := range []string{"CRITICAL", "HIGH", "MEDIUM", "WARN", "LOW", "INFO"} {
		_ = severityCol(sev)
		_ = shortSeverity(sev)
	}
	for _, src := range []string{"WIFI_HIDDEN", "WIFI_AP", "LAN_RTSP", "LAN_HOST", "OTHER"} {
		_ = shortCamSource(src)
	}
	for _, lbl := range []string{
		"Consumer_Router", "Enterprise_AP", "Mesh_Node", "ISP_Gateway",
		"iOS_Hotspot", "Android_Hotspot", "IP_Camera_NVR", "IoT_SoftAP",
		"Printer_Direct", "Car_WiFi", "Drone_FPV", "Rogue_Hostapd", "Guest_Captive", "Unknown_AP",
	} {
		if shortMLClass(lbl) == "" {
			t.Errorf("shortMLClass(%q) empty", lbl)
		}
	}
	for _, st := range []string{
		wifiengine.MotionStateStill, wifiengine.MotionStateWalking,
		wifiengine.MotionStateDoor, wifiengine.MotionStateInterference, wifiengine.MotionStateLinkDrop,
	} {
		_, _ = motionVerdictDisplay(st)
	}
	for _, lvl := range []string{wifiengine.CrowdQuiet, wifiengine.CrowdModerate, wifiengine.CrowdBusy, wifiengine.CrowdPacked} {
		_ = crowdLevelCol(lvl)
	}
	for _, id := range []uint8{0x00, 0x01, 0x03, 0x05, 0x07, 0x0B, 0x2D, 0x30, 0x36, 0x3D, 0x46, 0x7F, 0xBF, 0xC0, 0xDD, 0xFF, 0x99} {
		if ieTagName(id) == "" {
			t.Errorf("ieTagName(%#x) empty", id)
		}
	}
	_ = formatPHYCapabilities(ieparse.BeaconIEInfo{HasVHT: true, Has80211k: true, CountryCode: "US"})
	_ = formatPHYCapabilities(ieparse.BeaconIEInfo{HasHT40: true, Has80211v: true})
	_ = formatPHYCapabilities(ieparse.BeaconIEInfo{HasHT: true, Has80211r: true})
	_ = formatPHYCapabilities(ieparse.BeaconIEInfo{})
	if absDelta(5, 12) != 7 || absDelta(12, 5) != 7 {
		t.Errorf("absDelta mismatch")
	}
}
