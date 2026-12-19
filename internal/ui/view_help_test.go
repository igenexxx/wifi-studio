package ui

import (
	"context"
	"testing"

	"wifi-studio/internal/input"
	"wifi-studio/internal/wifidrv"
)

func TestContextAwareHelpAllScreensAndBounds(t *testing.T) {
	app, _, canvas, _ := newTestApp(t, wifidrv.SceneOfficeMix)
	ctx := context.Background()

	setupCases := []struct {
		name      string
		setup     func()
		wantTitle string
	}{
		{"home simple", func() {
			app.Set.Settings.ExpertMode = false
			app.SetTab(TabHome)
		}, "HOME MENU"},
		{"home expert", func() {
			app.Set.Settings.ExpertMode = true
			app.SetTab(TabHome)
		}, "HOME MENU"},
		{"missions menu", func() {
			app.SetTab(TabMissions)
			app.setMissionStage(StageMenu)
		}, "QUICK MISSIONS"},
		{"missions running", func() {
			app.SetTab(TabMissions)
			app.setMissionStage(StageRunning)
		}, "MISSION RUNNING"},
		{"missions best channel", func() {
			app.SetTab(TabMissions)
			app.Missions.mu.Lock()
			app.Missions.Active = MissionBestChannel
			app.Missions.Stage = StageDone
			app.Missions.mu.Unlock()
		}, "MISSION: BEST CHANNEL"},
		{"missions room heatmap", func() {
			app.SetTab(TabMissions)
			app.Missions.mu.Lock()
			app.Missions.Active = MissionRoomHeatmap
			app.Missions.Stage = StageDone
			app.Missions.mu.Unlock()
		}, "MISSION: ROOM HEATMAP"},
		{"missions public safety", func() {
			app.SetTab(TabMissions)
			app.Missions.mu.Lock()
			app.Missions.Active = MissionPublicSafety
			app.Missions.Stage = StageDone
			app.Missions.mu.Unlock()
		}, "MISSION: PUBLIC SAFETY"},
		{"missions hidden cam", func() {
			app.SetTab(TabMissions)
			app.Missions.mu.Lock()
			app.Missions.Active = MissionHiddenCam
			app.Missions.Stage = StageDone
			app.Missions.mu.Unlock()
		}, "MISSION: HIDDEN CAM"},
		{"missions motion setup", func() {
			app.SetTab(TabMissions)
			app.Missions.mu.Lock()
			app.Missions.Active = MissionMotionTripwire
			app.Missions.Stage = StageDone
			app.Missions.mu.Unlock()
		}, "MISSION: MOTION SETUP"},
		{"missions learn home", func() {
			app.SetTab(TabMissions)
			app.Missions.mu.Lock()
			app.Missions.Active = MissionLearnHome
			app.Missions.Stage = StageDone
			app.Missions.mu.Unlock()
		}, "MISSION: LEARN HOME"},
		{"spectrum", func() {
			app.SetTab(TabSpectrum)
		}, "2.4G SPECTRUM"},
		{"radar list", func() {
			app.SetTab(TabRadar)
		}, "WI-FI RADAR"},
		{"radar action sheet", func() {
			app.SetTab(TabRadar)
			app.Radar.ActionSheet = true
		}, "SMART ACTION SHEET"},
		{"radar dossier", func() {
			app.SetTab(TabRadar)
			app.Radar.Inspecting = true
		}, "AP DOSSIER"},
		{"foxhunt", func() {
			app.SetTab(TabFoxhunt)
		}, "AP FOXHUNT"},
		{"link", func() {
			app.SetTab(TabLink)
		}, "LINK & HEALTH"},
		{"saved list", func() {
			app.SetTab(TabSaved)
		}, "SAVED & PCAP"},
		{"saved inspector", func() {
			app.SetTab(TabSaved)
			app.Saved.Inspecting = true
		}, "CAPTURE INSPECTOR"},
		{"settings simple", func() {
			app.Set.Settings.ExpertMode = false
			app.SetTab(TabSettings)
		}, "SETTINGS (SIMPLE)"},
		{"settings expert", func() {
			app.Set.Settings.ExpertMode = true
			app.SetTab(TabSettings)
		}, "SETTINGS (EXPERT)"},
		{"ie forensics tags", func() {
			app.SetTab(TabIEForensics)
			app.IEForensics.ShowAudit = false
		}, "IE FORENSICS (TAGS)"},
		{"ie forensics audit", func() {
			app.SetTab(TabIEForensics)
			app.IEForensics.ShowAudit = true
		}, "IE FORENSICS (AUDIT)"},
		{"wids", func() {
			app.SetTab(TabWIDS)
		}, "EVIL-TWIN WIDS"},
		{"lan list", func() {
			app.SetTab(TabLAN)
		}, "LAN & IOT RECON"},
		{"lan port audit", func() {
			app.SetTab(TabLAN)
			app.LAN.mu.Lock()
			app.LAN.Inspecting = true
			app.LAN.mu.Unlock()
		}, "LAN PORT AUDIT"},
		{"motion tripwire", func() {
			app.SetTab(TabMotion)
			app.Motion.CrowdSubTab = false
		}, "MOTION TRIPWIRE"},
		{"crowd pulse", func() {
			app.SetTab(TabMotion)
			app.Motion.CrowdSubTab = true
		}, "CROWD PULSE"},
		{"nettools ping", func() {
			app.SetTab(TabNetTools)
			app.NetTools.mu.Lock()
			app.NetTools.Mode = NetToolPing
			app.NetTools.mu.Unlock()
		}, "POCKET NET-TOOLS"},
		{"nettools wol", func() {
			app.SetTab(TabNetTools)
			app.NetTools.mu.Lock()
			app.NetTools.Mode = NetToolWoL
			app.NetTools.mu.Unlock()
		}, "NET-TOOLS (WOL)"},
		{"heatmap", func() {
			app.SetTab(TabHeatmap)
		}, "ROOM HEATMAP"},
		{"unknown tab fallback", func() {
			app.Set.Settings.ExpertMode = false
			app.Chrome.Tab = Tab(99)
		}, "HOME MENU"},
	}

	for _, tc := range setupCases {
		t.Run(tc.name, func(t *testing.T) {
			tc.setup()
			h := app.ActiveScreenHelp()
			if h.ScreenTitle != tc.wantTitle {
				t.Fatalf("ScreenTitle = %q, want %q", h.ScreenTitle, tc.wantTitle)
			}
			if h.Summary[0] == "" {
				t.Fatalf("Summary[0] must not be empty")
			}
			if len(h.Summary[0]) > helpSummaryMaxCh || len(h.Summary[1]) > helpSummaryMaxCh {
				t.Fatalf("summary line exceeds %d chars: %q (%d) / %q (%d)",
					helpSummaryMaxCh, h.Summary[0], len(h.Summary[0]), h.Summary[1], len(h.Summary[1]))
			}
			if len(h.Keys) == 0 {
				t.Fatalf("Keys must not be empty")
			}
			for _, k := range h.Keys {
				if k.Key == "" || len(k.Key) > 7 {
					t.Fatalf("keycap label %q must be 1..7 chars", k.Key)
				}
				if k.Desc == "" || len(k.Desc) > helpDescMaxCh {
					t.Fatalf("key desc %q must be 1..%d chars", k.Desc, helpDescMaxCh)
				}
			}

			// Open Help via KeyH, render every page without panic, verify wrap, and close cleanly.
			app.HandleKey(ctx, input.KeyH)
			if !app.Chrome.HelpOpen || app.Chrome.HelpPage != 0 {
				t.Fatalf("expected HelpOpen=true HelpPage=0, got open=%v page=%d", app.Chrome.HelpOpen, app.Chrome.HelpPage)
			}
			pages := h.PageCount()
			for p := range pages {
				if app.Chrome.HelpPage != p {
					t.Fatalf("HelpPage = %d, want %d", app.Chrome.HelpPage, p)
				}
				app.Render(canvas)
				if pages > 1 {
					app.HandleKey(ctx, input.KeyRight)
				}
			}
			if pages > 1 && app.Chrome.HelpPage != 0 {
				t.Fatalf("expected HelpPage wrap back to 0, got %d", app.Chrome.HelpPage)
			}
			if pages > 1 {
				app.HandleKey(ctx, input.KeyLeft)
				if app.Chrome.HelpPage != pages-1 {
					t.Fatalf("expected KeyLeft wrap to %d, got %d", pages-1, app.Chrome.HelpPage)
				}
			}
			// Close on Back.
			app.HandleKey(ctx, input.KeyBack)
			if app.Chrome.HelpOpen {
				t.Fatalf("expected KeyBack to close Help modal")
			}
			// Re-open and close on KeyH.
			app.HandleKey(ctx, input.KeyH)
			if !app.Chrome.HelpOpen {
				t.Fatalf("expected KeyH to re-open Help modal")
			}
			app.HandleKey(ctx, input.KeyH)
			if app.Chrome.HelpOpen {
				t.Fatalf("expected KeyH to close Help modal")
			}
		})
	}
}
