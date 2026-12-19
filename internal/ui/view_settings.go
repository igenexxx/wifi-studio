package ui

import (
	"context"
	"fmt"
	"slices"

	"wifi-studio/internal/config"
	"wifi-studio/internal/fb"
	"wifi-studio/internal/input"
)

const settingsRows = 8

var validScanIntervalsMs = []int{500, 1000, 2000, 5000, 10000, 15000}

func (a *App) handleSettingsKey(ctx context.Context, k input.KeyAction) {
	switch k {
	case input.KeyUp:
		a.Set.Cursor = (a.Set.Cursor + settingsRows - 1) % settingsRows
	case input.KeyDown:
		a.Set.Cursor = (a.Set.Cursor + 1) % settingsRows
	case input.KeyLeft:
		a.adjustSetting(ctx, -1)
	case input.KeyRight, input.KeyEnter, input.KeySoft4:
		a.adjustSetting(ctx, 1)
	case input.KeySoft5:
		a.Set.Settings = config.DefaultSettings()
		a.persistSettings()
		if a.engine != nil {
			a.engine.UpdateSettings(a.Set.Settings)
		}
		a.showToast("Settings reset to defaults", fb.ColAmber)
	case input.KeySoft6:
		a.learnBaselineFromSettings(ctx)
	case input.KeySoft7:
		a.clearBaselineFromSettings()
	case input.KeySoft8:
		a.SetTab(TabHome)
	}
}

func (a *App) adjustSetting(ctx context.Context, dir int) {
	s := &a.Set.Settings
	switch a.Set.Cursor {
	case 0:
		s.ExpertMode = !s.ExpertMode
	case 1:
		idx := max(0, slices.Index(validScanIntervalsMs, s.ScanIntervalMs))
		s.ScanIntervalMs = validScanIntervalsMs[(idx+len(validScanIntervalsMs)+dir)%len(validScanIntervalsMs)]
	case 2:
		s.GeigerAudio = !s.GeigerAudio
	case 3:
		s.MotionAlertSound = !s.MotionAlertSound
	case 4:
		s.MotionSensitivity += float32(dir) * 0.25
		if s.MotionSensitivity < config.MinMotionSensitivity {
			s.MotionSensitivity = config.MaxMotionSensitivity
		} else if s.MotionSensitivity > config.MaxMotionSensitivity {
			s.MotionSensitivity = config.MinMotionSensitivity
		}
	case 5:
		s.ResearchAck = !s.ResearchAck
	case 6:
		if dir < 0 {
			a.clearBaselineFromSettings()
		} else {
			a.learnBaselineFromSettings(ctx)
		}
		return
	case 7:
		s.MCPEnabled = !s.MCPEnabled
	}
	s.Sanitize()
	a.persistSettings()
	if a.engine != nil {
		a.engine.UpdateSettings(*s)
	}
	if a.Set.Cursor == 7 {
		if s.MCPEnabled {
			a.showToast("MCP Server ENABLED (--mcp)", fb.ColEmerald)
		} else {
			a.showToast("MCP Server DISABLED", fb.ColAmber)
		}
	}
}

func (a *App) learnBaselineFromSettings(ctx context.Context) {
	if a.engine == nil {
		return
	}
	env, err := a.engine.LearnHomeBaseline(ctx)
	if err != nil {
		a.showToast("Baseline err: "+truncate(err.Error(), 20), fb.ColRed)
		return
	}
	a.RefreshSnapshot()
	a.showToast(fmt.Sprintf("Learned %d APs + %d LAN", len(env.TrustedAPs), len(env.TrustedHosts)), fb.ColEmerald)
}

func (a *App) clearBaselineFromSettings() {
	if a.engine == nil {
		return
	}
	if err := a.engine.ClearBaseline(); err != nil {
		a.showToast("Clear err: "+truncate(err.Error(), 22), fb.ColRed)
		return
	}
	a.RefreshSnapshot()
	a.showToast("Home baseline cleared", fb.ColAmber)
}

func (a *App) drawSettings(c *fb.Canvas) {
	s := a.Set.Settings
	modeVal, modeCol := "SIMPLE", fb.ColCyan
	if s.ExpertMode {
		modeVal, modeCol = "EXPERT", fb.ColMagenta
	}
	ackVal, ackCol := "NOT ACK", fb.ColAmber
	if s.ResearchAck {
		ackVal, ackCol = "ACKED", fb.ColEmerald
	}
	baseVal := fmt.Sprintf("%d APs", len(a.snap.KnownEnv.TrustedAPs))
	baseCol := fb.ColMuted
	if len(a.snap.KnownEnv.TrustedAPs) > 0 {
		baseCol = fb.ColEmerald
	}

	rows := [settingsRows]struct {
		Label string
		Val   string
		Col   uint16
	}{
		{"UI Mode", modeVal, modeCol},
		{"Scan Interval", fmt.Sprintf("%dms", s.ScanIntervalMs), fb.ColCyan},
		{"Geiger Audio", onOff(s.GeigerAudio), boolCol(s.GeigerAudio, fb.ColEmerald, fb.ColMuted)},
		{"Motion Alert Sound", onOff(s.MotionAlertSound), boolCol(s.MotionAlertSound, fb.ColEmerald, fb.ColMuted)},
		{"Motion Sensitivity", fmt.Sprintf("%.2fx", s.MotionSensitivity), fb.ColAmber},
		{"Research Disclaimer", ackVal, ackCol},
		{"Home Baseline (Z/C)", baseVal, baseCol},
		{"MCP Server (--mcp)", onOff(s.MCPEnabled), boolCol(s.MCPEnabled, fb.ColEmerald, fb.ColAmber)},
	}
	const (
		vis   = 6
		rowH  = 19
		rowY0 = 21
	)
	start := 0
	if a.Set.Cursor >= vis {
		start = a.Set.Cursor - vis + 1
	}
	for i := range min(vis, settingsRows-start) {
		idx := start + i
		r := rows[idx]
		y := rowY0 + i*rowH
		bg, border := fb.ColSurface, fb.ColBorder
		if idx == a.Set.Cursor {
			bg, border = fb.ColNavActive, fb.ColCyan
		}
		c.FillRect(6, y, 308, rowH-2, bg)
		c.DrawRect(6, y, 308, rowH-2, border)
		prefix := "  "
		if idx == a.Set.Cursor {
			prefix = "> "
		}
		c.DrawText(10, y+5, prefix+r.Label, fb.ColFg, 1)
		c.DrawText(224, y+5, truncate(r.Val, 13), r.Col, 1)
	}
	a.drawNavBarStyled(c, [5]string{"EDIT", "RESET", "LEARN", "CLEAR", "HOME"}, [5]uint16{fb.ColCyan, 0, fb.ColEmerald, fb.ColAmber, 0})
}

func onOff(v bool) string {
	if v {
		return "ENABLED"
	}
	return "DISABLED"
}

func boolCol(v bool, yes, no uint16) uint16 {
	if v {
		return yes
	}
	return no
}
