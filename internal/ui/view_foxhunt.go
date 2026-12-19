package ui

import (
	"fmt"

	"wifi-studio/internal/fb"
	"wifi-studio/internal/input"
	"wifi-studio/internal/wifiml"
)

func (a *App) handleFoxhuntKey(k input.KeyAction) {
	switch k {
	case input.KeySoft4:
		a.Set.Settings.GeigerAudio = !a.Set.Settings.GeigerAudio
		a.persistSettings()
		if a.engine != nil {
			a.engine.UpdateSettings(a.Set.Settings)
		}
		if a.Set.Settings.GeigerAudio {
			a.showToast("Geiger Audio: ON", fb.ColEmerald)
		} else {
			a.showToast("Geiger Audio: OFF", fb.ColMuted)
		}
	case input.KeyLeft, input.KeyRight, input.KeySoft5:
		if len(a.snap.APs) == 0 {
			return
		}
		cur := 0
		for i, ap := range a.snap.APs {
			if ap.BSSID == a.Foxhunt.TargetBSSID {
				cur = i
				break
			}
		}
		dir := 1
		if k == input.KeyLeft {
			dir = -1
		}
		next := (cur + len(a.snap.APs) + dir) % len(a.snap.APs)
		ap := a.snap.APs[next]
		a.lockFoxhuntAP(ap.BSSID)
		lbl := ap.SSID
		if lbl == "" {
			lbl = ap.BSSID
		}
		a.showToast("Target: "+truncate(asciiClean(lbl), 22), fb.ColCyan)
	case input.KeySoft6:
		if a.Foxhunt.TargetBSSID != "" {
			a.lockFoxhuntAP(a.Foxhunt.TargetBSSID)
			a.showToast("Kalman filter reset", fb.ColAmber)
		}
	case input.KeySoft7:
		a.SetTab(TabRadar)
	case input.KeySoft8:
		a.SetTab(TabHome)
	}
}

func (a *App) drawFoxhunt(c *fb.Canvas) {
	fh := a.snap.Foxhunt
	trendCol := fb.ColCyan
	switch fh.Kalman.Trend {
	case wifiml.TrendCloser:
		trendCol = fb.ColEmerald
	case wifiml.TrendFarther:
		trendCol = fb.ColRed
	}

	// Top Kalman telemetry card (y = 19..62).
	c.FillRect(6, 19, 308, 43, fb.ColSurface)
	c.DrawRect(6, 19, 308, 43, trendCol)
	title := fh.TargetSSID
	if title == "" {
		if fh.TargetBSSID != "" {
			title = "<HIDDEN>"
		} else {
			title = "Select AP (5 NEXT)"
		}
	}
	c.DrawText(10, 22, truncate(asciiClean(title), 22), fb.ColFg, 1)
	if fh.Channel > 0 {
		c.DrawText(152, 22, fmt.Sprintf("Ch%02d", fh.Channel), fb.ColCyan, 1)
	}
	c.DrawText(188, 22, truncate(fh.TargetBSSID, 17), fb.ColMuted, 1)

	if fh.Kalman.Samples > 0 {
		c.DrawText(10, 36, fmt.Sprintf("%4.0fdB", fh.Kalman.Estimate), trendCol, 2)
		c.DrawText(104, 36, truncate(fh.Kalman.Trend, 7), trendCol, 2)
		c.DrawText(214, 36, fmt.Sprintf("~%.1fm", fh.Kalman.EstDistanceM), fb.ColFg, 2)
	} else {
		c.DrawText(10, 39, "WAITING FOR AP BEACON SIGNAL...", fb.ColMuted, 1)
	}

	// Horizontal proximity bar (y = 66..78).
	prox := fh.Kalman.ProximityPct
	c.FillRect(6, 66, 308, 12, fb.ColSurface)
	c.DrawRect(6, 66, 308, 12, fb.ColBorder)
	if fillW := (304 * prox) / 100; fillW > 0 {
		c.FillRect(8, 68, fillW, 8, trendCol)
	}
	txtCol := fb.ColFg
	if prox > 48 {
		txtCol = fb.ColBg
	}
	c.DrawTextCentered(160, 68, fmt.Sprintf("PROXIMITY %d%%  RAW:%ddBm", prox, fh.RawRSSI), txtCol, 1)

	// 60-point live sparkline (y = 82..139).
	c.FillRect(6, 82, 308, 57, fb.ColSurface)
	c.DrawRect(6, 82, 308, 57, fb.ColBorder)
	c.DrawText(10, 85, fmt.Sprintf("KALMAN RSSI TRACE (-95..-30 dBm)  N:%d", fh.Kalman.Samples), fb.ColMuted, 1)
	c.HLine(10, 114, 300, fb.ColSurfaceAlt)
	if len(fh.History) > 0 {
		c.DrawSparkline(10, 96, 300, 38, fh.History, -95, -30, trendCol)
	}

	geigLbl, geigCol := "GEIG", fb.ColEmerald
	if a.Set.Settings.GeigerAudio {
		geigLbl, geigCol = "MUTE", fb.ColRed
	}
	a.drawNavBarStyled(c, [5]string{geigLbl, "NEXT", "RST", "RADAR", "HOME"}, [5]uint16{geigCol, fb.ColCyan, 0, 0, 0})
}
