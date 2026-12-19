package ui

import (
	"context"
	"fmt"

	"wifi-studio/internal/fb"
	"wifi-studio/internal/input"
	"wifi-studio/internal/wifiengine"
)

func (a *App) handleMotionKey(ctx context.Context, k input.KeyAction) {
	if k == input.KeyTab || k == input.KeySoft6 {
		a.Motion.CrowdSubTab = !a.Motion.CrowdSubTab
		return
	}
	if a.Motion.CrowdSubTab {
		switch k {
		case input.KeySoft4:
			if a.engine != nil {
				go func() {
					_, _ = a.engine.ScanNow(ctx, false)
				}()
				a.showToast("Refreshing Crowd Pulse...", fb.ColCyan)
			}
		case input.KeySoft5:
			a.SetTab(TabSpectrum)
		case input.KeySoft7:
			a.SetTab(TabRadar)
		case input.KeySoft8:
			a.SetTab(TabHome)
		}
		return
	}

	switch k {
	case input.KeySoft4, input.KeyEnter:
		if a.engine != nil {
			next := !a.snap.Motion.Armed
			a.engine.SetMotionArmed(next)
			a.RefreshSnapshot()
			if next {
				a.showToast("Motion Tripwire ARMED", fb.ColRed)
			} else {
				a.showToast("Motion Tripwire DISARMED", fb.ColMuted)
			}
		}
	case input.KeySoft5:
		if a.engine != nil {
			a.engine.CalibrateMotion()
			a.RefreshSnapshot()
			a.showToast(fmt.Sprintf("Baseline calibrated (%.1f dBm)", a.snap.Motion.BaseMeanRSSI), fb.ColEmerald)
		}
	case input.KeySoft7:
		if len(a.snap.Motion.Events) > 0 {
			a.Motion.ClearedEvent = a.snap.Motion.Events[0].Timestamp
		}
		a.showToast("Motion log display cleared", fb.ColMuted)
	case input.KeySoft8:
		a.SetTab(TabHome)
	}
}

func (a *App) drawMotion(c *fb.Canvas) {
	if a.Motion.CrowdSubTab {
		a.drawCrowdPulse(c)
		return
	}
	m := a.snap.Motion
	verdictLbl, verdictCol := motionVerdictDisplay(m.State)

	// Verdict & Armed/Calibrated banner (y = 19..46).
	c.FillRect(6, 19, 308, 28, fb.ColSurfaceAlt)
	c.DrawRect(6, 19, 308, 28, verdictCol)
	armLbl, armCol := "[IDLE]", fb.ColMuted
	if m.Armed {
		armLbl, armCol = "[ARMED]", fb.ColRed
	}
	calLbl, calCol := "[UNCAL]", fb.ColAmber
	if m.Calibrated {
		calLbl, calCol = "[CAL]", fb.ColEmerald
	}
	c.DrawText(10, 22, armLbl, armCol, 1)
	c.DrawText(56, 22, calLbl, calCol, 1)
	c.DrawText(104, 22, fmt.Sprintf("ML:%.0f%%  RSSI:%ddBm", m.Confidence*100, a.snap.Link.RSSI), fb.ColCyan, 1)
	c.DrawText(252, 22, fmt.Sprintf("S:%.1fx", a.Set.Settings.MotionSensitivity), fb.ColMuted, 1)

	c.DrawText(10, 34, verdictLbl, verdictCol, 1)
	c.DrawText(134, 34, fmt.Sprintf("VAR:%.2f  PEAK dB:%.1f", m.Variance, m.PeakDeltaDB), fb.ColFg, 1)

	// Live 10 Hz multipath RSSI delta oscilloscope (y = 50..117).
	c.FillRect(6, 50, 308, 67, fb.ColSurface)
	c.DrawRect(6, 50, 308, 67, fb.ColBorder)
	c.DrawText(10, 53, "10Hz MULTIPATH RSSI DELTA (-10..+10 dB)", fb.ColMuted, 1)
	midY := 87
	c.HLine(10, midY, 300, fb.ColSurfaceAlt)
	c.DrawText(286, 53, "+10", fb.ColMuted, 1)
	c.DrawText(286, 107, "-10", fb.ColMuted, 1)
	deltas := computeRSSIDeltas(a.snap.LinkHistory, m.Calibrated, m.BaseMeanRSSI)
	if len(deltas) > 0 {
		c.DrawSparkline(10, 62, 274, 50, deltas, -10.0, 10.0, verdictCol)
	}

	// Recent motion log line (y = 120..140).
	c.FillRect(6, 120, 308, 20, fb.ColSurfaceAlt)
	c.DrawRect(6, 120, 308, 20, fb.ColBorder)
	if len(m.Events) > 0 && m.Events[0].Timestamp != a.Motion.ClearedEvent {
		ev := m.Events[0]
		ts := ev.Timestamp
		if len(ts) >= 19 {
			ts = ts[11:19]
		}
		c.DrawText(10, 123, fmt.Sprintf("LOG %s [%s] %.0f%%", ts, ev.Kind, ev.Confidence*100), fb.ColAmber, 1)
		c.DrawText(10, 132, truncate(asciiClean(ev.Detail), 49), fb.ColMuted, 1)
	} else {
		c.DrawText(10, 126, "Stationary baseline -> 5 CAL then 4 ARM to log", fb.ColMuted, 1)
	}

	armBtn, armBtnCol := "ARM", fb.ColRed
	if m.Armed {
		armBtn, armBtnCol = "DIS", fb.ColAmber
	}
	a.drawNavBarStyled(c, [5]string{armBtn, "CAL", "CROWD", "CLR", "HOME"}, [5]uint16{armBtnCol, fb.ColEmerald, fb.ColCyan, 0, 0})
}

func (a *App) drawCrowdPulse(c *fb.Canvas) {
	cr := a.snap.Crowd
	col := crowdLevelCol(cr.Level)

	// Venue busyness gauge (y = 19..66).
	c.FillRect(6, 19, 308, 47, fb.ColSurfaceAlt)
	c.DrawRect(6, 19, 308, 47, col)
	c.DrawText(12, 23, "VENUE BUSYNESS (CROWD PULSE)", fb.ColMuted, 1)
	c.DrawText(12, 34, cr.Level, col, 2)
	c.DrawText(198, 34, fmt.Sprintf("%3d/100", cr.Score), col, 2)
	c.FillRect(12, 54, 296, 8, fb.ColBg)
	if w := (294 * max(0, min(100, cr.Score))) / 100; w > 0 {
		c.FillRect(13, 55, w, 6, col)
	}

	// 3 KPI tiles (y = 70..108).
	tiles := [3]struct {
		lbl string
		val string
		col uint16
	}{
		{"BSS STATIONS", fmt.Sprintf("%d", cr.TotalStations), fb.ColCyan},
		{"AVG AIRTIME", fmt.Sprintf("%d%%", cr.AvgUtilPct), fb.ColAmber},
		{"HOTSPOTS", fmt.Sprintf("%d", cr.HotspotCount), fb.ColMagenta},
	}
	for i, t := range tiles {
		x := 6 + i*104
		c.FillRect(x, 70, 100, 38, fb.ColSurface)
		c.DrawRect(x, 70, 100, 38, fb.ColBorder)
		c.DrawTextCentered(x+50, 74, t.lbl, fb.ColMuted, 1)
		c.DrawTextCentered(x+50, 88, t.val, t.col, 2)
	}

	// Plain-English summary (y = 112..140).
	c.FillRect(6, 112, 308, 28, fb.ColSurface)
	c.DrawRect(6, 112, 308, 28, fb.ColBorder)
	c.DrawText(10, 116, truncate(asciiClean(cr.Summary), 49), fb.ColFg, 1)
	c.DrawText(10, 128, fmt.Sprintf("Passive 802.11 BSS Load across %d visible APs", len(a.snap.APs)), fb.ColMuted, 1)

	a.drawNavBarStyled(c, [5]string{"SCAN", "SPEC", "MOT", "RADAR", "HOME"}, [5]uint16{fb.ColCyan, 0, fb.ColMagenta, 0, 0})
}

func motionVerdictDisplay(state string) (string, uint16) {
	switch state {
	case wifiengine.MotionStateWalking:
		return "HUMAN MOTION", fb.ColRed
	case wifiengine.MotionStateDoor:
		return "DOOR EVENT", fb.ColAmber
	case wifiengine.MotionStateInterference:
		return "RF BURST", fb.ColMagenta
	case wifiengine.MotionStateLinkDrop:
		return "LINK DROP", fb.ColAmber
	default:
		return "STILL", fb.ColEmerald
	}
}

func crowdLevelCol(lvl string) uint16 {
	switch lvl {
	case wifiengine.CrowdPacked:
		return fb.ColRed
	case wifiengine.CrowdBusy:
		return fb.ColAmber
	case wifiengine.CrowdModerate:
		return fb.ColCyan
	default:
		return fb.ColEmerald
	}
}

func computeRSSIDeltas(hist []float32, calibrated bool, baseMean float32) []float32 {
	if len(hist) == 0 {
		return nil
	}
	base := baseMean
	if !calibrated {
		var sum float32
		for _, v := range hist {
			sum += v
		}
		base = sum / float32(len(hist))
	}
	out := make([]float32, len(hist))
	for i, v := range hist {
		out[i] = max(float32(-10), min(float32(10), v-base))
	}
	return out
}
