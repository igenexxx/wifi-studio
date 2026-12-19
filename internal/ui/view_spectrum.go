package ui

import (
	"cmp"
	"context"
	"fmt"
	"slices"

	"wifi-studio/internal/fb"
	"wifi-studio/internal/input"
	"wifi-studio/internal/wifidrv"
	"wifi-studio/internal/wifiengine"
)

const (
	specPlotX0 = 28
	specPlotX1 = 313
	specPlotY0 = 34
	specPlotY1 = 128
)

func (a *App) recordWaterfallRow(snap wifiengine.EngineSnapshot) {
	if snap.LastScanAt.IsZero() {
		return
	}
	if !a.Spectrum.LastScanStamp.IsZero() && snap.LastScanAt.Equal(a.Spectrum.LastScanStamp) && len(a.Spectrum.Waterfall) > 0 {
		return
	}
	a.Spectrum.LastScanStamp = snap.LastScanAt
	var row [13]float32
	for i := range 13 {
		ch := snap.Channels.Channels[i]
		e := float32(100-ch.CleanScore) / 100.0
		if ch.APCount > 0 {
			sig := float32(ch.StrongestRSSI+100) / 70.0
			e = max(e, sig)
		}
		row[i] = max(float32(0), min(float32(1), e))
	}
	a.Spectrum.Waterfall = append([][13]float32{row}, a.Spectrum.Waterfall...)
	if len(a.Spectrum.Waterfall) > waterfallMaxRows {
		a.Spectrum.Waterfall = a.Spectrum.Waterfall[:waterfallMaxRows]
	}
}

func (a *App) handleSpectrumKey(ctx context.Context, k input.KeyAction) {
	switch k {
	case input.KeySoft4:
		if a.engine != nil {
			go func() {
				_, _ = a.engine.ScanNow(ctx, true)
			}()
			a.showToast("Scanning 2.4 GHz channels...", fb.ColCyan)
		}
	case input.KeySoft5:
		plan := a.snap.Channels
		a.showToast(fmt.Sprintf("Best 1/6/11: Ch %d (%d/100)", plan.BestChannel, plan.BestScore), cleanScoreCol(plan.BestScore))
	case input.KeySoft6, input.KeyTab, input.KeyLeft, input.KeyRight:
		dir := 1
		if k == input.KeyLeft {
			dir = -1
		}
		a.Spectrum.Mode = SpectrumMode((int(a.Spectrum.Mode) + 3 + dir) % 3)
		a.showToast("Spectrum View: "+a.Spectrum.Mode.Label(), fb.ColCyan)
	case input.KeySoft7:
		a.SetTab(TabRadar)
	case input.KeySoft8:
		a.SetTab(TabHome)
	}
}

func (a *App) drawSpectrum(c *fb.Canvas) {
	plan := a.snap.Channels
	bestCol := cleanScoreCol(plan.BestScore)

	// Top status strip (y = 19..31).
	c.FillRect(6, 19, 174, 13, fb.ColSurfaceAlt)
	c.DrawRect(6, 19, 174, 13, bestCol)
	c.DrawText(10, 22, fmt.Sprintf("BEST: CH %2d (%d/100)", plan.BestChannel, plan.BestScore), bestCol, 1)

	c.FillRect(184, 19, 130, 13, fb.ColSurfaceAlt)
	c.DrawRect(184, 19, 130, 13, fb.ColBorder)
	c.DrawText(190, 22, fmt.Sprintf("%s | %2d APs", a.Spectrum.Mode.Label(), len(a.snap.APs)), fb.ColCyan, 1)

	switch a.Spectrum.Mode {
	case SpecCongestionBars:
		a.drawSpectrumBars(c, plan)
	case SpecWaterfall:
		a.drawSpectrumWaterfall(c, plan)
	default:
		a.drawSpectrumBellCurves(c, plan)
	}

	a.drawNavBarStyled(c, [5]string{"SCAN", "BEST", "VIEW", "RADAR", "HOME"}, [5]uint16{fb.ColCyan, bestCol, fb.ColAmber, 0, 0})
}

func channelCenterX(ch int) int {
	return 48 + (ch-1)*20
}

func rssiToSpecY(rssi int) int {
	clamped := max(-100, min(-25, rssi))
	h := ((clamped + 100) * (specPlotY1 - specPlotY0 - 4)) / 75
	return specPlotY1 - h
}

func apCurveColors(ap wifiengine.APSnapshot, connBSSID string, plan wifiengine.ChannelPlan) (lineCol, fillCol uint16) {
	if ap.EvilTwinSuspect || ap.IE.IsOpen || ap.IE.IsWEP {
		return fb.ColRed, fb.RGB565(0x3a, 0x10, 0x14)
	}
	if connBSSID != "" && wifidrv.NormalizeMAC(connBSSID) == ap.BSSID {
		return fb.ColCyan, fb.RGB565(0x08, 0x30, 0x40)
	}
	chCongested := ap.Channel >= 1 && ap.Channel <= 13 && plan.Channels[ap.Channel-1].CleanScore < 50
	if (ap.IE.WPSPresent && !ap.IE.WPSLocked) || chCongested {
		return fb.ColAmber, fb.RGB565(0x36, 0x22, 0x06)
	}
	return fb.ColEmerald, fb.RGB565(0x0a, 0x33, 0x22)
}

func (a *App) drawSpectrumBellCurves(c *fb.Canvas, plan wifiengine.ChannelPlan) {
	c.FillRect(specPlotX0, specPlotY0, specPlotX1-specPlotX0+1, specPlotY1-specPlotY0+1, fb.ColSurface)
	for _, dbm := range []int{-40, -60, -80} {
		gy := rssiToSpecY(dbm)
		c.HLine(specPlotX0+1, gy, specPlotX1-specPlotX0-1, fb.ColSurfaceAlt)
	}
	for _, ch := range []int{1, 6, 11} {
		c.VLine(channelCenterX(ch), specPlotY0+1, specPlotY1-specPlotY0-1, fb.ColBorder)
	}

	// Draw weakest-first so strongest / connected / rogue lobes stand out cleanly.
	aps := slices.Clone(a.snap.APs)
	slices.SortFunc(aps, func(x, y wifiengine.APSnapshot) int {
		if c := cmp.Compare(x.RSSI, y.RSSI); c != 0 {
			return c
		}
		return cmp.Compare(x.BSSID, y.BSSID)
	})

	conn := a.snap.Adapter.ConnectedBSSID
	// Pass 1: dim parabolic fills weakest-first.
	for _, ap := range aps {
		if ap.Channel < 1 || ap.Channel > 13 {
			continue
		}
		cx := channelCenterX(ap.Channel)
		h := max(4, specPlotY1-rssiToSpecY(ap.RSSI))
		halfW := 36
		if ap.IE.HasHT40 {
			halfW = 48
		}
		_, fillCol := apCurveColors(ap, conn, plan)
		c.DrawBellCurve(cx, specPlotY1, halfW, h, fillCol, fillCol)
	}
	// Pass 2: crisp 1px outlines weakest-first so overlapping curves stay clearly visible.
	for _, ap := range aps {
		if ap.Channel < 1 || ap.Channel > 13 {
			continue
		}
		cx := channelCenterX(ap.Channel)
		h := max(4, specPlotY1-rssiToSpecY(ap.RSSI))
		halfW := 36
		if ap.IE.HasHT40 {
			halfW = 48
		}
		lineCol, _ := apCurveColors(ap, conn, plan)
		c.DrawBellCurve(cx, specPlotY1, halfW, h, lineCol, 0)
	}

	// Mask side bleed and paint crisp Y-axis ticks + border.
	c.FillRect(0, specPlotY0, specPlotX0, specPlotY1-specPlotY0+2, fb.ColBg)
	c.FillRect(specPlotX1+1, specPlotY0, fb.ScreenW-specPlotX1-1, specPlotY1-specPlotY0+2, fb.ColBg)
	c.DrawRect(specPlotX0, specPlotY0, specPlotX1-specPlotX0+1, specPlotY1-specPlotY0+1, fb.ColBorder)
	for _, tick := range []struct {
		dbm int
		lbl string
	}{{-30, "-30"}, {-55, "-55"}, {-80, "-80"}, {-100, "-100"}} {
		ty := max(specPlotY0+1, min(specPlotY1-7, rssiToSpecY(tick.dbm)-3))
		c.DrawText(2, ty, tick.lbl, fb.ColMuted, 1)
	}

	// Draw non-overlapping SSID labels for strongest peaks.
	drawSpectrumPeakLabels(c, aps, conn, plan)
	drawChannelAxis(c, plan.BestChannel)
}

func drawSpectrumPeakLabels(c *fb.Canvas, aps []wifiengine.APSnapshot, conn string, plan wifiengine.ChannelPlan) {
	type box struct{ x0, x1, y int }
	var placed []box
	for i := len(aps) - 1; i >= 0 && len(placed) < 4; i-- {
		ap := aps[i]
		if ap.Channel < 1 || ap.Channel > 13 {
			continue
		}
		lbl := ap.SSID
		if lbl == "" {
			lbl = "<HID>"
		}
		lbl = truncate(asciiClean(lbl), 11)
		w := len(lbl) * 6
		cx := channelCenterX(ap.Channel)
		x0 := max(specPlotX0+2, min(specPlotX1-w-2, cx-w/2))
		x1 := x0 + w
		y := max(specPlotY0+2, rssiToSpecY(ap.RSSI)-9)
		collide := false
		for _, p := range placed {
			if x0 < p.x1+4 && x1+4 > p.x0 && absDelta(y, p.y) < 10 {
				collide = true
				break
			}
		}
		if collide {
			continue
		}
		lineCol, _ := apCurveColors(ap, conn, plan)
		c.FillRect(x0-1, y-1, w+2, 9, fb.ColBg)
		c.DrawText(x0, y, lbl, lineCol, 1)
		placed = append(placed, box{x0, x1, y})
	}
}

func (a *App) drawSpectrumBars(c *fb.Canvas, plan wifiengine.ChannelPlan) {
	c.FillRect(specPlotX0, specPlotY0, specPlotX1-specPlotX0+1, specPlotY1-specPlotY0+1, fb.ColSurface)
	c.DrawRect(specPlotX0, specPlotY0, specPlotX1-specPlotX0+1, specPlotY1-specPlotY0+1, fb.ColBorder)
	c.DrawText(4, specPlotY0+2, "100", fb.ColMuted, 1)
	c.DrawText(10, (specPlotY0+specPlotY1)/2-3, "50", fb.ColMuted, 1)
	c.DrawText(16, specPlotY1-7, "0", fb.ColMuted, 1)

	maxBarH := specPlotY1 - specPlotY0 - 14
	for i := range 13 {
		ch := plan.Channels[i]
		cx := channelCenterX(ch.Channel)
		h := max(2, (ch.CleanScore*maxBarH)/100)
		col := cleanScoreCol(ch.CleanScore)
		c.FillRect(cx-7, specPlotY1-h, 15, h, col)
		if ch.Channel == plan.BestChannel {
			c.DrawRect(cx-8, specPlotY1-h-1, 17, h+2, fb.ColFg)
		}
		if ch.APCount > 0 {
			c.DrawTextCentered(cx+1, max(specPlotY0+2, specPlotY1-h-9), fmt.Sprintf("%d", ch.APCount), fb.ColFg, 1)
		}
	}
	drawChannelAxis(c, plan.BestChannel)
}

func (a *App) drawSpectrumWaterfall(c *fb.Canvas, plan wifiengine.ChannelPlan) {
	c.FillRect(specPlotX0, specPlotY0, specPlotX1-specPlotX0+1, specPlotY1-specPlotY0+1, fb.ColBg)
	c.DrawRect(specPlotX0, specPlotY0, specPlotX1-specPlotX0+1, specPlotY1-specPlotY0+1, fb.ColBorder)
	c.DrawText(4, specPlotY0+4, "NOW", fb.ColCyan, 1)
	c.DrawText(4, specPlotY1-9, "OLD", fb.ColMuted, 1)

	rows := a.Spectrum.Waterfall
	if len(rows) == 0 {
		c.DrawTextCentered(170, 78, "Collecting 2.4 GHz waterfall frames...", fb.ColMuted, 1)
	} else {
		rowH := 2
		maxVis := (specPlotY1 - specPlotY0 - 2) / rowH
		for r := range min(len(rows), maxVis) {
			y := specPlotY0 + 1 + r*rowH
			for chIdx := range 13 {
				cx := channelCenterX(chIdx + 1)
				col := fb.WaterfallColor(rows[r][chIdx])
				c.FillRect(cx-9, y, 20, rowH, col)
			}
		}
	}
	drawChannelAxis(c, plan.BestChannel)
}

func drawChannelAxis(c *fb.Canvas, bestCh int) {
	for ch := 1; ch <= 13; ch++ {
		cx := channelCenterX(ch)
		col := fb.ColMuted
		if ch == bestCh {
			c.FillRect(cx-8, 130, 17, 11, fb.ColNavActive)
			c.DrawRect(cx-8, 130, 17, 11, fb.ColEmerald)
			col = fb.ColEmerald
		} else if ch == 1 || ch == 6 || ch == 11 {
			col = fb.ColCyan
		}
		c.DrawTextCentered(cx+1, 132, fmt.Sprintf("%d", ch), col, 1)
	}
}

func absDelta(a, b int) int {
	if a > b {
		return a - b
	}
	return b - a
}
