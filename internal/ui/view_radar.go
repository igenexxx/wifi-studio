package ui

import (
	"context"
	"fmt"

	"wifi-studio/internal/fb"
	"wifi-studio/internal/input"
	"wifi-studio/internal/wifiengine"
)

func (a *App) filteredAPs() []wifiengine.APSnapshot {
	out := make([]wifiengine.APSnapshot, 0, len(a.snap.APs))
	for _, ap := range a.snap.APs {
		switch a.Radar.Filter {
		case FilterOpenWEP:
			if !ap.IE.IsOpen && !ap.IE.IsWEP {
				continue
			}
		case FilterWPS:
			if !ap.IE.WPSPresent || ap.IE.WPSLocked {
				continue
			}
		case FilterNew:
			if !ap.IsNew {
				continue
			}
		case FilterThreat:
			if !ap.EvilTwinSuspect && !ap.Threat.IsAnomaly && ap.Grade.Grade != "F" && ap.Grade.Grade != "D" {
				continue
			}
		case FilterNear:
			if ap.RSSI < -60 {
				continue
			}
		}
		out = append(out, ap)
	}
	return out
}

func (a *App) handleRadarKey(ctx context.Context, k input.KeyAction) {
	if a.Radar.Inspecting {
		a.handleRadarDossierKey(k)
		return
	}
	if a.Radar.ActionSheet {
		a.handleRadarActionSheetKey(ctx, k)
		return
	}
	aps := a.filteredAPs()
	n := len(aps)
	if a.Radar.Cursor >= n && n > 0 {
		a.Radar.Cursor = n - 1
	}
	switch k {
	case input.KeyUp:
		if n > 0 {
			a.Radar.Cursor = (a.Radar.Cursor + n - 1) % n
		}
	case input.KeyDown:
		if n > 0 {
			a.Radar.Cursor = (a.Radar.Cursor + 1) % n
		}
	case input.KeyEnter:
		if n > 0 {
			a.Radar.SelectedMAC = aps[a.Radar.Cursor].BSSID
			a.Radar.ActionSheet = true
			a.Radar.ActionCursor = 0
		}
	case input.KeySoft4:
		a.Radar.Filter = RadarFilter((int(a.Radar.Filter) + 1) % 6)
		a.Radar.Cursor = 0
		a.showToast("Radar Filter: "+a.Radar.Filter.Label(), fb.ColCyan)
	case input.KeySoft5:
		if n > 0 {
			a.Radar.SelectedMAC = aps[a.Radar.Cursor].BSSID
			a.Radar.Inspecting = true
		}
	case input.KeySoft6:
		if n > 0 {
			a.lockFoxhuntAP(aps[a.Radar.Cursor].BSSID)
			a.SetTab(TabFoxhunt)
		}
	case input.KeySoft7:
		if a.engine != nil {
			if rec, err := a.engine.SaveCapture("", "Radar snapshot"); err == nil {
				a.reloadSaved()
				a.showToast("Saved "+truncate(rec.Name, 24), fb.ColEmerald)
			}
		}
	case input.KeySoft8:
		a.SetTab(TabHome)
	}
}

func (a *App) drawRadar(c *fb.Canvas) {
	if a.Radar.Inspecting {
		a.drawRadarDossier(c)
		return
	}
	if a.Radar.ActionSheet {
		a.drawRadarActionSheet(c)
		return
	}

	aps := a.filteredAPs()
	// Top filter bar (y = 19..31).
	c.FillRect(6, 19, 308, 13, fb.ColSurfaceAlt)
	c.DrawText(10, 22, fmt.Sprintf("APs:%2d  FLTR:%-6s", len(aps), a.Radar.Filter.Label()), fb.ColCyan, 1)
	if a.snap.WIDS.EvilTwinCount > 0 {
		c.DrawText(226, 22, fmt.Sprintf("EVIL:%d!", a.snap.WIDS.EvilTwinCount), fb.ColRed, 1)
	} else {
		c.DrawText(214, 22, fmt.Sprintf("BEST:CH%d", max(1, a.snap.Channels.BestChannel)), fb.ColEmerald, 1)
	}

	if len(aps) == 0 {
		c.FillRect(14, 52, 292, 54, fb.ColSurface)
		c.DrawRect(14, 52, 292, 54, fb.ColBorder)
		c.DrawTextCentered(160, 74, "No APs match filter "+a.Radar.Filter.Label(), fb.ColMuted, 1)
		a.drawNavBar(c, [5]string{a.Radar.Filter.Label(), "INFO", "HUNT", "SAVE", "HOME"})
		return
	}

	const (
		vis   = 4
		rowH  = 23
		rowY0 = 34
	)
	if a.Radar.Cursor >= len(aps) {
		a.Radar.Cursor = len(aps) - 1
	}
	start := 0
	if a.Radar.Cursor >= vis {
		start = a.Radar.Cursor - vis + 1
	}
	for i := range min(vis, len(aps)-start) {
		idx := start + i
		ap := aps[idx]
		y := rowY0 + i*rowH
		sel := idx == a.Radar.Cursor
		bg, border := fb.ColSurface, fb.ColBorder
		if sel {
			bg, border = fb.ColNavActive, fb.ColCyan
		}
		if ap.EvilTwinSuspect {
			border = fb.ColRed
		}
		c.FillRect(6, y, 308, rowH-2, bg)
		c.DrawRect(6, y, 308, rowH-2, border)

		// Bold 1-char Grade A-F badge.
		gc := gradeCol(ap.Grade.Grade)
		c.FillRect(9, y+3, 13, 15, fb.ColBg)
		c.DrawRect(9, y+3, 13, 15, gc)
		c.DrawText(13, y+7, ap.Grade.Grade, gc, 1)

		ssid := ap.SSID
		if ssid == "" {
			ssid = "<HIDDEN>"
		}
		tCol := fb.ColFg
		if ap.EvilTwinSuspect {
			tCol = fb.ColRed
		} else if sel {
			tCol = fb.ColCyan
		}
		c.DrawText(26, y+3, truncate(asciiClean(ssid), 17), tCol, 1)
		c.DrawText(132, y+3, fmt.Sprintf("C%02d", ap.Channel), fb.ColMuted, 1)
		c.DrawText(156, y+3, fmt.Sprintf("%4ddB", ap.RSSI), rssiCol(ap.RSSI), 1)
		c.DrawText(198, y+3, zoneShort(ap.ProximityZone), zoneCol(ap.ProximityZone), 1)

		// Compact status pills on row 1 right side.
		pillX := 224
		if ap.EvilTwinSuspect {
			c.DrawText(pillX, y+3, "[EVIL]", fb.ColRed, 1)
			pillX += 38
		} else if ap.IE.WPSPresent && !ap.IE.WPSLocked {
			c.DrawText(pillX, y+3, "[WPS]", fb.ColAmber, 1)
			pillX += 34
		} else if ap.IsNew {
			c.DrawText(pillX, y+3, "[NEW]", fb.ColAmber, 1)
			pillX += 34
		}
		if ap.IE.HasBSSLoad && pillX <= 278 {
			c.DrawText(pillX, y+3, fmt.Sprintf("[C:%d]", ap.IE.StationCount), fb.ColCyan, 1)
		}

		// Row 2 metadata: security, vendor, BSSID tail.
		c.DrawText(26, y+12, truncate(asciiClean(ap.IE.SecurityLabel), 15), fb.ColMuted, 1)
		c.DrawText(124, y+12, truncate(asciiClean(ap.Vendor), 12), fb.ColMuted, 1)
		c.DrawText(204, y+12, truncate(ap.BSSID, 17), fb.ColMuted, 1)
	}

	// Selected AP WiFiAPNet-1D + ThreatAE footer strip (y = 128..140).
	selAP := aps[a.Radar.Cursor]
	c.FillRect(6, 128, 308, 13, fb.ColSurfaceAlt)
	c.DrawRect(6, 128, 308, 13, fb.ColBorder)
	mlStr := fmt.Sprintf("ML:%s %.0f%%", shortMLClass(selAP.APClass.Label), selAP.APClass.Confidence*100)
	c.DrawText(10, 131, truncate(mlStr, 18), fb.ColMagenta, 1)
	zCol := fb.ColEmerald
	if selAP.Threat.IsAnomaly {
		zCol = fb.ColRed
	}
	c.DrawText(128, 131, fmt.Sprintf("Z:%.1f", selAP.Threat.AnomalyZ), zCol, 1)
	c.DrawText(176, 131, "Enter:ACTIONS  5:INFO", fb.ColMuted, 1)

	a.drawNavBarStyled(c, [5]string{a.Radar.Filter.Label(), "INFO", "HUNT", "SAVE", "HOME"}, [5]uint16{fb.ColCyan, 0, fb.ColEmerald, 0, 0})
}
