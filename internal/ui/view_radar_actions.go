package ui

import (
	"context"
	"fmt"

	"wifi-studio/internal/fb"
	"wifi-studio/internal/input"
	"wifi-studio/internal/wifiengine"
)

func (a *App) handleRadarActionSheetKey(_ context.Context, k input.KeyAction) {
	ap, ok := a.findAPByBSSID(a.Radar.SelectedMAC)
	if !ok {
		a.Radar.ActionSheet = false
		return
	}
	acts := wifiengine.RecommendAPActions(ap, a.snap.Adapter.ConnectedBSSID)
	n := len(acts)
	if n > 0 && a.Radar.ActionCursor >= n {
		a.Radar.ActionCursor = 0
	}
	switch k {
	case input.KeyUp:
		if n > 0 {
			a.Radar.ActionCursor = (a.Radar.ActionCursor + n - 1) % n
		}
	case input.KeyDown:
		if n > 0 {
			a.Radar.ActionCursor = (a.Radar.ActionCursor + 1) % n
		}
	case input.KeyEnter, input.KeySoft4:
		if n > 0 {
			act := acts[a.Radar.ActionCursor]
			if act.RequiresAck {
				a.requireResearchAck(func() { a.executeAPAction(ap, act) })
			} else {
				a.executeAPAction(ap, act)
			}
		}
	case input.KeySoft5:
		a.Radar.ActionSheet = false
		a.Radar.Inspecting = true
	case input.KeySoft6:
		a.Radar.ActionSheet = false
		a.lockFoxhuntAP(ap.BSSID)
		a.SetTab(TabFoxhunt)
	case input.KeySoft8, input.KeyBack:
		a.Radar.ActionSheet = false
	}
}

func (a *App) executeAPAction(ap wifiengine.APSnapshot, act wifiengine.APAction) {
	a.Radar.ActionSheet = false
	switch act.ID {
	case "foxhunt":
		a.lockFoxhuntAP(ap.BSSID)
		a.SetTab(TabFoxhunt)
	case "ie_forensics":
		a.IEForensics.TargetBSSID = ap.BSSID
		a.IEForensics.ShowAudit = false
		a.IEForensics.Scroll = 0
		a.SetTab(TabIEForensics)
	case "security_audit":
		a.IEForensics.TargetBSSID = ap.BSSID
		a.IEForensics.ShowAudit = true
		a.IEForensics.Scroll = 0
		a.SetTab(TabIEForensics)
	case "trust_ap":
		if a.engine != nil {
			if err := a.engine.TrustSingleAP(ap.BSSID); err != nil {
				a.showToast("Trust err: "+truncate(err.Error(), 22), fb.ColRed)
			} else {
				a.RefreshSnapshot()
				a.showToast("Trusted AP "+truncate(ap.SSID, 18), fb.ColEmerald)
			}
		}
	case "export_pcap":
		a.exportPCAPToast("", ap.BSSID)
	case "wids_inspect":
		a.SetTab(TabWIDS)
	}
}

func (a *App) drawRadarActionSheet(c *fb.Canvas) {
	ap, ok := a.findAPByBSSID(a.Radar.SelectedMAC)
	if !ok {
		a.Radar.ActionSheet = false
		return
	}
	acts := wifiengine.RecommendAPActions(ap, a.snap.Adapter.ConnectedBSSID)
	ssid := ap.SSID
	if ssid == "" {
		ssid = "<HIDDEN>"
	}
	gc := gradeCol(ap.Grade.Grade)
	c.FillRect(6, 19, 308, 17, fb.ColSurfaceAlt)
	c.DrawRect(6, 19, 308, 17, fb.ColCyan)
	c.DrawText(10, 24, fmt.Sprintf("[%s]", ap.Grade.Grade), gc, 1)
	c.DrawText(32, 24, truncate(asciiClean(ssid), 17), fb.ColCyan, 1)
	c.DrawText(142, 24, fmt.Sprintf("C%02d", ap.Channel), fb.ColMuted, 1)
	c.DrawText(168, 24, fmt.Sprintf("%4ddBm", ap.RSSI), rssiCol(ap.RSSI), 1)
	c.DrawText(220, 24, zoneShort(ap.ProximityZone), zoneCol(ap.ProximityZone), 1)
	c.DrawText(252, 24, truncate(shortMLClass(ap.APClass.Label), 9), fb.ColMagenta, 1)

	const (
		vis   = 4
		rowH  = 25
		rowY0 = 39
	)
	if len(acts) > 0 && a.Radar.ActionCursor >= len(acts) {
		a.Radar.ActionCursor = len(acts) - 1
	}
	start := max(0, a.Radar.ActionCursor-vis+1)
	for i := range min(vis, len(acts)-start) {
		idx := start + i
		act := acts[idx]
		y := rowY0 + i*rowH
		sel := idx == a.Radar.ActionCursor
		bg, border, prefix, tCol := fb.ColSurface, fb.ColBorder, "  ", fb.ColFg
		if sel {
			bg, border, prefix, tCol = fb.ColNavActive, fb.ColEmerald, "> ", fb.ColEmerald
		}
		if act.ID == "wids_inspect" {
			tCol = fb.ColRed
			if sel {
				border = fb.ColRed
			}
		}
		c.FillRect(6, y, 308, rowH-2, bg)
		c.DrawRect(6, y, 308, rowH-2, border)
		c.DrawText(10, y+3, prefix+truncate(asciiClean(act.Label), 32), tCol, 1)
		c.DrawText(22, y+13, truncate(asciiClean(act.Description), 46), fb.ColMuted, 1)
	}
	a.drawNavBarStyled(c, [5]string{"RUN", "INFO", "HUNT", "", "BACK"}, [5]uint16{fb.ColEmerald, fb.ColCyan, 0, 0, 0})
}

func (a *App) handleRadarDossierKey(k input.KeyAction) {
	ap, ok := a.findAPByBSSID(a.Radar.SelectedMAC)
	if !ok {
		a.Radar.Inspecting = false
		return
	}
	switch k {
	case input.KeySoft4:
		a.Radar.Inspecting = false
		a.lockFoxhuntAP(ap.BSSID)
		a.SetTab(TabFoxhunt)
	case input.KeySoft5:
		a.Radar.Inspecting = false
		a.IEForensics.TargetBSSID = ap.BSSID
		a.IEForensics.ShowAudit = false
		a.SetTab(TabIEForensics)
	case input.KeySoft6:
		if a.engine != nil && a.engine.TrustSingleAP(ap.BSSID) == nil {
			a.RefreshSnapshot()
			a.showToast("Trusted "+truncate(ap.SSID, 20), fb.ColEmerald)
		}
	case input.KeySoft7:
		a.exportPCAPToast("", ap.BSSID)
	case input.KeySoft8, input.KeyEnter:
		a.Radar.Inspecting = false
	}
}

func (a *App) drawRadarDossier(c *fb.Canvas) {
	ap, ok := a.findAPByBSSID(a.Radar.SelectedMAC)
	if !ok {
		a.Radar.Inspecting = false
		return
	}
	borderCol := gradeCol(ap.Grade.Grade)
	c.FillRect(6, 19, 308, 121, fb.ColSurface)
	c.DrawRect(6, 19, 308, 121, borderCol)

	ssid := ap.SSID
	if ssid == "" {
		ssid = "<HIDDEN>"
	}
	c.DrawText(10, 23, truncate(asciiClean(ssid), 24), fb.ColCyan, 1)
	c.DrawText(198, 23, ap.BSSID, fb.ColFg, 1)
	c.DrawText(10, 35, fmt.Sprintf("CH:%02d %ddBm (~%.1fm) VENDOR:%s",
		ap.Channel, ap.RSSI, ap.EstDistanceM, truncate(asciiClean(ap.Vendor), 14)), fb.ColEmerald, 1)
	c.DrawText(10, 47, fmt.Sprintf("SEC:%-15s GRADE:%s (%d/100)",
		truncate(asciiClean(ap.IE.SecurityLabel), 15), ap.Grade.Grade, ap.Grade.Score), borderCol, 1)
	c.DrawText(10, 59, fmt.Sprintf("IE FP: %s  IEs:%d  TRUST:%v",
		truncate(ap.IE.FingerprintHex, 16), ap.IE.IECount, ap.Trusted), fb.ColMuted, 1)
	c.DrawText(10, 71, fmt.Sprintf("WiFiAPNet: %-16s %.0f%%",
		truncate(ap.APClass.Label, 16), ap.APClass.Confidence*100), fb.ColMagenta, 1)

	zCol := fb.ColEmerald
	if ap.Threat.IsAnomaly {
		zCol = fb.ColRed
	}
	c.DrawText(10, 83, truncate(fmt.Sprintf("ThreatAE Z=%.1f: %s", ap.Threat.AnomalyZ, asciiClean(ap.Threat.FaultReason)), 49), zCol, 1)
	c.HLine(10, 96, 300, fb.ColBorder)
	c.DrawText(10, 100, truncate(asciiClean(ap.Grade.PlainSummary), 49), fb.ColFg, 1)
	if ap.EvilTwinSuspect {
		c.DrawText(10, 113, truncate("EVIL TWIN: "+asciiClean(ap.EvilTwinReason), 49), fb.ColRed, 1)
	} else if len(ap.Grade.Findings) > 0 {
		c.DrawText(10, 113, truncate("- "+asciiClean(ap.Grade.Findings[0]), 49), fb.ColAmber, 1)
	}
	c.DrawText(10, 126, fmt.Sprintf("BSS Load: %d stas (%d%%) | WPS:%v Locked:%v",
		ap.IE.StationCount, ap.IE.ChannelUtilPct, ap.IE.WPSPresent, ap.IE.WPSLocked), fb.ColMuted, 1)

	a.drawNavBarStyled(c, [5]string{"HUNT", "IE", "TRUST", "PCAP", "BACK"}, [5]uint16{fb.ColEmerald, fb.ColMagenta, 0, fb.ColCyan, 0})
}
