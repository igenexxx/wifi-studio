package ui

import (
	"context"
	"fmt"

	"wifi-studio/internal/fb"
	"wifi-studio/internal/input"
	"wifi-studio/internal/wifiengine"
)

func (a *App) handleWIDSKey(ctx context.Context, k input.KeyAction) {
	alerts := a.visibleWIDSAlerts()
	n := len(alerts)
	if a.WIDS.Cursor >= n && n > 0 {
		a.WIDS.Cursor = n - 1
	}
	switch k {
	case input.KeyUp:
		if n > 0 {
			a.WIDS.Cursor = (a.WIDS.Cursor + n - 1) % n
		}
	case input.KeyDown:
		if n > 0 {
			a.WIDS.Cursor = (a.WIDS.Cursor + 1) % n
		}
	case input.KeyEnter:
		if n > 0 && alerts[a.WIDS.Cursor].BSSID != "" {
			a.IEForensics.TargetBSSID = alerts[a.WIDS.Cursor].BSSID
			a.IEForensics.ShowAudit = true
			a.SetTab(TabIEForensics)
		}
	case input.KeySoft4:
		a.WIDS.Dismissed = false
		if a.engine != nil {
			go func() {
				_, _ = a.engine.ScanNow(ctx, true)
				_, _ = a.engine.RefreshLAN(ctx)
			}()
			a.showToast("WIDS scan triggered...", fb.ColCyan)
		}
	case input.KeySoft5:
		if a.engine != nil {
			env, err := a.engine.LearnHomeBaseline(ctx)
			if err != nil {
				a.showToast("Learn err: "+truncate(err.Error(), 20), fb.ColRed)
			} else {
				a.WIDS.Dismissed = false
				a.RefreshSnapshot()
				a.showToast(fmt.Sprintf("Trusted %d APs + %d LAN", len(env.TrustedAPs), len(env.TrustedHosts)), fb.ColEmerald)
			}
		}
	case input.KeySoft6:
		a.exportPCAPToast("wids_evidence", "")
	case input.KeySoft7:
		a.WIDS.Dismissed = true
		a.WIDS.Cursor = 0
		a.showToast("WIDS alerts cleared (4 SCAN to refresh)", fb.ColMuted)
	case input.KeySoft8:
		a.SetTab(TabHome)
	}
}

func (a *App) visibleWIDSAlerts() []wifiengine.WIDSAlert {
	if a.WIDS.Dismissed {
		return nil
	}
	return a.snap.WIDS.Alerts
}

func (a *App) maxThreatAEZ() (float32, bool) {
	var best float32
	anom := false
	for _, ap := range a.snap.APs {
		if ap.Threat.Valid && ap.Threat.AnomalyZ > best {
			best = ap.Threat.AnomalyZ
		}
		if ap.Threat.IsAnomaly {
			anom = true
		}
	}
	return best, anom
}

func (a *App) drawWIDS(c *fb.Canvas) {
	w := a.snap.WIDS
	alerts := a.visibleWIDSAlerts()

	statusText, statusCol := "WIDS CLEAN - NO ROGUE APs", fb.ColEmerald
	if !a.WIDS.Dismissed {
		switch w.Status {
		case wifiengine.WIDSStatusAlert:
			statusText, statusCol = "EVIL TWIN / WIDS ALERT!", fb.ColRed
		case wifiengine.WIDSStatusWarn:
			statusText, statusCol = "WIDS WARNINGS ACTIVE", fb.ColAmber
		}
	}
	maxZ, hasAnom := a.maxThreatAEZ()
	zCol := fb.ColEmerald
	if hasAnom {
		zCol = fb.ColRed
	}

	// Status & counter banner (y = 19..39).
	c.FillRect(6, 19, 308, 20, fb.ColSurfaceAlt)
	c.DrawRect(6, 19, 308, 20, statusCol)
	c.DrawText(10, 21, truncate(statusText, 30), statusCol, 1)
	c.DrawText(214, 21, fmt.Sprintf("AE maxZ:%.1f", maxZ), zCol, 1)

	arpTxt := "OK"
	if w.ARPSpoof.Suspected {
		arpTxt = "SPOOF!"
	}
	dnsTxt := "OK"
	if w.DNSHijack {
		dnsTxt = "HIJK!"
	}
	counts := fmt.Sprintf("EVIL:%d  WPS:%d  OPEN:%d  ARP:%s  DNS:%s",
		w.EvilTwinCount, w.WPSOpenCount, w.OpenAPCount, arpTxt, dnsTxt)
	c.DrawText(10, 30, truncate(counts, 49), fb.ColFg, 1)

	if len(alerts) == 0 {
		c.FillRect(14, 54, 292, 56, fb.ColSurface)
		c.DrawRect(14, 54, 292, 56, fb.ColEmerald)
		c.DrawTextCentered(160, 72, "Airspace looks clean - 0 active alerts", fb.ColEmerald, 1)
		c.DrawTextCentered(160, 88, "Press 5 LEARN to lock home AP baseline", fb.ColMuted, 1)
		a.drawNavBarStyled(c, [5]string{"SCAN", "LEARN", "PCAP", "CLR", "HOME"}, [5]uint16{fb.ColCyan, fb.ColEmerald, 0, 0, 0})
		return
	}

	const (
		vis   = 4
		rowH  = 24
		rowY0 = 42
	)
	if a.WIDS.Cursor >= len(alerts) {
		a.WIDS.Cursor = len(alerts) - 1
	}
	start := 0
	if a.WIDS.Cursor >= vis {
		start = a.WIDS.Cursor - vis + 1
	}
	for i := range min(vis, len(alerts)-start) {
		idx := start + i
		al := alerts[idx]
		y := rowY0 + i*rowH
		sCol := severityCol(al.Severity)
		bg, border := fb.ColSurface, fb.ColBorder
		if idx == a.WIDS.Cursor {
			bg, border = fb.ColNavActive, sCol
		}
		c.FillRect(6, y, 308, rowH-2, bg)
		c.DrawRect(6, y, 308, rowH-2, border)

		sevTag := "[" + shortSeverity(al.Severity) + "]"
		c.DrawText(9, y+3, sevTag, sCol, 1)
		c.DrawText(48, y+3, truncate(al.Kind, 11), sCol, 1)
		target := al.SSID
		if target == "" {
			target = al.BSSID
		}
		c.DrawText(122, y+3, truncate(asciiClean(target), 20), fb.ColFg, 1)
		if al.RSSI < 0 {
			c.DrawText(262, y+3, fmt.Sprintf("%4ddBm", al.RSSI), rssiCol(al.RSSI), 1)
		}
		c.DrawText(10, y+13, truncate(asciiClean(al.Detail), 49), fb.ColMuted, 1)
	}

	a.drawNavBarStyled(c, [5]string{"SCAN", "LEARN", "PCAP", "CLR", "HOME"}, [5]uint16{fb.ColCyan, fb.ColEmerald, fb.ColAmber, 0, 0})
}

func shortSeverity(sev string) string {
	switch sev {
	case "CRITICAL":
		return "CRIT"
	case "HIGH":
		return "HIGH"
	case "MEDIUM":
		return "MED"
	default:
		return "LOW"
	}
}
