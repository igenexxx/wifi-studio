package ui

import (
	"context"
	"fmt"
	"time"

	"wifi-studio/internal/fb"
	"wifi-studio/internal/input"
)

func (a *App) handleLinkKey(ctx context.Context, k input.KeyAction) {
	switch k {
	case input.KeySoft4, input.KeyEnter:
		a.requireResearchAck(func() {
			a.runLinkProbeAsync(ctx)
		})
	case input.KeySoft5:
		a.SetTab(TabMotion)
	case input.KeySoft6:
		a.SetTab(TabHeatmap)
	case input.KeySoft7:
		a.SetTab(TabSpectrum)
	case input.KeySoft8:
		a.SetTab(TabHome)
	}
}

func (a *App) runLinkProbeAsync(ctx context.Context) {
	if a.engine == nil {
		return
	}
	a.Link.mu.Lock()
	if a.Link.Probing {
		a.Link.mu.Unlock()
		return
	}
	a.Link.Probing = true
	a.Link.mu.Unlock()
	a.showToast("Probing GW RTT, Captive Portal & DNS...", fb.ColCyan)

	gwIP := a.snap.Adapter.GatewayIP
	if gwIP == "" {
		gwIP = "192.168.1.1"
	}
	go func() {
		pctx, cancel := context.WithTimeout(ctx, 4*time.Second)
		defer cancel()
		pingRes := a.engine.TCPPing(pctx, gwIP, 80)
		capRes := a.engine.CheckCaptivePortal(pctx)
		dnsRes := a.engine.CheckDNS(pctx, "example.com")
		a.Link.mu.Lock()
		a.Link.Ping = &pingRes
		a.Link.Captive = &capRes
		a.Link.DNS = &dnsRes
		a.Link.Probing = false
		a.Link.mu.Unlock()
	}()
}

func (a *App) drawLink(c *fb.Canvas) {
	lk := a.snap.Link
	ad := a.snap.Adapter

	// Connected SSID / BSSID / Ch / IP / GW header (y = 19..34).
	c.FillRect(6, 19, 308, 15, fb.ColSurfaceAlt)
	hdrCol := fb.ColEmerald
	if !lk.Connected {
		hdrCol = fb.ColRed
	}
	c.DrawRect(6, 19, 308, 15, hdrCol)
	ssid := lk.SSID
	if ssid == "" {
		ssid = "DISCONNECTED"
	}
	hdrLine := fmt.Sprintf("%s C%02d %s GW:%s",
		truncate(asciiClean(ssid), 13), lk.Channel, truncate(ad.IPv4, 15), ad.GatewayIP)
	c.DrawText(10, 23, truncate(hdrLine, 49), hdrCol, 1)

	// 3 KPI tiles (y = 37..59).
	c.FillRect(6, 37, 100, 22, fb.ColSurface)
	c.DrawRect(6, 37, 100, 22, rssiCol(lk.RSSI))
	c.DrawText(10, 39, "SIGNAL", fb.ColMuted, 1)
	c.DrawText(10, 48, fmt.Sprintf("%d dBm", lk.RSSI), rssiCol(lk.RSSI), 1)

	c.FillRect(110, 37, 100, 22, fb.ColSurface)
	c.DrawRect(110, 37, 100, 22, fb.ColCyan)
	c.DrawText(114, 39, "TX / RX", fb.ColMuted, 1)
	c.DrawText(114, 48, fmt.Sprintf("%.0f/%.0f Mbps", lk.TxBitrateMbps, lk.RxBitrateMbps), fb.ColCyan, 1)

	retryPct := lk.RetryRate * 100
	retCol := fb.ColEmerald
	if retryPct >= 20 {
		retCol = fb.ColRed
	} else if retryPct >= 8 {
		retCol = fb.ColAmber
	}
	c.FillRect(214, 37, 100, 22, fb.ColSurface)
	c.DrawRect(214, 37, 100, 22, retCol)
	c.DrawText(218, 39, "TX RETRY", fb.ColMuted, 1)
	c.DrawText(218, 48, fmt.Sprintf("%.1f%% (%d)", retryPct, lk.TxFailed), retCol, 1)

	// Dual real-time sparklines (y = 62..113): left Cyan RSSI, right Amber Retry%.
	c.FillRect(6, 62, 152, 51, fb.ColSurface)
	c.DrawRect(6, 62, 152, 51, fb.ColBorder)
	c.DrawText(10, 65, "RSSI (-95..-35)", fb.ColCyan, 1)
	if len(a.snap.LinkHistory) > 0 {
		c.DrawSparkline(10, 76, 144, 33, a.snap.LinkHistory, -95, -35, fb.ColCyan)
	}

	c.FillRect(162, 62, 152, 51, fb.ColSurface)
	c.DrawRect(162, 62, 152, 51, fb.ColBorder)
	c.DrawText(166, 65, "RETRY % (0..40%)", fb.ColAmber, 1)
	if len(a.snap.RetryHistory) > 0 {
		c.DrawSparkline(166, 76, 144, 33, a.snap.RetryHistory, 0, 0.40, fb.ColAmber)
	}

	// Active Gateway RTT / Captive Portal / DNS status bar (y = 116..140).
	a.drawLinkProbeFooter(c)
	a.drawNavBarStyled(c, [5]string{"PROBE", "MOT", "HEAT", "SPEC", "HOME"}, [5]uint16{fb.ColEmerald, fb.ColMagenta, fb.ColCyan, 0, 0})
}

func (a *App) drawLinkProbeFooter(c *fb.Canvas) {
	a.Link.mu.Lock()
	probing := a.Link.Probing
	pingRes := a.Link.Ping
	capRes := a.Link.Captive
	dnsRes := a.Link.DNS
	a.Link.mu.Unlock()

	c.FillRect(6, 116, 308, 24, fb.ColSurfaceAlt)
	c.DrawRect(6, 116, 308, 24, fb.ColBorder)
	if probing {
		c.DrawTextCentered(160, 124, "Probing Gateway RTT, Captive Portal & DNS...", fb.ColAmber, 1)
		return
	}
	if pingRes == nil && capRes == nil && dnsRes == nil {
		c.DrawText(10, 120, fmt.Sprintf("BSSID:%s  PKTS:%d  RET:%d",
			truncate(a.snap.Link.BSSID, 17), a.snap.Link.TxPackets, a.snap.Link.TxRetries), fb.ColMuted, 1)
		c.DrawText(10, 130, "Press 4 PROBE for GW RTT, Captive Portal & DNS", fb.ColCyan, 1)
		return
	}

	gwText, gwCol := "GW: --", fb.ColMuted
	if pingRes != nil {
		if pingRes.Reachable {
			gwText, gwCol = fmt.Sprintf("GW:%.1fms", pingRes.LatencyMs), fb.ColEmerald
		} else {
			gwText, gwCol = "GW:DOWN", fb.ColRed
		}
	}
	capText, capCol := "PORTAL:--", fb.ColMuted
	if capRes != nil {
		if capRes.CaptivePortal {
			capText, capCol = "PORTAL:YES!", fb.ColAmber
		} else if capRes.Error == "" {
			capText, capCol = "PORTAL:204", fb.ColEmerald
		} else {
			capText, capCol = "PORTAL:ERR", fb.ColRed
		}
	}
	dnsText, dnsCol := "DNS:--", fb.ColMuted
	if dnsRes != nil {
		if dnsRes.HijackSuspect {
			dnsText, dnsCol = "DNS:HIJACK!", fb.ColRed
		} else if dnsRes.Error == "" {
			dnsText, dnsCol = fmt.Sprintf("DNS:%.0fms", dnsRes.LatencyMs), fb.ColEmerald
		} else {
			dnsText, dnsCol = "DNS:ERR", fb.ColAmber
		}
	}
	c.DrawText(10, 120, gwText, gwCol, 1)
	c.DrawText(110, 120, capText, capCol, 1)
	c.DrawText(214, 120, dnsText, dnsCol, 1)
	c.DrawText(10, 130, fmt.Sprintf("BSSID:%s  PKTS:%d", truncate(a.snap.Link.BSSID, 17), a.snap.Link.TxPackets), fb.ColMuted, 1)
}
