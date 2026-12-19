package ui

import (
	"fmt"
	"strings"

	"wifi-studio/internal/fb"
	"wifi-studio/internal/lanprobe"
)

func (a *App) drawNetTools(c *fb.Canvas) {
	a.NetTools.mu.Lock()
	mode := a.NetTools.Mode
	edit := a.NetTools.EditMode
	buf := a.NetTools.TargetBuf
	running := a.NetTools.Running
	pingHist := append([]float32(nil), a.NetTools.PingHistory...)
	lastPing := a.NetTools.LastPing
	lastHTTP := a.NetTools.LastHTTP
	lastDNS := a.NetTools.LastDNS
	wolCur := a.NetTools.WoLCursor
	wolStatus := a.NetTools.WoLStatus
	a.NetTools.mu.Unlock()

	// Mode selector strip (y = 19..32).
	modes := [4]NetToolMode{NetToolPing, NetToolHTTPTLS, NetToolDNS, NetToolWoL}
	for i, m := range modes {
		x := 6 + i*78
		bg, bdr, fg := fb.ColSurface, fb.ColBorder, fb.ColMuted
		if m == mode {
			bg, bdr, fg = fb.ColNavActive, fb.ColCyan, fb.ColCyan
		}
		c.FillRect(x, 19, 74, 13, bg)
		c.DrawRect(x, 19, 74, 13, bdr)
		c.DrawTextCentered(x+37, 22, m.Label(), fg, 1)
	}

	if mode != NetToolWoL {
		// QWERTY target input bar (y = 35..51).
		mLbl, mCol := "[KEYS]", fb.ColAmber
		if edit {
			mLbl, mCol = "[TYPE]", fb.ColCyan
		}
		c.FillRect(6, 35, 308, 17, fb.ColSurfaceAlt)
		c.DrawRect(6, 35, 308, 17, mCol)
		c.DrawText(10, 40, mLbl, mCol, 1)
		c.DrawText(52, 40, truncate("> "+buf+"_", 42), fb.ColFg, 1)
	}

	switch mode {
	case NetToolPing:
		drawNetToolPing(c, running, lastPing, pingHist)
	case NetToolHTTPTLS:
		drawNetToolHTTP(c, running, lastHTTP)
	case NetToolDNS:
		drawNetToolDNS(c, running, lastDNS)
	case NetToolWoL:
		a.drawNetToolWoL(c, wolCur, wolStatus)
	}

	btn4, btn4Col := "EDIT", fb.ColCyan
	if mode == NetToolWoL {
		btn4, btn4Col = "WAKE", fb.ColEmerald
	} else if edit {
		btn4, btn4Col = "KEYS", fb.ColAmber
	}
	a.drawNavBarStyled(c, [5]string{btn4, "MODE", "PRST", "CLR", "HOME"}, [5]uint16{btn4Col, fb.ColCyan, 0, 0, 0})
}

func drawNetToolPing(c *fb.Canvas, running bool, res *lanprobe.PingResult, hist []float32) {
	c.FillRect(6, 55, 308, 85, fb.ColSurface)
	c.DrawRect(6, 55, 308, 85, fb.ColBorder)
	if running {
		c.DrawTextCentered(160, 92, "Running TCP Ping...", fb.ColCyan, 1)
		return
	}
	if res == nil {
		c.DrawTextCentered(160, 86, "Press Enter to TCP Ping target (4 EDIT)", fb.ColMuted, 1)
		c.DrawTextCentered(160, 102, "6 PRST cycles Gateway / 1.1.1.1 / 8.8.8.8", fb.ColCyan, 1)
		return
	}
	stCol, stLbl := fb.ColEmerald, fmt.Sprintf("UP  %.1f ms", res.LatencyMs)
	if !res.Reachable {
		stCol, stLbl = fb.ColRed, "UNREACHABLE"
	}
	c.DrawText(12, 60, stLbl, stCol, 1)
	c.DrawText(152, 60, fmt.Sprintf("SAMPLES:%d", len(hist)), fb.ColMuted, 1)
	if len(hist) > 0 {
		maxV := float32(25)
		for _, v := range hist {
			if v > maxV {
				maxV = v
			}
		}
		c.DrawSparkline(12, 74, 296, 58, hist, 0, maxV*1.15, stCol)
	} else if res.Error != "" {
		c.DrawText(12, 84, truncate(asciiClean(res.Error), 48), fb.ColRed, 1)
	}
}

func drawNetToolHTTP(c *fb.Canvas, running bool, res *lanprobe.HTTPProbeResult) {
	c.FillRect(6, 55, 308, 85, fb.ColSurface)
	c.DrawRect(6, 55, 308, 85, fb.ColBorder)
	if running {
		c.DrawTextCentered(160, 92, "Probing HTTP / TLS certificate...", fb.ColCyan, 1)
		return
	}
	if res == nil {
		c.DrawTextCentered(160, 90, "Press Enter to probe HTTP status & TLS cert", fb.ColMuted, 1)
		return
	}
	if res.Error != "" {
		c.DrawText(12, 62, "HTTP PROBE ERROR", fb.ColRed, 1)
		c.DrawText(12, 78, truncate(asciiClean(res.Error), 48), fb.ColMuted, 1)
		return
	}
	stCol := fb.ColEmerald
	if res.StatusCode >= 400 || res.CaptivePortal {
		stCol = fb.ColAmber
	}
	c.DrawText(12, 60, fmt.Sprintf("HTTP %d  |  %.1f ms  |  SRV:%s",
		res.StatusCode, res.LatencyMs, truncate(asciiClean(res.Server), 18)), stCol, 1)
	if res.TLSIssuer != "" {
		daysCol := fb.ColEmerald
		if res.TLSDaysLeft <= 7 {
			daysCol = fb.ColRed
		} else if res.TLSDaysLeft <= 30 {
			daysCol = fb.ColAmber
		}
		c.DrawText(12, 78, "TLS ISSUER: "+truncate(asciiClean(res.TLSIssuer), 35), fb.ColCyan, 1)
		c.DrawText(12, 94, fmt.Sprintf("CERT EXPIRY: %d days left  SUBJ:%s", res.TLSDaysLeft, truncate(asciiClean(res.TLSSubject), 16)), daysCol, 1)
	} else {
		c.DrawText(12, 82, "Plaintext HTTP (no TLS certificate)", fb.ColAmber, 1)
	}
	if res.CaptivePortal {
		c.DrawText(12, 114, "CAPTIVE PORTAL REDIRECT DETECTED!", fb.ColRed, 1)
	} else {
		c.DrawText(12, 114, "No captive portal interception detected", fb.ColEmerald, 1)
	}
}

func drawNetToolDNS(c *fb.Canvas, running bool, res *lanprobe.DNSCheckResult) {
	c.FillRect(6, 55, 308, 85, fb.ColSurface)
	c.DrawRect(6, 55, 308, 85, fb.ColBorder)
	if running {
		c.DrawTextCentered(160, 92, "Comparing System DNS vs 1.1.1.1...", fb.ColCyan, 1)
		return
	}
	if res == nil {
		c.DrawTextCentered(160, 90, "Press Enter to check DNS vs 1.1.1.1 hijack", fb.ColMuted, 1)
		return
	}
	vTxt, vCol := "DNS CLEAN (MATCHES 1.1.1.1)", fb.ColEmerald
	if res.HijackSuspect {
		vTxt, vCol = "DNS HIJACK SUSPECTED!", fb.ColRed
	} else if res.Error != "" {
		vTxt, vCol = "DNS ERR: "+truncate(asciiClean(res.Error), 36), fb.ColAmber
	}
	c.DrawText(12, 62, vTxt, vCol, 1)
	c.DrawText(12, 80, truncate("SYS IP : "+strings.Join(res.SystemIPs, ", "), 48), fb.ColFg, 1)
	c.DrawText(12, 96, truncate("1.1.1.1: "+strings.Join(res.DirectIPs, ", "), 48), fb.ColCyan, 1)
	c.DrawText(12, 116, fmt.Sprintf("DOMAIN:%s  RTT:%.1fms", truncate(res.Domain, 24), res.LatencyMs), fb.ColMuted, 1)
}

func (a *App) drawNetToolWoL(c *fb.Canvas, cur int, status string) {
	targets := a.wolTargets()
	c.FillRect(6, 35, 308, 105, fb.ColSurface)
	c.DrawRect(6, 35, 308, 105, fb.ColBorder)
	c.DrawText(10, 39, fmt.Sprintf("WAKE-ON-LAN LAUNCHER (%d hosts) Enter/4:WAKE", len(targets)), fb.ColEmerald, 1)
	if len(targets) == 0 {
		c.DrawTextCentered(160, 82, "No saved WoL or LAN hosts available", fb.ColMuted, 1)
		return
	}
	start := max(0, cur-2)
	for i := range min(3, len(targets)-start) {
		idx := start + i
		t := targets[idx]
		y := 54 + i*22
		bg, bdr := fb.ColSurfaceAlt, fb.ColBorder
		if idx == cur%len(targets) {
			bg, bdr = fb.ColNavActive, fb.ColEmerald
		}
		c.FillRect(10, y, 300, 19, bg)
		c.DrawRect(10, y, 300, 19, bdr)
		c.DrawText(14, y+5, truncate(asciiClean(t.Name), 18), fb.ColFg, 1)
		c.DrawText(140, y+5, t.MAC, fb.ColCyan, 1)
	}
	if status != "" {
		c.DrawText(10, 126, truncate(asciiClean(status), 49), fb.ColEmerald, 1)
	}
}
