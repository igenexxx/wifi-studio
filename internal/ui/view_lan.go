package ui

import (
	"context"
	"fmt"
	"strings"
	"time"

	"wifi-studio/internal/fb"
	"wifi-studio/internal/input"
	"wifi-studio/internal/lanprobe"
	"wifi-studio/internal/wifidrv"
	"wifi-studio/internal/wifistore"
)

func (a *App) handleLANBack() bool {
	a.LAN.mu.Lock()
	insp := a.LAN.Inspecting
	a.LAN.Inspecting = false
	a.LAN.mu.Unlock()
	return insp
}

func (a *App) handleLANKey(ctx context.Context, k input.KeyAction) {
	a.LAN.mu.Lock()
	insp := a.LAN.Inspecting
	a.LAN.mu.Unlock()
	if insp {
		a.handleLANPortOverlayKey(k)
		return
	}

	hosts := a.snap.Hosts
	n := len(hosts)
	if a.LAN.Cursor >= n && n > 0 {
		a.LAN.Cursor = n - 1
	}
	switch k {
	case input.KeyUp:
		if n > 0 {
			a.LAN.Cursor = (a.LAN.Cursor + n - 1) % n
		}
	case input.KeyDown:
		if n > 0 {
			a.LAN.Cursor = (a.LAN.Cursor + 1) % n
		}
	case input.KeyEnter, input.KeySoft4:
		if n > 0 {
			host := hosts[a.LAN.Cursor]
			a.requireResearchAck(func() {
				a.startPortAuditAsync(ctx, host)
			})
		}
	case input.KeySoft5:
		if a.engine != nil {
			go func() {
				lctx, cancel := context.WithTimeout(ctx, 4*time.Second)
				defer cancel()
				_, _ = a.engine.RefreshLAN(lctx)
			}()
			a.showToast("Refreshing LAN neighbors...", fb.ColCyan)
		}
	case input.KeySoft6:
		if n > 0 {
			host := hosts[a.LAN.Cursor]
			a.requireResearchAck(func() {
				if a.engine != nil {
					if err := a.engine.SendWakeOnLAN(host.MAC, ""); err != nil {
						a.showToast("WoL err: "+truncate(err.Error(), 22), fb.ColRed)
					} else {
						a.showToast("WoL sent -> "+truncate(host.MAC, 17), fb.ColEmerald)
					}
				}
			})
		}
	case input.KeySoft7:
		if n > 0 && a.engine != nil {
			host := hosts[a.LAN.Cursor]
			name := host.Hostname
			if name == "" {
				name = host.Vendor
			}
			if name == "" {
				name = host.IP
			}
			if err := a.engine.SaveWoLHost(wifistore.WoLHost{Name: name, MAC: host.MAC}); err != nil {
				a.showToast("Save err: "+truncate(err.Error(), 22), fb.ColRed)
			} else {
				a.RefreshSnapshot()
				a.showToast("Saved WoL host: "+truncate(name, 18), fb.ColEmerald)
			}
		}
	case input.KeySoft8:
		a.SetTab(TabHome)
	}
}

func (a *App) handleLANPortOverlayKey(k input.KeyAction) {
	a.LAN.mu.Lock()
	defer a.LAN.mu.Unlock()
	openCnt := countOpenPorts(a.LAN.Findings)
	switch k {
	case input.KeyUp:
		if a.LAN.PortScroll > 0 {
			a.LAN.PortScroll--
		}
	case input.KeyDown:
		if a.LAN.PortScroll+4 < openCnt {
			a.LAN.PortScroll++
		}
	case input.KeySoft8, input.KeyEnter:
		a.LAN.Inspecting = false
	}
}

func (a *App) startPortAuditAsync(ctx context.Context, host wifidrv.LANHost) {
	if a.engine == nil {
		return
	}
	name := host.Hostname
	if name == "" {
		name = host.Vendor
	}
	a.LAN.mu.Lock()
	a.LAN.Inspecting = true
	a.LAN.Auditing = true
	a.LAN.AuditIP = host.IP
	a.LAN.AuditName = name
	a.LAN.Findings = nil
	a.LAN.PortScroll = 0
	a.LAN.mu.Unlock()

	go func() {
		pctx, cancel := context.WithTimeout(ctx, 4*time.Second)
		defer cancel()
		findings := a.engine.AuditHostPorts(pctx, host.IP, nil)
		a.LAN.mu.Lock()
		a.LAN.Findings = findings
		a.LAN.Auditing = false
		a.LAN.mu.Unlock()
	}()
}

func (a *App) isHostNew(mac string) bool {
	if len(a.snap.KnownEnv.TrustedHosts) == 0 {
		return false
	}
	norm := wifidrv.NormalizeMAC(mac)
	for _, h := range a.snap.KnownEnv.TrustedHosts {
		if wifidrv.NormalizeMAC(h.MAC) == norm {
			return false
		}
	}
	return true
}

func (a *App) drawLAN(c *fb.Canvas) {
	a.LAN.mu.Lock()
	insp := a.LAN.Inspecting
	auditing := a.LAN.Auditing
	auditIP := a.LAN.AuditIP
	auditName := a.LAN.AuditName
	findings := append([]lanprobe.PortFinding(nil), a.LAN.Findings...)
	scroll := a.LAN.PortScroll
	a.LAN.mu.Unlock()

	if insp {
		a.drawLANPortAudit(c, auditing, auditIP, auditName, findings, scroll)
		return
	}

	hosts := a.snap.Hosts
	arp := a.snap.WIDS.ARPSpoof
	arpTxt, arpCol := "ARP:OK", fb.ColEmerald
	if arp.Suspected {
		arpTxt, arpCol = "ARP SPOOF!", fb.ColRed
	}
	c.FillRect(6, 19, 308, 13, fb.ColSurfaceAlt)
	c.DrawRect(6, 19, 308, 13, arpCol)
	c.DrawText(10, 22, fmt.Sprintf("LAN HOSTS:%2d  NEW:%d  GW:%s", len(hosts), a.snap.NewHostCount, truncate(a.snap.Adapter.GatewayIP, 12)), fb.ColCyan, 1)
	c.DrawText(246, 22, arpTxt, arpCol, 1)

	if len(hosts) == 0 {
		c.FillRect(14, 52, 292, 54, fb.ColSurface)
		c.DrawRect(14, 52, 292, 54, fb.ColBorder)
		c.DrawTextCentered(160, 74, "No LAN neighbors cached yet (5 SCAN)", fb.ColMuted, 1)
		a.drawNavBar(c, [5]string{"PORT", "SCAN", "WOL", "SAVE", "HOME"})
		return
	}

	const (
		vis   = 4
		rowH  = 26
		rowY0 = 35
	)
	if a.LAN.Cursor >= len(hosts) {
		a.LAN.Cursor = len(hosts) - 1
	}
	start := 0
	if a.LAN.Cursor >= vis {
		start = a.LAN.Cursor - vis + 1
	}
	for i := range min(vis, len(hosts)-start) {
		idx := start + i
		h := hosts[idx]
		y := rowY0 + i*rowH
		bg, border := fb.ColSurface, fb.ColBorder
		if idx == a.LAN.Cursor {
			bg, border = fb.ColNavActive, fb.ColCyan
		}
		c.FillRect(6, y, 308, rowH-2, bg)
		c.DrawRect(6, y, 308, rowH-2, border)

		role := h.RoleTag
		if role == "" {
			role = "[DEV]"
		}
		c.DrawText(10, y+3, role, roleTagCol(role), 1)
		c.DrawText(46, y+3, truncate(h.IP, 15), fb.ColFg, 1)
		lbl := h.Hostname
		if lbl == "" {
			lbl = h.Vendor
		}
		c.DrawText(142, y+3, truncate(asciiClean(lbl), 21), fb.ColCyan, 1)
		if a.isHostNew(h.MAC) {
			c.DrawText(276, y+3, "[NEW]", fb.ColAmber, 1)
		}
		svc := strings.Join(h.Services, ",")
		c.DrawText(10, y+13, truncate(h.MAC+" "+asciiClean(h.Vendor)+" "+svc, 49), fb.ColMuted, 1)
	}
	a.drawNavBarStyled(c, [5]string{"PORT", "SCAN", "WOL", "SAVE", "HOME"}, [5]uint16{fb.ColAmber, fb.ColCyan, fb.ColEmerald, 0, 0})
}

func (a *App) drawLANPortAudit(c *fb.Canvas, auditing bool, ip, name string, findings []lanprobe.PortFinding, scroll int) {
	c.FillRect(6, 19, 308, 15, fb.ColSurfaceAlt)
	c.DrawRect(6, 19, 308, 15, fb.ColAmber)
	c.DrawText(10, 23, truncate("PORT AUDIT: "+ip+" ("+asciiClean(name)+")", 49), fb.ColAmber, 1)

	c.FillRect(6, 37, 308, 102, fb.ColSurface)
	c.DrawRect(6, 37, 308, 102, fb.ColBorder)
	if auditing {
		c.DrawTextCentered(160, 82, "Probing authorized TCP ports...", fb.ColCyan, 1)
		a.drawNavBar(c, [5]string{"", "", "", "", "BACK"})
		return
	}
	var openList []lanprobe.PortFinding
	for _, f := range findings {
		if f.Open {
			openList = append(openList, f)
		}
	}
	if len(openList) == 0 {
		c.DrawTextCentered(160, 82, "No audited TCP ports open on "+ip, fb.ColEmerald, 1)
		a.drawNavBar(c, [5]string{"", "", "", "", "BACK"})
		return
	}
	c.DrawText(10, 41, fmt.Sprintf("OPEN PORTS: %d  (F/X scroll)", len(openList)), fb.ColFg, 1)
	for i := range min(5, len(openList)-scroll) {
		f := openList[scroll+i]
		y := 55 + i*16
		rCol := severityCol(f.Risk)
		c.DrawText(10, y, fmt.Sprintf("[%4s]", truncate(f.Risk, 4)), rCol, 1)
		c.DrawText(50, y, fmt.Sprintf("%-5d %-10s %s", f.Port, truncate(f.Service, 10), truncate(asciiClean(f.Banner), 24)), fb.ColFg, 1)
	}
	a.drawNavBar(c, [5]string{"", "", "", "", "BACK"})
}

func countOpenPorts(findings []lanprobe.PortFinding) int {
	n := 0
	for _, f := range findings {
		if f.Open {
			n++
		}
	}
	return n
}
