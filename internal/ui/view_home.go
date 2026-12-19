package ui

import (
	"fmt"

	"wifi-studio/internal/fb"
	"wifi-studio/internal/input"
	"wifi-studio/internal/wifiengine"
)

type homeItem struct {
	Title string
	Desc  string
	Tab   Tab
	Col   uint16
}

func (a *App) homeItems() []homeItem {
	items := []homeItem{
		{"1. Quick Missions (6 Wizards)", "Channel, Heatmap, Safety, Cam, Motion, Home", TabMissions, fb.ColEmerald},
		{"2. 2.4 GHz Channel Spectrum", "Bell curves, 1/6/11 clean score & waterfall", TabSpectrum, fb.ColCyan},
		{"3. Wi-Fi Radar & Actions", "Grade A-F, ML classes & Smart Action Sheet", TabRadar, fb.ColCyan},
		{"4. AP Foxhunt (Kalman)", "1D-Kalman RSSI meters, trend & Geiger audio", TabFoxhunt, fb.ColEmerald},
		{"5. Link & Internet Health", "Live RSSI/retry sparklines, RTT, portal, DNS", TabLink, fb.ColAmber},
		{"6. Saved & PCAP Exports", ".wifijson dumps & Wireshark Radiotap .pcap", TabSaved, fb.ColFg},
		{"7. Settings (Mode/MCP)", "Simple/Expert, scan rate, baseline & --mcp", TabSettings, fb.ColMuted},
	}
	if a.Set.Settings.ExpertMode {
		items = append(items,
			homeItem{"8. 802.11 IE Deep Forensics", "RSN/PMF, WPS, BSS Load, SHA-256 IE tags", TabIEForensics, fb.ColMagenta},
			homeItem{"9. Evil-Twin WIDS Monitor", "Rogue clones, Karma bursts, ARP & ThreatAE", TabWIDS, fb.ColRed},
			homeItem{"10. LAN & IoT Recon", "Subnet hosts, roles, port audit & WoL", TabLAN, fb.ColCyan},
			homeItem{"11. Motion Tripwire & Crowd", "10Hz through-wall wave & venue busyness", TabMotion, fb.ColAmber},
			homeItem{"12. Pocket Net-Tools & WoL", "46-key QWERTY Ping, HTTP/TLS, DNS & WoL", TabNetTools, fb.ColEmerald},
			homeItem{"13. Room Signal Heatmap", "Walk-around dead-zone bar chart & survey", TabHeatmap, fb.ColCyan},
		)
	}
	return items
}

func (a *App) handleHomeKey(k input.KeyAction) {
	items := a.homeItems()
	n := len(items)
	switch k {
	case input.KeyUp:
		a.Home.Cursor = (a.Home.Cursor + n - 1) % n
	case input.KeyDown:
		a.Home.Cursor = (a.Home.Cursor + 1) % n
	case input.KeyEnter, input.KeySoft4:
		if a.Home.Cursor < n {
			a.SetTab(items[a.Home.Cursor].Tab)
		}
	case input.KeySoft5:
		a.SetTab(TabMissions)
	case input.KeySoft6:
		a.SetTab(TabSpectrum)
	case input.KeySoft7:
		a.Set.Settings.ExpertMode = !a.Set.Settings.ExpertMode
		a.persistSettings()
		if a.engine != nil {
			a.engine.UpdateSettings(a.Set.Settings)
		}
		if a.Home.Cursor >= len(a.homeItems()) {
			a.Home.Cursor = 0
		}
		if a.Set.Settings.ExpertMode {
			a.showToast("Expert Mode: +6 Engineering & EDC Labs", fb.ColMagenta)
		} else {
			a.showToast("Simple Mode (7 core screens)", fb.ColCyan)
		}
	case input.KeySoft8:
		a.Chrome.HelpOpen = true
		a.Chrome.HelpPage = 0
	}
}

func (a *App) drawHome(c *fb.Canvas) {
	items := a.homeItems()
	if a.Home.Cursor >= len(items) {
		a.Home.Cursor = 0
	}

	// Top Home Verdict Banner (y = 19..38).
	v := a.snap.Verdict
	bCol := fb.ColEmerald
	switch v.Level {
	case wifiengine.VerdictAlert:
		bCol = fb.ColRed
	case wifiengine.VerdictWarn:
		bCol = fb.ColAmber
	}
	c.FillRect(6, 19, 308, 20, fb.ColSurfaceAlt)
	c.DrawRect(6, 19, 308, 20, bCol)
	headline := asciiClean(v.Headline)
	if headline == "" {
		headline = fmt.Sprintf("All clear | Ch %d OK | %d APs | 0 Evil Twins", max(1, a.snap.Channels.BestChannel), len(a.snap.APs))
	}
	subline := asciiClean(v.Subline)
	if subline == "" {
		subline = asciiClean(a.snap.Channels.Summary)
	}
	c.DrawText(10, 21, truncate(headline, 49), bCol, 1)
	c.DrawText(10, 30, truncate(subline, 49), fb.ColMuted, 1)

	// Scrollable menu list (y = 41..140).
	const (
		vis   = 4
		rowH  = 25
		rowY0 = 41
	)
	if a.Home.Cursor < a.Home.Scroll {
		a.Home.Scroll = a.Home.Cursor
	}
	if a.Home.Cursor >= a.Home.Scroll+vis {
		a.Home.Scroll = a.Home.Cursor - vis + 1
	}
	for i := range min(vis, len(items)-a.Home.Scroll) {
		idx := a.Home.Scroll + i
		it := items[idx]
		y := rowY0 + i*rowH
		sel := idx == a.Home.Cursor
		bg, border := fb.ColSurface, fb.ColBorder
		if sel {
			bg, border = fb.ColNavActive, it.Col
		}
		c.FillRect(6, y, 308, rowH-2, bg)
		c.DrawRect(6, y, 308, rowH-2, border)
		prefix := "  "
		if sel {
			prefix = "> "
		}
		c.DrawText(10, y+3, truncate(prefix+it.Title, 47), it.Col, 1)
		c.DrawText(22, y+13, truncate(it.Desc, 46), fb.ColMuted, 1)
	}

	modeLbl, modeCol := "EXPERT", fb.ColMagenta
	if a.Set.Settings.ExpertMode {
		modeLbl, modeCol = "SIMPLE", fb.ColCyan
	}
	a.drawNavBarStyled(c, [5]string{"OPEN", "MISS", "SPEC", modeLbl, "HELP"}, [5]uint16{fb.ColEmerald, 0, fb.ColCyan, modeCol, 0})
}
