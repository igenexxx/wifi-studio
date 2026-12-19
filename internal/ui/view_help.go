package ui

import (
	"fmt"
	"strings"

	"wifi-studio/internal/fb"
	"wifi-studio/internal/input"
)

const (
	helpPage1MaxKeys = 6
	helpPageNMaxKeys = 8
	helpSummaryMaxCh = 48
	helpDescMaxCh    = 41
)

// HelpKeyHint describes one available key or softkey on the active screen.
type HelpKeyHint struct {
	Key     string // Short keycap label (<= 7 chars), e.g. "4/Ent", "Z/C", "Tab"
	Desc    string // Concise English explanation (<= 41 chars)
	Softkey bool   // True for 4..8 bottom-bar softkeys (highlighted in cyan)
}

// ScreenHelp holds context-aware documentation for the active screen and sub-state.
type ScreenHelp struct {
	ScreenTitle string
	Summary     [2]string
	Keys        []HelpKeyHint
}

// PageCount returns how many modal pages are needed to display s cleanly on 320x170.
func (s ScreenHelp) PageCount() int {
	if len(s.Keys) <= helpPage1MaxKeys {
		return 1
	}
	rem := len(s.Keys) - helpPage1MaxKeys
	return 1 + (rem+helpPageNMaxKeys-1)/helpPageNMaxKeys
}

// ActiveScreenHelp returns exact context-aware help for the currently visible screen.
func (a *App) ActiveScreenHelp() ScreenHelp {
	switch a.Chrome.Tab {
	case TabHome:
		return helpForHome(a.Set.Settings.ExpertMode)
	case TabMissions:
		snap := a.missionSnapshot()
		return helpForMissions(snap.Stage, snap.Active)
	case TabSpectrum:
		return helpForSpectrum()
	case TabRadar:
		return helpForRadar(a.Radar.Inspecting, a.Radar.ActionSheet)
	case TabFoxhunt:
		return helpForFoxhunt()
	case TabLink:
		return helpForLink()
	case TabSaved:
		return helpForSaved(a.Saved.Inspecting)
	case TabSettings:
		return helpForSettings(a.Set.Settings.ExpertMode)
	case TabIEForensics:
		return helpForIEForensics(a.IEForensics.ShowAudit)
	case TabWIDS:
		return helpForWIDS()
	case TabLAN:
		a.LAN.mu.Lock()
		insp := a.LAN.Inspecting
		a.LAN.mu.Unlock()
		return helpForLAN(insp)
	case TabMotion:
		return helpForMotion(a.Motion.CrowdSubTab)
	case TabNetTools:
		a.NetTools.mu.Lock()
		mode := a.NetTools.Mode
		a.NetTools.mu.Unlock()
		return helpForNetTools(mode)
	case TabHeatmap:
		return helpForHeatmap()
	default:
		return helpForHome(a.Set.Settings.ExpertMode)
	}
}

func (a *App) handleHelpKey(k input.KeyAction) {
	pages := a.ActiveScreenHelp().PageCount()
	switch k {
	case input.KeyLeft, input.KeyUp:
		if pages > 1 {
			a.Chrome.HelpPage = (a.Chrome.HelpPage + pages - 1) % pages
		}
	case input.KeyRight, input.KeyDown, input.KeySpace, input.KeyTab, input.KeySoft5:
		if pages > 1 {
			a.Chrome.HelpPage = (a.Chrome.HelpPage + 1) % pages
		}
	case input.KeyQuit, input.KeyBack, input.KeyEnter, input.KeyH, input.KeySoft4, input.KeySoft8:
		a.Chrome.HelpOpen = false
	}
}

func (a *App) drawHelpModal(c *fb.Canvas) {
	h := a.ActiveScreenHelp()
	totalPages := h.PageCount()
	page := a.Chrome.HelpPage % totalPages

	// Clean full-screen backdrop eliminates half-clipped underlying chrome on 320x170.
	c.Clear(fb.ColBg)

	const (
		mx, my, mw, mh = 4, 4, 312, 162
	)
	c.FillRect(mx, my, mw, mh, fb.ColSurface)
	c.DrawRect(mx, my, mw, mh, fb.ColCyan)
	c.FillRect(mx+1, my+1, mw-2, 14, fb.ColNavActive)

	title := "HELP: " + truncate(h.ScreenTitle, 32)
	c.DrawText(mx+6, my+4, title, fb.ColFg, 1)
	pageLbl := fmt.Sprintf("%d/%d", page+1, totalPages)
	c.DrawText(mx+mw-len(pageLbl)*6-6, my+4, pageLbl, fb.ColAmber, 1)

	if page == 0 {
		drawHelpPageOne(c, h, mx, my)
	} else {
		drawHelpOverflowPage(c, h, page, mx, my)
	}

	c.HLine(mx+2, my+mh-17, mw-4, fb.ColBorder)
	footer := "[H / Enter / Esc] Close Help"
	if totalPages > 1 {
		footer = "[Z/C] Page   [H / Enter / Esc] Close"
	}
	c.DrawTextCentered(fb.ScreenW/2, my+mh-12, footer, fb.ColAmber, 1)
}

func drawHelpPageOne(c *fb.Canvas, h ScreenHelp, mx, my int) {
	// Screen summary card with left cyan accent.
	c.FillRect(mx+5, my+18, 302, 26, fb.ColSurfaceAlt)
	c.FillRect(mx+5, my+18, 2, 26, fb.ColCyan)
	c.DrawText(mx+10, my+21, truncate(h.Summary[0], helpSummaryMaxCh), fb.ColFg, 1)
	if strings.TrimSpace(h.Summary[1]) != "" {
		c.DrawText(mx+10, my+32, truncate(h.Summary[1], helpSummaryMaxCh), fb.ColMuted, 1)
	}

	c.DrawText(mx+6, my+48, "AVAILABLE CONTROLS", fb.ColCyan, 1)
	c.HLine(mx+118, my+51, 188, fb.ColBorder)

	end := min(len(h.Keys), helpPage1MaxKeys)
	for i := range end {
		drawHelpKeyRow(c, mx+5, my+59+i*14, h.Keys[i])
	}
}

func drawHelpOverflowPage(c *fb.Canvas, h ScreenHelp, page, mx, my int) {
	c.DrawText(mx+6, my+19, "MORE CONTROLS", fb.ColCyan, 1)
	c.HLine(mx+88, my+22, 218, fb.ColBorder)

	start := helpPage1MaxKeys + (page-1)*helpPageNMaxKeys
	end := min(len(h.Keys), start+helpPageNMaxKeys)
	for i := start; i < end; i++ {
		drawHelpKeyRow(c, mx+5, my+31+(i-start)*14, h.Keys[i])
	}
}

func drawHelpKeyRow(c *fb.Canvas, x, y int, k HelpKeyHint) {
	const badgeW = 46
	borderCol, keyCol := fb.ColAmber, fb.ColAmber
	if k.Softkey {
		borderCol, keyCol = fb.ColCyan, fb.ColCyan
	}
	c.FillRect(x, y, badgeW, 11, fb.ColBg)
	c.DrawRect(x, y, badgeW, 11, borderCol)
	c.DrawTextCentered(x+badgeW/2, y+2, truncate(k.Key, 7), keyCol, 1)
	c.DrawText(x+badgeW+5, y+2, truncate(k.Desc, helpDescMaxCh), fb.ColFg, 1)
}

func helpForHome(expert bool) ScreenHelp {
	summary := [2]string{
		"2.4 GHz Wi-Fi launcher in Simple Mode (7).",
		"Press 7 EXP to unlock +6 engineering labs.",
	}
	modeDesc := "Switch to Expert Mode (+6 labs, saved)"
	if expert {
		summary = [2]string{
			"2.4 GHz Wi-Fi launcher in Expert Mode (13).",
			"Includes IE, WIDS, LAN, Motion & Heatmap.",
		}
		modeDesc = "Switch to Simple Mode (7 core screens)"
	}
	return ScreenHelp{
		ScreenTitle: "HOME MENU",
		Summary:     summary,
		Keys: []HelpKeyHint{
			{"F/X", "Move selection up / down", false},
			{"4/Ent", "Open highlighted Wi-Fi tool", true},
			{"5 MISS", "Quick-open 6 Guided Quick Missions", true},
			{"6 SPEC", "Quick-open 2.4 GHz Channel Spectrum", true},
			{"7 EXP", modeDesc, true},
			{"8/H", "Show or hide this context Help modal", true},
			{"Esc", "Exit prompt (Enter/Esc confirms)", false},
			{"Q / R", "Quit immediately / cycle SIM scene", false},
		},
	}
}

func helpForSpectrum() ScreenHelp {
	return ScreenHelp{
		ScreenTitle: "2.4G SPECTRUM",
		Summary: [2]string{
			"22 MHz bell curves, clean score & waterfall.",
			"Highlights optimal 1 / 6 / 11 channels.",
		},
		Keys: []HelpKeyHint{
			{"4 SCAN", "Trigger immediate 2.4 GHz AP scan", true},
			{"5 BEST", "Show optimal 1/6/11 channel toast", true},
			{"6 VIEW", "Cycle BELL -> BARS -> FALL view", true},
			{"Z/C/Tab", "Switch spectrum view mode", false},
			{"7 RADR", "Jump to Wi-Fi Radar AP list", true},
			{"Esc/8", "Return to Home Menu", true},
		},
	}
}

func helpForRadar(inspecting, actionSheet bool) ScreenHelp {
	if inspecting {
		return ScreenHelp{
			ScreenTitle: "AP DOSSIER",
			Summary: [2]string{
				"Full AP grade, IE fingerprint & ML class.",
				"Shows ThreatAE Z-score & Evil-Twin check.",
			},
			Keys: []HelpKeyHint{
				{"4 HUNT", "Lock AP into 1D-Kalman Foxhunt", true},
				{"5 IE", "Open 802.11 IE Deep Forensics", true},
				{"6 TRST", "Pin AP as trusted home baseline", true},
				{"7 PCAP", "Export RadioTap Beacon .pcap", true},
				{"Ent/8", "Close Dossier back to Radar list", true},
				{"Esc", "Close Dossier back to Radar list", false},
			},
		}
	}
	if actionSheet {
		return ScreenHelp{
			ScreenTitle: "SMART ACTION SHEET",
			Summary: [2]string{
				"Context-ranked actions for selected AP.",
				"Launch Foxhunt, IE audit, WIDS or PCAP.",
			},
			Keys: []HelpKeyHint{
				{"F/X", "Select recommended AP action", false},
				{"4/Ent", "Execute highlighted AP action", true},
				{"5 INFO", "Open full AP Dossier view", true},
				{"6 HUNT", "Lock AP into 1D-Kalman Foxhunt", true},
				{"Esc/8", "Close Action Sheet back to Radar", true},
			},
		}
	}
	return ScreenHelp{
		ScreenTitle: "WI-FI RADAR",
		Summary: [2]string{
			"Live AP list with Grade A-F & ML archetypes.",
			"Flags [EVIL], [WPS], [NEW] & ThreatAE Z.",
		},
		Keys: []HelpKeyHint{
			{"F/X", "Select AP in filtered Radar list", false},
			{"Enter", "Open Smart Action Sheet for AP", false},
			{"4 FLTR", "Cycle ALL/OPEN/WPS/NEW/THREAT/NEAR", true},
			{"5 INFO", "Inspect full AP Dossier card", true},
			{"6 HUNT", "Lock AP into 1D-Kalman Foxhunt", true},
			{"7 SAVE", "Save .wifijson Radar snapshot", true},
			{"Esc/8", "Return to Home Menu", true},
		},
	}
}

func helpForFoxhunt() ScreenHelp {
	return ScreenHelp{
		ScreenTitle: "AP FOXHUNT",
		Summary: [2]string{
			"1D-Kalman smoothed RSSI & distance meters.",
			"Tracks CLOSER/FARTHER with Geiger ticks.",
		},
		Keys: []HelpKeyHint{
			{"4 GEIG", "Toggle Geiger audio clicker ON/OFF", true},
			{"5/Z/C", "Cycle target AP previous / next", true},
			{"6 RST", "Reset 1D-Kalman filter for target", true},
			{"7 RADR", "Jump to Wi-Fi Radar AP list", true},
			{"Esc/8", "Return to Home Menu", true},
		},
	}
}

func helpForLink() ScreenHelp {
	return ScreenHelp{
		ScreenTitle: "LINK & HEALTH",
		Summary: [2]string{
			"Live RSSI, bitrate & TX retry sparklines.",
			"Probes gateway RTT, Captive Portal & DNS.",
		},
		Keys: []HelpKeyHint{
			{"4/Ent", "Probe GW RTT, Captive Portal & DNS", true},
			{"5 MOT", "Jump to Motion Tripwire & Crowd", true},
			{"6 HEAT", "Jump to Room Signal Heatmap", true},
			{"7 SPEC", "Jump to 2.4 GHz Channel Spectrum", true},
			{"Esc/8", "Return to Home Menu", true},
		},
	}
}

func helpForHeatmap() ScreenHelp {
	return ScreenHelp{
		ScreenTitle: "ROOM HEATMAP",
		Summary: [2]string{
			"Walk room-to-room measuring RSSI & TX Mbps.",
			"Charts dead zones & saves .wifijson survey.",
		},
		Keys: []HelpKeyHint{
			{"4/Ent", "Record RSSI & bitrate for room", true},
			{"5/Z/C", "Cycle room preset (Living/Desk/etc)", true},
			{"F/X", "Scroll recorded room bar chart", false},
			{"6 SAVE", "Save room_heatmap .wifijson file", true},
			{"7 RST", "Reset all recorded room samples", true},
			{"Esc/8", "Return to Home Menu", true},
		},
	}
}
