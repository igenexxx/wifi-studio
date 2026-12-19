package ui

import (
	"fmt"

	"wifi-studio/internal/fb"
)

func (a *App) drawMissionBestChannelDone(c *fb.Canvas) {
	plan := a.snap.Channels
	col := cleanScoreCol(plan.BestScore)
	c.FillRect(6, 19, 308, 34, fb.ColSurfaceAlt)
	c.DrawRect(6, 19, 308, 34, col)
	c.DrawText(12, 24, "RECOMMENDED:", fb.ColMuted, 1)
	c.DrawText(90, 22, fmt.Sprintf("CH %d", plan.BestChannel), col, 2)
	c.DrawText(166, 22, fmt.Sprintf("%d/100", plan.BestScore), col, 2)
	c.DrawText(12, 42, truncate(asciiClean(plan.Summary), 48), fb.ColFg, 1)

	// Mini 2.4 GHz channel overlap bar preview (y = 56..138).
	c.FillRect(6, 56, 308, 82, fb.ColSurface)
	c.DrawRect(6, 56, 308, 82, fb.ColBorder)
	for i := range 13 {
		ch := plan.Channels[i]
		bx := 14 + i*22
		h := max(3, (ch.CleanScore*56)/100)
		bCol := cleanScoreCol(ch.CleanScore)
		c.FillRect(bx, 120-h, 16, h, bCol)
		lblCol := fb.ColMuted
		if ch.Channel == plan.BestChannel {
			lblCol = fb.ColEmerald
		} else if ch.Channel == 1 || ch.Channel == 6 || ch.Channel == 11 {
			lblCol = fb.ColCyan
		}
		c.DrawTextCentered(bx+8, 124, fmt.Sprintf("%d", ch.Channel), lblCol, 1)
	}
	a.drawNavBarStyled(c, [5]string{"SPEC", "RESCAN", "", "", "BACK"}, [5]uint16{fb.ColCyan, 0, 0, 0, 0})
}

func (a *App) drawMissionHeatmapWalk(c *fb.Canvas, snap missionSnap) {
	room := roomPresets[snap.RoomIdx%len(roomPresets)]
	c.FillRect(6, 19, 308, 16, fb.ColSurfaceAlt)
	c.DrawRect(6, 19, 308, 16, fb.ColEmerald)
	c.DrawText(10, 23, "WALK ROOM-TO-ROOM | Z/C:ROOM  Enter:SAMPLE", fb.ColEmerald, 1)

	c.FillRect(6, 39, 308, 98, fb.ColSurface)
	c.DrawRect(6, 39, 308, 98, fb.ColBorder)
	c.DrawTextCentered(160, 48, "NEXT ROOM: "+room, fb.ColCyan, 2)
	c.DrawTextCentered(160, 72, fmt.Sprintf("LIVE LINK: %d dBm | %.0f Mbps | %d pts",
		a.snap.Link.RSSI, a.snap.Link.TxBitrateMbps, len(a.snap.Heatmap.Rooms)), rssiCol(a.snap.Link.RSSI), 1)
	if a.snap.Heatmap.WorstRoom != "" {
		c.DrawTextCentered(160, 92, fmt.Sprintf("BEST:%s  WORST:%s  AVG:%.0fdBm",
			a.snap.Heatmap.BestRoom, a.snap.Heatmap.WorstRoom, a.snap.Heatmap.AvgRSSI), fb.ColAmber, 1)
	} else {
		c.DrawTextCentered(160, 92, "Stand in room and press Enter / 4 SAMP", fb.ColMuted, 1)
	}
	c.DrawTextCentered(160, 114, "Press 5 MAP anytime to view Dead-Zone Chart", fb.ColFg, 1)
	a.drawNavBarStyled(c, [5]string{"SAMP", "MAP", "", "", "BACK"}, [5]uint16{fb.ColEmerald, fb.ColCyan, 0, 0, 0})
}

func (a *App) drawMissionSafetyDone(c *fb.Canvas, snap missionSnap) {
	card := snap.SafetyCard
	if card == nil {
		c.DrawTextCentered(160, 74, "Running hotel/cafe safety audit...", fb.ColMuted, 1)
		a.drawNavBar(c, [5]string{"", "", "", "", "BACK"})
		return
	}
	gc := gradeCol(card.Grade)
	c.FillRect(6, 19, 308, 34, fb.ColSurfaceAlt)
	c.DrawRect(6, 19, 308, 34, gc)
	c.FillRect(10, 22, 46, 28, fb.ColBg)
	c.DrawRect(10, 22, 46, 28, gc)
	c.DrawTextCentered(33, 28, card.Grade, gc, 2)
	c.DrawText(62, 23, fmt.Sprintf("PUBLIC SAFETY SCORE: %d/100", card.Score), gc, 1)
	c.DrawText(62, 36, truncate(asciiClean(card.Verdict), 40), fb.ColFg, 1)

	c.FillRect(6, 56, 308, 83, fb.ColSurface)
	c.DrawRect(6, 56, 308, 83, fb.ColBorder)
	for i := range min(6, len(card.Checks)) {
		ch := card.Checks[i]
		y := 59 + i*13
		tag, col := "[OK]  ", fb.ColEmerald
		if !ch.Pass {
			tag, col = "[FAIL]", severityCol(ch.Severity)
		}
		c.DrawText(10, y, tag, col, 1)
		c.DrawText(50, y, truncate(ch.Name+": "+asciiClean(ch.Detail), 43), fb.ColFg, 1)
	}
	a.drawNavBarStyled(c, [5]string{"RESCAN", "WIDS", "LINK", "", "BACK"}, [5]uint16{fb.ColEmerald, fb.ColRed, fb.ColCyan, 0, 0})
}

func (a *App) drawMissionHiddenCamDone(c *fb.Canvas, snap missionSnap) {
	rep := a.snap.SpyCam
	col := fb.ColEmerald
	if !rep.Safe {
		col = fb.ColRed
	}
	c.FillRect(6, 19, 308, 16, fb.ColSurfaceAlt)
	c.DrawRect(6, 19, 308, 16, col)
	c.DrawText(10, 23, truncate(asciiClean(rep.Verdict), 49), col, 1)

	if len(rep.Candidates) == 0 {
		c.FillRect(6, 39, 308, 98, fb.ColSurface)
		c.DrawRect(6, 39, 308, 98, fb.ColEmerald)
		c.DrawTextCentered(160, 68, "ALL CLEAR - NO CAMERA SUSPECTS", fb.ColEmerald, 1)
		c.DrawTextCentered(160, 86, "4 RTSP runs optional authorized LAN sweep", fb.ColMuted, 1)
		a.drawNavBarStyled(c, [5]string{"RTSP", "", "", "", "BACK"}, [5]uint16{fb.ColAmber, 0, 0, 0, 0})
		return
	}
	cur := snap.SpyCamCursor % len(rep.Candidates)
	start := max(0, cur-3)
	for i := range min(4, len(rep.Candidates)-start) {
		idx := start + i
		cand := rep.Candidates[idx]
		y := 38 + i*25
		bg, border := fb.ColSurface, fb.ColBorder
		if idx == cur {
			bg, border = fb.ColNavActive, fb.ColRed
		}
		c.FillRect(6, y, 308, 23, bg)
		c.DrawRect(6, y, 308, 23, border)
		c.DrawText(10, y+3, fmt.Sprintf("[%s] %s", shortCamSource(cand.Source), truncate(asciiClean(cand.Name), 20)), fb.ColRed, 1)
		if cand.RSSI < 0 {
			c.DrawText(224, y+3, fmt.Sprintf("%d%% %ddBm", cand.Confidence, cand.RSSI), fb.ColAmber, 1)
		} else {
			c.DrawText(238, y+3, fmt.Sprintf("%d%% LAN", cand.Confidence), fb.ColAmber, 1)
		}
		c.DrawText(10, y+13, truncate(asciiClean(cand.Reason), 48), fb.ColMuted, 1)
	}
	a.drawNavBarStyled(c, [5]string{"RTSP", "HUNT", "", "", "BACK"}, [5]uint16{fb.ColAmber, fb.ColRed, 0, 0, 0})
}

func (a *App) drawMissionMotionDone(c *fb.Canvas, _ missionSnap) {
	c.FillRect(6, 19, 308, 16, fb.ColSurfaceAlt)
	c.DrawRect(6, 19, 308, 16, fb.ColMagenta)
	c.DrawText(10, 23, "WI-FI MOTION TRIPWIRE SETUP (3 STEPS)", fb.ColMagenta, 1)

	c.FillRect(6, 39, 308, 98, fb.ColSurface)
	c.DrawRect(6, 39, 308, 98, fb.ColBorder)
	c.DrawText(14, 48, "1. Place CardputerZero stationary on desk.", fb.ColFg, 1)
	c.DrawText(14, 64, "2. Keep room still for empty baseline.", fb.ColFg, 1)
	c.DrawText(14, 80, "3. Press 4 ARM to calibrate & open live wave.", fb.ColEmerald, 1)
	c.DrawText(14, 102, fmt.Sprintf("Connected: %s (%ddBm) | Samples:%d",
		truncate(a.snap.Link.SSID, 16), a.snap.Link.RSSI, len(a.snap.LinkHistory)), fb.ColCyan, 1)
	a.drawNavBarStyled(c, [5]string{"ARM", "OPEN", "", "", "BACK"}, [5]uint16{fb.ColRed, fb.ColCyan, 0, 0, 0})
}

func (a *App) drawMissionLearnHomeDone(c *fb.Canvas, snap missionSnap) {
	c.FillRect(6, 22, 308, 114, fb.ColSurface)
	c.DrawRect(6, 22, 308, 114, fb.ColEmerald)
	c.DrawTextCentered(160, 40, "HOME WI-FI BASELINE LEARNED!", fb.ColEmerald, 1)
	c.HLine(20, 56, 280, fb.ColBorder)
	c.DrawTextCentered(160, 68, fmt.Sprintf("Saved %d Trusted APs + %d LAN Hosts", snap.LearnAPCount, snap.LearnHostCount), fb.ColFg, 1)
	c.DrawTextCentered(160, 86, "Gateway MAC + IE SHA-256 hashes -> known_env.json", fb.ColCyan, 1)
	c.DrawTextCentered(160, 106, "Unknown APs will now show [NEW] / [EVIL] alerts", fb.ColMuted, 1)
	a.drawNavBarStyled(c, [5]string{"NEW", "CLEAR", "", "", "BACK"}, [5]uint16{fb.ColEmerald, fb.ColAmber, 0, 0, 0})
}

func shortCamSource(src string) string {
	switch src {
	case "WIFI_HIDDEN":
		return "HIDDEN"
	case "WIFI_AP":
		return "WIFI"
	case "LAN_RTSP":
		return "RTSP"
	case "LAN_HOST":
		return "LAN"
	default:
		return truncate(src, 6)
	}
}
