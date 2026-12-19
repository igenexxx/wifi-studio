package ui

import (
	"context"
	"fmt"
	"time"

	"wifi-studio/internal/fb"
	"wifi-studio/internal/input"
	"wifi-studio/internal/wifiengine"
)

type missionMenuItem struct {
	Kind  MissionKind
	Title string
	Desc  string
	Col   uint16
}

var wifiMissionItems = []missionMenuItem{
	{MissionBestChannel, "Best Wi-Fi Channel", "2.4G overlap scan -> optimal Ch 1 / 6 / 11", fb.ColCyan},
	{MissionRoomHeatmap, "Room Signal Heatmap", "Walk room-to-room -> dead-zone bar chart", fb.ColEmerald},
	{MissionPublicSafety, "Hotel / Cafe Wi-Fi Check", "Grade A-F scorecard + 6 security checks", fb.ColAmber},
	{MissionHiddenCam, "Hidden Camera Sweep (EDC)", "Camera OUIs, hidden APs & RTSP -> Foxhunt", fb.ColRed},
	{MissionMotionTripwire, "Wi-Fi Motion Tripwire (EDC)", "Calibrate & arm 10Hz through-wall wave", fb.ColMagenta},
	{MissionLearnHome, "Learn My Home Wi-Fi", "Save AP IE hashes, LAN & GW to known_env", fb.ColEmerald},
}

type missionSnap struct {
	Cursor         int
	Active         MissionKind
	Stage          MissionStage
	StartedAt      time.Time
	ErrText        string
	SafetyCard     *wifiengine.PublicSafetyCard
	SpyCamCursor   int
	LearnAPCount   int
	LearnHostCount int
	RoomIdx        int
	MotionStep     int
}

func (a *App) missionSnapshot() missionSnap {
	a.Missions.mu.Lock()
	defer a.Missions.mu.Unlock()
	return missionSnap{
		Cursor:         a.Missions.Cursor,
		Active:         a.Missions.Active,
		Stage:          a.Missions.Stage,
		StartedAt:      a.Missions.StartedAt,
		ErrText:        a.Missions.ErrText,
		SafetyCard:     a.Missions.SafetyCard,
		SpyCamCursor:   a.Missions.SpyCamCursor,
		LearnAPCount:   a.Missions.LearnAPCount,
		LearnHostCount: a.Missions.LearnHostCount,
		RoomIdx:        a.Missions.RoomIdx,
		MotionStep:     a.Missions.MotionStep,
	}
}

func (a *App) missionStage() MissionStage {
	a.Missions.mu.Lock()
	defer a.Missions.mu.Unlock()
	return a.Missions.Stage
}

func (a *App) setMissionStage(st MissionStage) {
	a.Missions.mu.Lock()
	a.Missions.Stage = st
	a.Missions.mu.Unlock()
}

func (a *App) handleMissionsKey(ctx context.Context, k input.KeyAction) {
	snap := a.missionSnapshot()
	if snap.Stage != StageMenu {
		a.handleActiveMissionKey(ctx, snap, k)
		return
	}
	n := len(wifiMissionItems)
	switch k {
	case input.KeyUp:
		a.Missions.mu.Lock()
		a.Missions.Cursor = (a.Missions.Cursor + n - 1) % n
		a.Missions.mu.Unlock()
	case input.KeyDown:
		a.Missions.mu.Lock()
		a.Missions.Cursor = (a.Missions.Cursor + 1) % n
		a.Missions.mu.Unlock()
	case input.KeyEnter, input.KeySoft4:
		a.startMission(ctx, wifiMissionItems[snap.Cursor%n].Kind)
	case input.KeySoft5:
		a.SetTab(TabSpectrum)
	case input.KeySoft6:
		a.SetTab(TabRadar)
	case input.KeySoft8:
		a.SetTab(TabHome)
	}
}

func (a *App) drawMissions(c *fb.Canvas) {
	snap := a.missionSnapshot()
	if snap.Stage == StageMenu {
		a.drawMissionsMenu(c, snap)
		return
	}
	a.drawActiveMission(c, snap)
}

func (a *App) drawMissionsMenu(c *fb.Canvas, snap missionSnap) {
	c.FillRect(6, 19, 308, 14, fb.ColSurfaceAlt)
	c.DrawRect(6, 19, 308, 14, fb.ColBorder)
	strip := fmt.Sprintf("6 WIZARDS | AP:%d | CH:%d | KNOWN:%d",
		len(a.snap.APs), max(1, a.snap.Channels.BestChannel), len(a.snap.KnownEnv.TrustedAPs))
	c.DrawText(10, 22, truncate(strip, 49), fb.ColEmerald, 1)

	const (
		vis   = 4
		rowH  = 25
		rowY0 = 37
	)
	n := len(wifiMissionItems)
	cur := snap.Cursor % n
	start := 0
	if cur >= vis {
		start = cur - vis + 1
	}
	for i := range min(vis, n-start) {
		idx := start + i
		it := wifiMissionItems[idx]
		y := rowY0 + i*rowH
		sel := idx == cur
		bg, border := fb.ColSurface, fb.ColBorder
		if sel {
			bg, border = fb.ColNavActive, it.Col
		}
		c.FillRect(6, y, 308, rowH-2, bg)
		c.DrawRect(6, y, 308, rowH-2, border)
		prefix := fmt.Sprintf("%d. ", idx+1)
		if sel {
			prefix = fmt.Sprintf(">%d ", idx+1)
		}
		c.DrawText(10, y+3, truncate(prefix+it.Title, 47), it.Col, 1)
		c.DrawText(22, y+13, truncate(it.Desc, 46), fb.ColMuted, 1)
	}
	a.drawNavBarStyled(c, [5]string{"START", "SPEC", "RADAR", "", "HOME"}, [5]uint16{fb.ColEmerald, fb.ColCyan, 0, 0, 0})
}

func (a *App) drawActiveMission(c *fb.Canvas, snap missionSnap) {
	if snap.Stage == StageRunning {
		a.drawMissionRunning(c, snap)
		return
	}
	if snap.ErrText != "" {
		c.FillRect(10, 40, 300, 72, fb.ColSurface)
		c.DrawRect(10, 40, 300, 72, fb.ColRed)
		c.DrawTextCentered(160, 58, "MISSION FAILED", fb.ColRed, 1)
		c.DrawTextCentered(160, 78, truncate(asciiClean(snap.ErrText), 46), fb.ColMuted, 1)
		a.drawNavBar(c, [5]string{"RETRY", "", "", "", "BACK"})
		return
	}
	switch snap.Active {
	case MissionBestChannel:
		a.drawMissionBestChannelDone(c)
	case MissionRoomHeatmap:
		a.drawMissionHeatmapWalk(c, snap)
	case MissionPublicSafety:
		a.drawMissionSafetyDone(c, snap)
	case MissionHiddenCam:
		a.drawMissionHiddenCamDone(c, snap)
	case MissionMotionTripwire:
		a.drawMissionMotionDone(c, snap)
	case MissionLearnHome:
		a.drawMissionLearnHomeDone(c, snap)
	}
}

func (a *App) drawMissionRunning(c *fb.Canvas, snap missionSnap) {
	it := wifiMissionItems[int(snap.Active)%len(wifiMissionItems)]
	c.FillRect(6, 20, 308, 15, fb.ColSurfaceAlt)
	c.DrawRect(6, 20, 308, 15, fb.ColAmber)
	c.DrawText(10, 24, "STEP 2/3: "+truncate(it.Title, 36), fb.ColAmber, 1)

	c.FillRect(6, 40, 308, 96, fb.ColSurface)
	c.DrawRect(6, 40, 308, 96, fb.ColBorder)
	c.DrawTextCentered(160, 62, truncate(it.Desc, 46), fb.ColFg, 1)

	// Animated deterministic progress bar.
	pct := min(95, int(time.Since(snap.StartedAt).Milliseconds()/25)+15)
	c.FillRect(26, 84, 268, 14, fb.ColBg)
	c.DrawRect(26, 84, 268, 14, fb.ColCyan)
	if w := (264 * pct) / 100; w > 0 {
		c.FillRect(28, 86, w, 10, fb.ColCyan)
	}
	c.DrawTextCentered(160, 108, "Scanning 2.4 GHz radio & telemetry...", fb.ColMuted, 1)
	a.drawNavBar(c, [5]string{"", "", "", "", "BACK"})
}
