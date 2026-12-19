package ui

import (
	"context"
	"fmt"
	"time"

	"wifi-studio/internal/fb"
	"wifi-studio/internal/input"
)

func (a *App) startMission(ctx context.Context, kind MissionKind) {
	a.Missions.mu.Lock()
	a.Missions.Active = kind
	a.Missions.StartedAt = time.Now()
	a.Missions.ErrText = ""
	a.Missions.SafetyCard = nil
	a.Missions.SpyCamCursor = 0
	a.Missions.MotionStep = 1
	a.Missions.mu.Unlock()

	switch kind {
	case MissionRoomHeatmap:
		a.Missions.mu.Lock()
		a.Missions.RoomIdx = a.Heatmap.RoomIdx
		a.Missions.Stage = StageDone
		a.Missions.mu.Unlock()
	case MissionMotionTripwire:
		a.Missions.mu.Lock()
		a.Missions.Stage = StageDone
		a.Missions.mu.Unlock()
	case MissionBestChannel:
		a.runAsyncMission(ctx, func(mctx context.Context) error {
			if a.engine != nil {
				_, err := a.engine.ScanNow(mctx, false)
				return err
			}
			return nil
		})
	case MissionPublicSafety:
		a.runAsyncMission(ctx, func(mctx context.Context) error {
			if a.engine == nil {
				return nil
			}
			card := a.engine.RunPublicSafetyCheck(mctx)
			a.Missions.mu.Lock()
			a.Missions.SafetyCard = &card
			a.Missions.mu.Unlock()
			return nil
		})
	case MissionHiddenCam:
		a.runAsyncMission(ctx, func(mctx context.Context) error {
			if a.engine == nil {
				return nil
			}
			_, _ = a.engine.ScanNow(mctx, false)
			_, _ = a.engine.RefreshLAN(mctx)
			return nil
		})
	case MissionLearnHome:
		a.runAsyncMission(ctx, func(mctx context.Context) error {
			if a.engine == nil {
				return nil
			}
			env, err := a.engine.LearnHomeBaseline(mctx)
			if err != nil {
				return err
			}
			a.Missions.mu.Lock()
			a.Missions.LearnAPCount = len(env.TrustedAPs)
			a.Missions.LearnHostCount = len(env.TrustedHosts)
			a.Missions.mu.Unlock()
			return nil
		})
	}
}

func (a *App) runAsyncMission(ctx context.Context, fn func(context.Context) error) {
	a.Missions.mu.Lock()
	a.Missions.Stage = StageRunning
	a.Missions.mu.Unlock()
	go func() {
		mctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		err := fn(mctx)
		a.Missions.mu.Lock()
		if err != nil {
			a.Missions.ErrText = err.Error()
		}
		a.Missions.Stage = StageDone
		a.Missions.mu.Unlock()
	}()
}

func (a *App) handleActiveMissionKey(ctx context.Context, snap missionSnap, k input.KeyAction) {
	if k == input.KeySoft8 || k == input.KeyBack {
		a.setMissionStage(StageMenu)
		return
	}
	if snap.Stage == StageRunning {
		return
	}
	if snap.ErrText != "" {
		if k == input.KeySoft4 || k == input.KeyEnter {
			a.startMission(ctx, snap.Active)
		}
		return
	}
	switch snap.Active {
	case MissionBestChannel:
		if k == input.KeySoft4 || k == input.KeyEnter {
			a.SetTab(TabSpectrum)
		} else if k == input.KeySoft5 {
			a.startMission(ctx, MissionBestChannel)
		}
	case MissionRoomHeatmap:
		a.handleMissionHeatmapKey(ctx, k)
	case MissionPublicSafety:
		if k == input.KeySoft4 {
			a.startMission(ctx, MissionPublicSafety)
		} else if k == input.KeySoft5 {
			a.SetTab(TabWIDS)
		} else if k == input.KeySoft6 {
			a.SetTab(TabLink)
		}
	case MissionHiddenCam:
		a.handleMissionHiddenCamKey(ctx, k)
	case MissionMotionTripwire:
		a.handleMissionMotionKey(k)
	case MissionLearnHome:
		if k == input.KeySoft4 {
			a.Radar.Filter = FilterNew
			a.Radar.Cursor = 0
			a.SetTab(TabRadar)
		} else if k == input.KeySoft5 && a.engine != nil {
			if err := a.engine.ClearBaseline(); err == nil {
				a.RefreshSnapshot()
				a.showToast("Home baseline cleared", fb.ColAmber)
				a.setMissionStage(StageMenu)
			}
		}
	}
}

func (a *App) handleMissionHeatmapKey(ctx context.Context, k input.KeyAction) {
	n := len(roomPresets)
	switch k {
	case input.KeyLeft:
		a.Missions.mu.Lock()
		a.Missions.RoomIdx = (a.Missions.RoomIdx + n - 1) % n
		a.Heatmap.RoomIdx = a.Missions.RoomIdx
		a.Missions.mu.Unlock()
	case input.KeyRight:
		a.Missions.mu.Lock()
		a.Missions.RoomIdx = (a.Missions.RoomIdx + 1) % n
		a.Heatmap.RoomIdx = a.Missions.RoomIdx
		a.Missions.mu.Unlock()
	case input.KeyEnter, input.KeySoft4:
		if a.engine != nil {
			a.Missions.mu.Lock()
			idx := a.Missions.RoomIdx % n
			a.Missions.RoomIdx = (idx + 1) % n
			a.Heatmap.RoomIdx = a.Missions.RoomIdx
			a.Missions.mu.Unlock()
			s := a.engine.RecordRoomSample(ctx, roomPresets[idx])
			a.RefreshSnapshot()
			a.showToast(fmt.Sprintf("%s: %ddBm (%s)", s.Room, s.RSSI, s.Quality), rssiCol(s.RSSI))
		}
	case input.KeySoft5:
		a.SetTab(TabHeatmap)
	}
}

func (a *App) handleMissionHiddenCamKey(ctx context.Context, k input.KeyAction) {
	cands := a.snap.SpyCam.Candidates
	n := len(cands)
	switch k {
	case input.KeyUp:
		if n > 0 {
			a.Missions.mu.Lock()
			a.Missions.SpyCamCursor = (a.Missions.SpyCamCursor + n - 1) % n
			a.Missions.mu.Unlock()
		}
	case input.KeyDown:
		if n > 0 {
			a.Missions.mu.Lock()
			a.Missions.SpyCamCursor = (a.Missions.SpyCamCursor + 1) % n
			a.Missions.mu.Unlock()
		}
	case input.KeySoft4:
		a.requireResearchAck(func() {
			a.runAsyncMission(ctx, func(mctx context.Context) error {
				if a.engine == nil {
					return nil
				}
				hosts, _ := a.engine.RefreshLAN(mctx)
				for _, h := range hosts {
					if h.IP != "" && !h.IsGateway {
						a.engine.AuditHostPorts(mctx, h.IP, []int{80, 554, 8000, 8554})
					}
				}
				return nil
			})
		})
	case input.KeySoft5, input.KeyEnter:
		if n == 0 {
			return
		}
		cur := a.missionSnapshot().SpyCamCursor % n
		cand := cands[cur]
		if cand.BSSID != "" {
			a.lockFoxhuntAP(cand.BSSID)
			a.SetTab(TabFoxhunt)
		} else {
			a.SetTab(TabLAN)
		}
	}
}

func (a *App) handleMissionMotionKey(k input.KeyAction) {
	if k == input.KeyEnter || k == input.KeySoft4 {
		if a.engine != nil {
			a.engine.CalibrateMotion()
			a.engine.SetMotionArmed(true)
			a.RefreshSnapshot()
		}
		a.Motion.CrowdSubTab = false
		a.showToast("Tripwire calibrated & ARMED", fb.ColRed)
		a.SetTab(TabMotion)
	} else if k == input.KeySoft5 {
		a.Motion.CrowdSubTab = false
		a.SetTab(TabMotion)
	}
}
