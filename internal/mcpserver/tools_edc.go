package mcpserver

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"wifi-studio/internal/wifidrv"
	"wifi-studio/internal/wifiengine"
)

const maxLANScanHosts = 8

var cameraProbePorts = []int{80, 443, 554, 8000, 8080, 8554}

func (s *Server) registerEDCTools() {
	s.handlers["wifi_link_health"] = s.toolLinkHealth
	s.handlers["wifi_crowd_pulse"] = s.toolCrowdPulse
	s.handlers["wifi_hidden_camera_sweep"] = s.toolHiddenCameraSweep
	s.handlers["wifi_heatmap_sample"] = s.toolHeatmapSample
	s.handlers["wifi_env_learn"] = s.toolEnvLearn
}

func (s *Server) toolLinkHealth(ctx context.Context, _ json.RawMessage) (any, error) {
	snap, err := s.ensureScan(ctx)
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"adapter":       snap.Adapter,
		"link":          snap.Link,
		"link_history":  snap.LinkHistory,
		"retry_history": snap.RetryHistory,
		"public_safety": summarizePassivePublicSafety(snap),
		"verdict":       snap.Verdict,
	}, nil
}

func summarizePassivePublicSafety(snap wifiengine.EngineSnapshot) map[string]any {
	grade := "C"
	verdict := "Passive check only; run wifi_captive_check / wifi_net_probe with confirm_net=true for active tests"
	connAP, ok := findConnectedAPSnapshot(snap)
	if ok {
		grade = connAP.Grade.Grade
		verdict = connAP.Grade.PlainSummary
	}
	if snap.WIDS.EvilTwinCount > 0 || snap.WIDS.ARPSpoof.Suspected || snap.WIDS.DNSHijack {
		grade = "F"
		verdict = "Active WIDS alert detected on current network"
	}
	return map[string]any{
		"grade":               grade,
		"verdict":             verdict,
		"wids_status":         snap.WIDS.Status,
		"evil_twin_count":     snap.WIDS.EvilTwinCount,
		"arp_spoof_suspected": snap.WIDS.ARPSpoof.Suspected,
		"dns_hijack":          snap.WIDS.DNSHijack,
		"connected_ap_found":  ok,
	}
}

func findConnectedAPSnapshot(snap wifiengine.EngineSnapshot) (wifiengine.APSnapshot, bool) {
	if norm := wifidrv.NormalizeMAC(snap.Adapter.ConnectedBSSID); norm != "" {
		if ap, ok := findAPByBSSID(snap, norm); ok {
			return ap, true
		}
	}
	if ssid := strings.TrimSpace(snap.Link.SSID); ssid != "" {
		for _, ap := range snap.APs {
			if ap.SSID == ssid {
				return ap, true
			}
		}
	}
	return wifiengine.APSnapshot{}, false
}

func (s *Server) toolCrowdPulse(ctx context.Context, _ json.RawMessage) (any, error) {
	snap, err := s.ensureScan(ctx)
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"level":          snap.Crowd.Level,
		"score":          snap.Crowd.Score,
		"total_stations": snap.Crowd.TotalStations,
		"avg_util_pct":   snap.Crowd.AvgUtilPct,
		"hotspot_count":  snap.Crowd.HotspotCount,
		"summary":        snap.Crowd.Summary,
		"ap_count":       len(snap.APs),
	}, nil
}

func (s *Server) toolHiddenCameraSweep(ctx context.Context, raw json.RawMessage) (any, error) {
	var args struct {
		IncludeLAN bool `json:"include_lan"`
		ConfirmNet bool `json:"confirm_net"`
	}
	if err := unmarshalArgs(raw, &args); err != nil {
		return nil, err
	}
	if args.IncludeLAN && !args.ConfirmNet {
		return nil, fmt.Errorf("confirm_net=true is required when include_lan=true to authorize active LAN camera/RTSP probes")
	}

	snap, err := s.ensureScan(ctx)
	if err != nil {
		return nil, err
	}
	if !args.IncludeLAN {
		report := wifiengine.SweepHiddenCameras(snap.APs, nil, nil)
		return map[string]any{
			"include_lan":     false,
			"safe":            report.Safe,
			"verdict":         report.Verdict,
			"candidate_count": len(report.Candidates),
			"candidates":      report.Candidates,
		}, nil
	}

	hosts, _ := s.engine.RefreshLAN(ctx)
	scanned := 0
	for _, h := range hosts {
		if scanned >= maxLANScanHosts {
			break
		}
		if strings.TrimSpace(h.IP) == "" {
			continue
		}
		_ = s.engine.AuditHostPorts(ctx, h.IP, cameraProbePorts)
		scanned++
	}
	updated := s.engine.Snapshot().SpyCam
	return map[string]any{
		"include_lan":     true,
		"scanned_hosts":   scanned,
		"safe":            updated.Safe,
		"verdict":         updated.Verdict,
		"candidate_count": len(updated.Candidates),
		"candidates":      updated.Candidates,
	}, nil
}

func (s *Server) toolHeatmapSample(ctx context.Context, raw json.RawMessage) (any, error) {
	var args struct {
		Action  string `json:"action"`
		Room    string `json:"room"`
		X       *int   `json:"x"`
		Y       *int   `json:"y"`
		Confirm bool   `json:"confirm"`
	}
	if err := unmarshalArgs(raw, &args); err != nil {
		return nil, err
	}
	action := cmp.Or(strings.ToLower(strings.TrimSpace(args.Action)), "status")
	switch action {
	case "status":
		return map[string]any{
			"action": "status",
			"survey": s.engine.Snapshot().Heatmap,
		}, nil
	case "record":
		label := formatRoomLabel(args.Room, args.X, args.Y)
		sample := s.engine.RecordRoomSample(ctx, label)
		return map[string]any{
			"action": "record",
			"sample": sample,
			"survey": s.engine.Snapshot().Heatmap,
		}, nil
	case "clear":
		if !args.Confirm {
			return nil, fmt.Errorf("confirm=true is required to clear RoomHeatmap samples")
		}
		s.engine.ResetHeatmap()
		return map[string]any{
			"action":  "clear",
			"cleared": true,
			"survey":  s.engine.Snapshot().Heatmap,
		}, nil
	default:
		return nil, fmt.Errorf("unsupported action %q; expected status|record|clear", args.Action)
	}
}

func formatRoomLabel(room string, x, y *int) string {
	if clean := strings.TrimSpace(room); clean != "" {
		return clean
	}
	if x != nil || y != nil {
		xv, yv := 0, 0
		if x != nil {
			xv = *x
		}
		if y != nil {
			yv = *y
		}
		return fmt.Sprintf("Grid (%d,%d)", xv, yv)
	}
	return ""
}

func (s *Server) toolEnvLearn(ctx context.Context, raw json.RawMessage) (any, error) {
	var args struct {
		Action  string `json:"action"`
		Confirm bool   `json:"confirm"`
	}
	if err := unmarshalArgs(raw, &args); err != nil {
		return nil, err
	}
	action := cmp.Or(strings.ToLower(strings.TrimSpace(args.Action)), "status")
	switch action {
	case "status":
		env := s.engine.Snapshot().KnownEnv
		return map[string]any{
			"action":             "status",
			"trusted_ap_count":   len(env.TrustedAPs),
			"trusted_host_count": len(env.TrustedHosts),
			"known_env":          env,
		}, nil
	case "learn":
		env, err := s.engine.LearnHomeBaseline(ctx)
		if err != nil {
			return nil, err
		}
		return map[string]any{
			"action":             "learn",
			"trusted_ap_count":   len(env.TrustedAPs),
			"trusted_host_count": len(env.TrustedHosts),
			"known_env":          env,
		}, nil
	case "clear":
		if !args.Confirm {
			return nil, fmt.Errorf("confirm=true is required to clear KnownEnv baseline")
		}
		if err := s.engine.ClearBaseline(); err != nil {
			return nil, err
		}
		return map[string]any{
			"action":             "clear",
			"cleared":            true,
			"trusted_ap_count":   0,
			"trusted_host_count": 0,
		}, nil
	default:
		return nil, fmt.Errorf("unsupported action %q; expected status|learn|clear", args.Action)
	}
}
