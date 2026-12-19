package mcpserver

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"math"
	"slices"
	"strings"

	"wifi-studio/internal/wifidrv"
	"wifi-studio/internal/wifiengine"
	"wifi-studio/internal/wifiml"
)

const (
	defaultWIDSAlertLimit = 25
	maxWIDSAlertLimit     = 200
	defaultMotionLogLimit = 20
)

func (s *Server) registerSecurityTools() {
	s.handlers["wifi_security_audit"] = s.toolSecurityAudit
	s.handlers["wifi_wids_status"] = s.toolWIDSStatus
	s.handlers["wifi_threat_scan"] = s.toolThreatScan
	s.handlers["wifi_ap_classify"] = s.toolAPClassify
	s.handlers["wifi_motion_assess"] = s.toolMotionAssess
}

func (s *Server) toolSecurityAudit(ctx context.Context, raw json.RawMessage) (any, error) {
	var args struct {
		BSSID string `json:"bssid"`
	}
	if err := unmarshalArgs(raw, &args); err != nil {
		return nil, err
	}
	if strings.TrimSpace(args.BSSID) == "" {
		return nil, fmt.Errorf("bssid is required")
	}
	snap, err := s.ensureScan(ctx)
	if err != nil {
		return nil, err
	}
	ap, ok := findAPByBSSID(snap, args.BSSID)
	if !ok {
		return nil, fmt.Errorf("access point %s not found in current scan", wifidrv.NormalizeMAC(args.BSSID))
	}
	return map[string]any{
		"bssid":              ap.BSSID,
		"ssid":               ap.SSID,
		"vendor":             ap.Vendor,
		"security_label":     ap.IE.SecurityLabel,
		"grade":              ap.Grade.Grade,
		"score":              ap.Grade.Score,
		"plain_summary":      ap.Grade.PlainSummary,
		"findings":           ap.Grade.Findings,
		"remediation":        buildSecurityRemediation(ap),
		"evil_twin_suspect":  ap.EvilTwinSuspect,
		"evil_twin_reason":   ap.EvilTwinReason,
		"ie_fingerprint_hex": ap.IE.FingerprintHex,
	}, nil
}

func buildSecurityRemediation(ap wifiengine.APSnapshot) []string {
	var advice []string
	if ap.EvilTwinSuspect {
		advice = append(advice, "Do not connect; verify physical AP BSSID and structural IE fingerprint against KnownEnv baseline.")
	}
	if ap.IE.IsOpen || ap.IE.IsWEP {
		advice = append(advice, "Replace Open/WEP mode immediately with WPA3-SAE or WPA2-AES (CCMP).")
	}
	if ap.IE.IsWPA1 || ap.IE.HasTKIP {
		advice = append(advice, "Disable legacy WPA1 and TKIP ciphers; enforce AES-CCMP only.")
	}
	if ap.IE.WPSPresent && !ap.IE.WPSLocked {
		advice = append(advice, "Disable WPS PIN or enable AP Setup Lock in router administration settings.")
	}
	if !ap.IE.IsOpen && !ap.IE.IsWEP && !ap.IE.PMFCapable && !ap.IE.PMFRequired {
		advice = append(advice, "Enable Protected Management Frames (802.11w PMF) to mitigate deauthentication attacks.")
	}
	if len(advice) == 0 {
		advice = append(advice, "No critical misconfigurations detected; keep router firmware updated.")
	}
	return advice
}

func (s *Server) toolWIDSStatus(ctx context.Context, raw json.RawMessage) (any, error) {
	var args struct {
		Limit int `json:"limit"`
	}
	if err := unmarshalArgs(raw, &args); err != nil {
		return nil, err
	}
	limit := args.Limit
	if limit <= 0 {
		limit = defaultWIDSAlertLimit
	}
	limit = min(limit, maxWIDSAlertLimit)

	snap, err := s.ensureScan(ctx)
	if err != nil {
		return nil, err
	}
	recent := s.engine.ListAlerts(limit)
	return map[string]any{
		"status":              snap.WIDS.Status,
		"wids":                snap.WIDS,
		"recent_events_count": len(recent),
		"recent_events":       recent,
	}, nil
}

type threatSuspect struct {
	BSSID           string  `json:"bssid"`
	SSID            string  `json:"ssid,omitempty"`
	HumanLabel      string  `json:"human_label"`
	Channel         int     `json:"channel"`
	RSSI            int     `json:"rssi"`
	AnomalyZ        float32 `json:"anomaly_z"`
	MSE             float32 `json:"mse"`
	IsAnomaly       bool    `json:"is_anomaly"`
	FaultIdx        int     `json:"fault_idx"`
	FaultReason     string  `json:"fault_reason"`
	EvilTwinSuspect bool    `json:"evil_twin_suspect,omitzero"`
}

func (s *Server) toolThreatScan(ctx context.Context, raw json.RawMessage) (any, error) {
	var args struct {
		MinZ float64 `json:"min_z"`
	}
	if err := unmarshalArgs(raw, &args); err != nil {
		return nil, err
	}
	minZ := args.MinZ
	if minZ <= 0 {
		minZ = float64(wifiml.ThreatAnomalyZThreshold)
	}
	snap, err := s.ensureScan(ctx)
	if err != nil {
		return nil, err
	}
	suspects := make([]threatSuspect, 0)
	benignCount := 0
	for _, ap := range snap.APs {
		if ap.Threat.Valid && float64(ap.Threat.AnomalyZ) >= minZ {
			suspects = append(suspects, threatSuspect{
				BSSID:           ap.BSSID,
				SSID:            ap.SSID,
				HumanLabel:      ap.HumanLabel,
				Channel:         ap.Channel,
				RSSI:            ap.RSSI,
				AnomalyZ:        ap.Threat.AnomalyZ,
				MSE:             ap.Threat.MSE,
				IsAnomaly:       ap.Threat.IsAnomaly,
				FaultIdx:        ap.Threat.FaultIdx,
				FaultReason:     ap.Threat.FaultReason,
				EvilTwinSuspect: ap.EvilTwinSuspect,
			})
		} else {
			benignCount++
		}
	}
	slices.SortFunc(suspects, func(a, b threatSuspect) int {
		if c := cmp.Compare(b.AnomalyZ, a.AnomalyZ); c != 0 {
			return c
		}
		return cmp.Compare(a.BSSID, b.BSSID)
	})
	return map[string]any{
		"min_z":         minZ,
		"suspect_count": len(suspects),
		"benign_count":  benignCount,
		"total_scanned": len(snap.APs),
		"suspects":      suspects,
	}, nil
}

type classProb struct {
	ClassIdx    int     `json:"class_idx"`
	Label       string  `json:"label"`
	Probability float32 `json:"probability"`
}

func (s *Server) toolAPClassify(ctx context.Context, raw json.RawMessage) (any, error) {
	var args struct {
		BSSID string `json:"bssid"`
	}
	if err := unmarshalArgs(raw, &args); err != nil {
		return nil, err
	}
	if strings.TrimSpace(args.BSSID) == "" {
		return nil, fmt.Errorf("bssid is required")
	}
	snap, err := s.ensureScan(ctx)
	if err != nil {
		return nil, err
	}
	ap, ok := findAPByBSSID(snap, args.BSSID)
	if !ok {
		return nil, fmt.Errorf("access point %s not found in current scan", wifidrv.NormalizeMAC(args.BSSID))
	}

	labels := s.apClassLabels()
	top3 := computeTop3ClassProbs(ap.APClass, labels)
	embedding := make([]float32, wifiml.APEmbedDim)
	copy(embedding, ap.APClass.Embedding[:])

	return map[string]any{
		"bssid":      ap.BSSID,
		"ssid":       ap.SSID,
		"valid":      ap.APClass.Valid,
		"class_idx":  ap.APClass.ClassIdx,
		"archetype":  ap.APClass.Label,
		"confidence": ap.APClass.Confidence,
		"top3":       top3,
		"embedding":  embedding,
	}, nil
}

func (s *Server) apClassLabels() []string {
	for _, m := range s.engine.ModelsInfo() {
		if m.Domain == wifiml.DomainWiFiAPNet && len(m.Classes) == wifiml.APNumClasses {
			return m.Classes
		}
	}
	return nil
}

func computeTop3ClassProbs(res wifiml.APResult, labels []string) []classProb {
	if !hasNonZeroLogits(res.Logits) {
		if res.Label == "" {
			return nil
		}
		return []classProb{{ClassIdx: res.ClassIdx, Label: res.Label, Probability: res.Confidence}}
	}
	maxL := res.Logits[0]
	for _, v := range res.Logits[1:] {
		if v > maxL {
			maxL = v
		}
	}
	var exps [wifiml.APNumClasses]float64
	var sum float64
	for i, v := range res.Logits {
		exps[i] = math.Exp(float64(v - maxL))
		sum += exps[i]
	}
	all := make([]classProb, wifiml.APNumClasses)
	for i := range wifiml.APNumClasses {
		lbl := fmt.Sprintf("Class_%d", i)
		if i < len(labels) {
			lbl = labels[i]
		} else if i == res.ClassIdx && res.Label != "" {
			lbl = res.Label
		}
		prob := float32(0)
		if sum > 0 {
			prob = float32(exps[i] / sum)
		}
		all[i] = classProb{ClassIdx: i, Label: lbl, Probability: prob}
	}
	slices.SortFunc(all, func(a, b classProb) int {
		if c := cmp.Compare(b.Probability, a.Probability); c != 0 {
			return c
		}
		return cmp.Compare(a.ClassIdx, b.ClassIdx)
	})
	return all[:min(3, len(all))]
}

func hasNonZeroLogits(logits [wifiml.APNumClasses]float32) bool {
	for _, v := range logits {
		if v != 0 {
			return true
		}
	}
	return false
}

func (s *Server) toolMotionAssess(_ context.Context, raw json.RawMessage) (any, error) {
	var args struct {
		Action string `json:"action"`
	}
	if err := unmarshalArgs(raw, &args); err != nil {
		return nil, err
	}
	action := cmp.Or(strings.ToLower(strings.TrimSpace(args.Action)), "status")
	switch action {
	case "status":
	case "arm":
		s.engine.SetMotionArmed(true)
	case "disarm":
		s.engine.SetMotionArmed(false)
	case "calibrate":
		s.engine.CalibrateMotion()
	default:
		return nil, fmt.Errorf("unsupported action %q; expected status|arm|disarm|calibrate", args.Action)
	}
	snap := s.engine.Snapshot()
	events := s.engine.ListMotionEvents(defaultMotionLogLimit)
	return map[string]any{
		"action":         action,
		"armed":          snap.Motion.Armed,
		"calibrated":     snap.Motion.Calibrated,
		"base_mean_rssi": snap.Motion.BaseMeanRSSI,
		"state":          snap.Motion.State,
		"confidence":     snap.Motion.Confidence,
		"motion_score":   snap.Motion.MotionScore,
		"peak_delta_db":  snap.Motion.PeakDeltaDB,
		"variance":       snap.Motion.Variance,
		"history":        snap.Motion.History,
		"events":         events,
	}, nil
}
