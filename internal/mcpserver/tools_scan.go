package mcpserver

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"wifi-studio/internal/ieparse"
	"wifi-studio/internal/wifidrv"
	"wifi-studio/internal/wifiengine"
)

func (s *Server) registerScanTools() {
	s.handlers["wifi_status"] = s.toolStatus
	s.handlers["wifi_scan_snapshot"] = s.toolScanSnapshot
	s.handlers["wifi_ap_inspect"] = s.toolAPInspect
	s.handlers["wifi_ap_actions"] = s.toolAPActions
	s.handlers["wifi_channel_audit"] = s.toolChannelAudit
	s.handlers["wifi_foxhunt_sample"] = s.toolFoxhuntSample
}

func (s *Server) toolStatus(ctx context.Context, _ json.RawMessage) (any, error) {
	snap := s.engine.Snapshot()
	if snap.Adapter.Name == "" {
		if info, err := s.engine.AdapterInfo(ctx); err == nil {
			snap.Adapter = info
		}
	}
	return map[string]any{
		"adapter":        snap.Adapter,
		"link":           snap.Link,
		"models":         s.engine.ModelsInfo(),
		"settings":       s.engine.Settings(),
		"verdict":        snap.Verdict,
		"sim_mode":       snap.Adapter.IsSim,
		"sim_scene":      snap.SimScene.String(),
		"ap_count":       len(snap.APs),
		"lan_host_count": len(snap.Hosts),
		"last_scan_at":   snap.LastScanAt,
	}, nil
}

func (s *Server) toolScanSnapshot(ctx context.Context, raw json.RawMessage) (any, error) {
	var args struct {
		Active bool   `json:"active"`
		Filter string `json:"filter"`
		Sort   string `json:"sort"`
	}
	if err := unmarshalArgs(raw, &args); err != nil {
		return nil, err
	}

	filter := cmp.Or(strings.ToLower(strings.TrimSpace(args.Filter)), "all")
	if !isValidScanFilter(filter) {
		return nil, fmt.Errorf("unsupported filter %q; expected all|open|wps|new|threat|near", args.Filter)
	}
	sortBy := cmp.Or(strings.ToLower(strings.TrimSpace(args.Sort)), "rssi")
	if !isValidScanSort(sortBy) {
		return nil, fmt.Errorf("unsupported sort %q; expected rssi|channel|grade", args.Sort)
	}

	if args.Active {
		if _, err := s.engine.ScanNow(ctx, true); err != nil {
			return nil, err
		}
	}
	snap, err := s.ensureScan(ctx)
	if err != nil {
		return nil, err
	}

	out := filterAPSnapshots(snap.APs, filter)
	sortAPSnapshots(out, sortBy)
	return map[string]any{
		"count":         len(out),
		"total_visible": len(snap.APs),
		"filter":        filter,
		"sort":          sortBy,
		"aps":           out,
		"channels":      snap.Channels,
	}, nil
}

func isValidScanFilter(f string) bool {
	switch f {
	case "all", "open", "wps", "new", "threat", "near":
		return true
	default:
		return false
	}
}

func isValidScanSort(sortBy string) bool {
	return sortBy == "rssi" || sortBy == "channel" || sortBy == "grade"
}

func filterAPSnapshots(aps []wifiengine.APSnapshot, filter string) []wifiengine.APSnapshot {
	out := make([]wifiengine.APSnapshot, 0, len(aps))
	for _, ap := range aps {
		if matchesScanFilter(ap, filter) {
			out = append(out, ap)
		}
	}
	return out
}

func matchesScanFilter(ap wifiengine.APSnapshot, filter string) bool {
	switch filter {
	case "open":
		return ap.IE.IsOpen || ap.IE.IsWEP
	case "wps":
		return ap.IE.WPSPresent
	case "new":
		return ap.IsNew
	case "threat":
		return ap.EvilTwinSuspect || ap.Threat.IsAnomaly || ap.Grade.Grade == "F"
	case "near":
		return ap.ProximityZone == wifiengine.ZoneTouch || ap.ProximityZone == wifiengine.ZoneNear
	default:
		return true
	}
}

func sortAPSnapshots(aps []wifiengine.APSnapshot, sortBy string) {
	slices.SortFunc(aps, func(a, b wifiengine.APSnapshot) int {
		switch sortBy {
		case "channel":
			if c := cmp.Compare(a.Channel, b.Channel); c != 0 {
				return c
			}
			if c := cmp.Compare(b.RSSI, a.RSSI); c != 0 {
				return c
			}
			return cmp.Compare(a.BSSID, b.BSSID)
		case "grade":
			if c := cmp.Compare(a.Grade.Score, b.Grade.Score); c != 0 {
				return c
			}
			if c := cmp.Compare(b.RSSI, a.RSSI); c != 0 {
				return c
			}
			return cmp.Compare(a.BSSID, b.BSSID)
		default:
			if c := cmp.Compare(b.RSSI, a.RSSI); c != 0 {
				return c
			}
			return cmp.Compare(a.BSSID, b.BSSID)
		}
	})
}

func (s *Server) toolAPInspect(ctx context.Context, raw json.RawMessage) (any, error) {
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
	return buildAPInspectResponse(ap), nil
}

func buildAPInspectResponse(ap wifiengine.APSnapshot) map[string]any {
	tagCount := min(int(ap.IE.IECount), ieparse.MaxRawIETags)
	rawTags := make([]ieparse.RawIETag, tagCount)
	copy(rawTags, ap.IE.RawTags[:tagCount])

	ouiCount := min(int(ap.IE.VendorOUICount), len(ap.IE.VendorOUIs))
	vendorOUIs := make([]string, ouiCount)
	for i := range ouiCount {
		o := ap.IE.VendorOUIs[i]
		vendorOUIs[i] = fmt.Sprintf("%02X:%02X:%02X", o[0], o[1], o[2])
	}

	return map[string]any{
		"bssid":              ap.BSSID,
		"ssid":               ap.SSID,
		"vendor":             ap.Vendor,
		"channel":            ap.Channel,
		"freq_mhz":           ap.FreqMHz,
		"rssi":               ap.RSSI,
		"ie":                 ap.IE,
		"raw_ie_tags":        rawTags,
		"ie_fingerprint_hex": ap.IE.FingerprintHex,
		"vendor_ouis":        vendorOUIs,
		"rsn_pmf_wps": map[string]any{
			"security_label": ap.IE.SecurityLabel,
			"is_open":        ap.IE.IsOpen,
			"is_wep":         ap.IE.IsWEP,
			"is_wpa1":        ap.IE.IsWPA1,
			"is_wpa2":        ap.IE.IsWPA2,
			"is_wpa3":        ap.IE.IsWPA3,
			"is_enterprise":  ap.IE.IsEnterprise,
			"pmf_capable":    ap.IE.PMFCapable,
			"pmf_required":   ap.IE.PMFRequired,
			"has_ccmp":       ap.IE.HasCCMP,
			"has_tkip":       ap.IE.HasTKIP,
			"wps_present":    ap.IE.WPSPresent,
			"wps_configured": ap.IE.WPSConfigured,
			"wps_locked":     ap.IE.WPSLocked,
			"wps_vendor":     ap.IE.WPSVendor,
			"wps_model":      ap.IE.WPSModel,
		},
		"bss_load": map[string]any{
			"has_bss_load":     ap.IE.HasBSSLoad,
			"station_count":    ap.IE.StationCount,
			"channel_util_pct": ap.IE.ChannelUtilPct,
		},
		"ap_class":          ap.APClass,
		"threat":            ap.Threat,
		"grade":             ap.Grade,
		"evil_twin_suspect": ap.EvilTwinSuspect,
		"evil_twin_reason":  ap.EvilTwinReason,
	}
}

func (s *Server) toolAPActions(ctx context.Context, raw json.RawMessage) (any, error) {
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
	actions := wifiengine.RecommendAPActions(ap, snap.Adapter.ConnectedBSSID)
	return map[string]any{
		"bssid":          ap.BSSID,
		"ssid":           ap.SSID,
		"human_label":    ap.HumanLabel,
		"proximity_zone": ap.ProximityZone,
		"grade":          ap.Grade.Grade,
		"actions":        actions,
	}, nil
}

func (s *Server) toolChannelAudit(ctx context.Context, _ json.RawMessage) (any, error) {
	snap, err := s.ensureScan(ctx)
	if err != nil {
		return nil, err
	}
	return snap.Channels, nil
}

func (s *Server) toolFoxhuntSample(ctx context.Context, raw json.RawMessage) (any, error) {
	var args struct {
		BSSID string `json:"bssid"`
	}
	if err := unmarshalArgs(raw, &args); err != nil {
		return nil, err
	}
	snap, err := s.ensureScan(ctx)
	if err != nil {
		return nil, err
	}
	norm := wifidrv.NormalizeMAC(args.BSSID)
	if norm != "" {
		if _, ok := findAPByBSSID(snap, norm); !ok {
			return nil, fmt.Errorf("access point %s not found in current scan", norm)
		}
		if !snap.Foxhunt.Active || snap.Foxhunt.TargetBSSID != norm {
			s.engine.StartFoxhunt(norm)
		}
		_, _ = s.engine.ScanNow(ctx, false)
	} else if snap.Foxhunt.Active {
		_, _ = s.engine.ScanNow(ctx, false)
	}
	return s.engine.Snapshot().Foxhunt, nil
}
