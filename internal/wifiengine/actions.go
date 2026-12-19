package wifiengine

import (
	"fmt"
	"math"
	"strings"

	"wifi-studio/internal/wifidrv"
)

const (
	proxTouchRSSI    = -45
	proxNearRSSI     = -60
	proxRoomRSSI     = -75
	pathLossRef1mDBm = -45.0
	pathLossExpN     = 2.7
	minDistMeters    = 0.1
	maxDistMeters    = 100.0
)

// APAction describes one context-aware action in the Smart Action Sheet for a selected AP.
type APAction struct {
	ID          string `json:"id"`
	Label       string `json:"label"`
	Description string `json:"description"`
	RequiresAck bool   `json:"requires_ack,omitzero"`
}

// ClassifyProximity maps RSSI in dBm to a coarse proximity zone and log-distance estimate in meters.
func ClassifyProximity(rssi int) (zone string, distM float32) {
	dist := math.Pow(10.0, (pathLossRef1mDBm-float64(rssi))/(10.0*pathLossExpN))
	dist = max(minDistMeters, min(maxDistMeters, dist))
	switch {
	case rssi >= proxTouchRSSI:
		return ZoneTouch, float32(dist)
	case rssi >= proxNearRSSI:
		return ZoneNear, float32(dist)
	case rssi >= proxRoomRSSI:
		return ZoneRoom, float32(dist)
	default:
		return ZoneFar, float32(dist)
	}
}

// HumanizeAP formats a compact plain-English AP label tailored for the 320x170 CardputerZero LCD.
func HumanizeAP(ap APSnapshot) string {
	name := ap.SSID
	if name == "" {
		name = "<Hidden>"
	}
	name = truncateLabel(name, 15)
	if ap.EvilTwinSuspect {
		return "ROGUE " + name
	}
	tag := compactAPTag(ap)
	if tag == "" {
		return name
	}
	return fmt.Sprintf("%s (%s)", name, truncateLabel(tag, 10))
}

func compactAPTag(ap APSnapshot) string {
	if ap.Vendor != "" && ap.Vendor != "Unknown" && ap.Vendor != "Randomized/Local" {
		return ap.Vendor
	}
	if ap.APClass.Valid && ap.APClass.Label != "" && ap.APClass.Label != "Unknown_AP" {
		return strings.ReplaceAll(ap.APClass.Label, "_", " ")
	}
	if ap.IE.SecurityLabel != "" {
		return ap.IE.SecurityLabel
	}
	return ""
}

func truncateLabel(s string, maxLen int) string {
	if len(s) <= maxLen || maxLen < 4 {
		return s
	}
	return s[:maxLen-1] + "~"
}

// RecommendAPActions returns a ranked context-aware action list for a selected AP.
func RecommendAPActions(ap APSnapshot, connectedBSSID string) []APAction {
	actions := make([]APAction, 0, 6)
	if ap.EvilTwinSuspect || ap.Threat.IsAnomaly {
		desc := "Inspect WIDS alert and rogue beacon anomaly details"
		if ap.EvilTwinReason != "" {
			desc = ap.EvilTwinReason
		}
		actions = append(actions, APAction{
			ID:          "wids_inspect",
			Label:       "Inspect WIDS",
			Description: desc,
		})
	}

	isConnected := connectedBSSID != "" && wifidrv.NormalizeMAC(ap.BSSID) == wifidrv.NormalizeMAC(connectedBSSID)
	auditDesc := fmt.Sprintf("Grade %s (%d/100): inspect encryption, PMF, and WPS findings", ap.Grade.Grade, ap.Grade.Score)
	if isConnected {
		auditDesc = "Connected AP — " + auditDesc
	}
	trustLabel := "Trust AP"
	if ap.Trusted {
		trustLabel = "Update Trust"
	}

	actions = append(actions,
		APAction{
			ID:          "foxhunt",
			Label:       "Foxhunt AP",
			Description: "Track live 1D Kalman RSSI trend to physically locate transmitter",
		},
		APAction{
			ID:          "ie_forensics",
			Label:       "IE Forensics",
			Description: "Dissect 802.11 Beacon IEs, RSN ciphers, BSS Load, and SHA-256 fingerprint",
		},
		APAction{
			ID:          "security_audit",
			Label:       "Security Audit",
			Description: auditDesc,
		},
		APAction{
			ID:          "trust_ap",
			Label:       trustLabel,
			Description: "Save BSSID and structural IE fingerprint into KnownEnv baseline",
		},
		APAction{
			ID:          "export_pcap",
			Label:       "Export PCAP",
			Description: "Write Radiotap 802.11 Beacon frame to sandboxed Wireshark .pcap file",
		},
	)
	return actions
}

// ComputeHomeVerdict synthesizes APs, channel congestion, WIDS alerts, LAN hosts, and link health.
func ComputeHomeVerdict(
	aps []APSnapshot,
	channels ChannelPlan,
	wids WIDSReport,
	hosts []wifidrv.LANHost,
	link wifidrv.LinkSample,
) HomeVerdict {
	verdict := HomeVerdict{
		Level:       VerdictOK,
		ChannelText: channels.Summary,
		APCount:     len(aps),
		ThreatCount: len(wids.Alerts),
		LANCount:    len(hosts),
	}

	switch {
	case wids.Status == WIDSStatusAlert:
		verdict.Level = VerdictAlert
		verdict.Headline = alertHeadline(wids)
		verdict.Subline = firstAlertDetail(wids)
	case wids.Status == WIDSStatusWarn:
		verdict.Level = VerdictWarn
		verdict.Headline = warnHeadline(wids)
		verdict.Subline = firstAlertDetail(wids)
	case channels.CurrentChannel > 0 && channels.CurrentScore < 45:
		verdict.Level = VerdictWarn
		verdict.Headline = fmt.Sprintf("Channel %d heavily congested", channels.CurrentChannel)
		verdict.Subline = channels.Summary
	case link.Connected && (link.RSSI < -75 || link.RetryRate > 0.20):
		verdict.Level = VerdictWarn
		verdict.Headline = "Weak or noisy Wi-Fi link"
		verdict.Subline = fmt.Sprintf("RSSI %d dBm, retries %.0f%% on Ch %d", link.RSSI, link.RetryRate*100, link.Channel)
	default:
		verdict.Headline = "Wi-Fi environment looks healthy"
		if link.Connected && link.SSID != "" {
			verdict.Subline = fmt.Sprintf("%s %d dBm | %d APs | %d LAN", link.SSID, link.RSSI, len(aps), len(hosts))
		} else {
			verdict.Subline = fmt.Sprintf("%d APs visible | %d LAN hosts | 0 threats", len(aps), len(hosts))
		}
	}
	return verdict
}

func alertHeadline(wids WIDSReport) string {
	switch {
	case wids.EvilTwinCount > 0:
		return fmt.Sprintf("Evil Twin alert (%d suspect)", wids.EvilTwinCount)
	case wids.ARPSpoof.Suspected:
		return "Gateway ARP spoof suspected"
	case wids.DNSHijack:
		return "DNS hijack suspected"
	default:
		return fmt.Sprintf("High-severity WIDS alert (%d)", len(wids.Alerts))
	}
}

func warnHeadline(wids WIDSReport) string {
	switch {
	case wids.WPSOpenCount > 0:
		return fmt.Sprintf("%d AP(s) with unlocked WPS", wids.WPSOpenCount)
	case wids.OpenAPCount > 0:
		return fmt.Sprintf("%d unencrypted/WEP AP(s) nearby", wids.OpenAPCount)
	default:
		return fmt.Sprintf("%d Wi-Fi warning(s) active", len(wids.Alerts))
	}
}

func firstAlertDetail(wids WIDSReport) string {
	if len(wids.Alerts) > 0 {
		return wids.Alerts[0].Detail
	}
	return "Review WIDS tab for details"
}
