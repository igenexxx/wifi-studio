package wifiengine

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"wifi-studio/internal/lanprobe"
	"wifi-studio/internal/wifidrv"
)

const (
	roomQualityExcellentRSSI = -55
	roomQualityGoodRSSI      = -65
	roomQualityFairRSSI      = -75
)

// QualityForRSSI classifies a room signal measurement into EXCELLENT, GOOD, FAIR, or WEAK.
func QualityForRSSI(rssi int) string {
	switch {
	case rssi >= roomQualityExcellentRSSI:
		return "EXCELLENT"
	case rssi >= roomQualityGoodRSSI:
		return "GOOD"
	case rssi >= roomQualityFairRSSI:
		return "FAIR"
	default:
		return "WEAK"
	}
}

// BuildHeatmapSurvey computes summary statistics (best room, worst room, avg RSSI) from samples.
func BuildHeatmapSurvey(rooms []RoomSample) HeatmapSurvey {
	if len(rooms) == 0 {
		return HeatmapSurvey{}
	}
	cloned := slices.Clone(rooms)
	best := cloned[0]
	worst := cloned[0]
	var sum float64
	for _, r := range cloned {
		sum += float64(r.RSSI)
		if r.RSSI > best.RSSI {
			best = r
		}
		if r.RSSI < worst.RSSI {
			worst = r
		}
	}
	return HeatmapSurvey{
		Rooms:     cloned,
		WorstRoom: worst.Room,
		BestRoom:  best.Room,
		AvgRSSI:   float32(sum / float64(len(cloned))),
	}
}

// RecordRoomSample captures current link RSSI, bitrate, and gateway ping latency for room.
func (e *Engine) RecordRoomSample(ctx context.Context, room string) RoomSample {
	var link wifidrv.LinkSample
	if e.deps.tr != nil {
		if fresh, err := e.deps.tr.LinkMetrics(ctx); err == nil {
			link = fresh
		}
	}
	e.mu.RLock()
	if link.Timestamp.IsZero() {
		link = e.linkMotion.link
	}
	gwIP := e.rf.adapter.GatewayIP
	roomCount := len(e.heatmap.rooms)
	e.mu.RUnlock()

	label := strings.TrimSpace(room)
	if label == "" {
		label = fmt.Sprintf("Room %d", roomCount+1)
	}
	pingMs := 0.0
	if gwIP != "" {
		pr := e.TCPPing(ctx, gwIP, 80)
		if pr.Reachable {
			pingMs = pr.LatencyMs
		}
	}

	sample := RoomSample{
		Room:      label,
		Timestamp: time.Now().UTC().Format(time.RFC3339),
		SSID:      link.SSID,
		Channel:   link.Channel,
		RSSI:      link.RSSI,
		TxMbps:    link.TxBitrateMbps,
		PingMs:    pingMs,
		Quality:   QualityForRSSI(link.RSSI),
	}
	e.mu.Lock()
	e.heatmap.rooms = append(e.heatmap.rooms, sample)
	e.mu.Unlock()
	return sample
}

// ResetHeatmap clears all recorded room walkthrough points.
func (e *Engine) ResetHeatmap() {
	e.mu.Lock()
	e.heatmap.rooms = nil
	e.mu.Unlock()
}

// RunPublicSafetyCheck audits the connected public/hotel/cafe Wi-Fi network and grades it A..F.
func (e *Engine) RunPublicSafetyCheck(ctx context.Context) PublicSafetyCard {
	e.mu.RLock()
	needScan := len(e.rf.aps) == 0
	e.mu.RUnlock()
	if needScan {
		_, _ = e.ScanNow(ctx, false)
	}

	captive := e.CheckCaptivePortal(ctx)
	dnsRes := e.CheckDNS(ctx, "example.com")

	snap := e.Snapshot()
	connAP, hasConnAP := findConnectedAP(snap.APs, snap.Adapter.ConnectedBSSID, snap.Link.SSID)

	checks := []SafetyCheck{
		checkAPEncryption(connAP, hasConnAP),
		checkPMFAndWPS(connAP, hasConnAP),
		checkEvilTwinSafety(snap.WIDS, connAP, hasConnAP),
		checkCaptivePortalSafety(captive),
		checkARPSafety(snap.WIDS.ARPSpoof),
		checkDNSSafety(dnsRes),
	}

	score := 100
	for _, c := range checks {
		if c.Pass {
			continue
		}
		switch c.Severity {
		case severityCritical:
			score -= 40
		case severityHigh:
			score -= 25
		case severityMedium:
			score -= 12
		default:
			score -= 5
		}
	}
	score = max(0, min(100, score))
	grade, verdict := gradePublicSafety(score)
	return PublicSafetyCard{Grade: grade, Score: score, Verdict: verdict, Checks: checks}
}

func findConnectedAP(aps []APSnapshot, bssid, ssid string) (APSnapshot, bool) {
	norm := wifidrv.NormalizeMAC(bssid)
	if norm != "" {
		for _, ap := range aps {
			if ap.BSSID == norm {
				return ap, true
			}
		}
	}
	if ssid != "" {
		for _, ap := range aps {
			if ap.SSID == ssid {
				return ap, true
			}
		}
	}
	return APSnapshot{}, false
}

func checkAPEncryption(ap APSnapshot, ok bool) SafetyCheck {
	if !ok {
		return SafetyCheck{Name: "AP Encryption", Pass: false, Severity: severityMedium, Detail: "Connected AP not found in current scan"}
	}
	if ap.IE.IsOpen || ap.IE.IsWEP || ap.Grade.Grade == "F" {
		return SafetyCheck{Name: "AP Encryption", Pass: false, Severity: severityCritical, Detail: ap.Grade.PlainSummary}
	}
	if ap.Grade.Grade == "D" {
		return SafetyCheck{Name: "AP Encryption", Pass: false, Severity: severityHigh, Detail: ap.Grade.PlainSummary}
	}
	return SafetyCheck{Name: "AP Encryption", Pass: true, Severity: "INFO", Detail: fmt.Sprintf("Grade %s (%s)", ap.Grade.Grade, ap.IE.SecurityLabel)}
}

func checkPMFAndWPS(ap APSnapshot, ok bool) SafetyCheck {
	if !ok {
		return SafetyCheck{Name: "PMF & WPS", Pass: false, Severity: severityLow, Detail: "Unable to verify PMF/WPS flags"}
	}
	if ap.IE.WPSPresent && !ap.IE.WPSLocked {
		return SafetyCheck{Name: "PMF & WPS", Pass: false, Severity: severityMedium, Detail: "Unlocked WPS PIN advertised on connected AP"}
	}
	if !ap.IE.PMFCapable && !ap.IE.PMFRequired {
		return SafetyCheck{Name: "PMF & WPS", Pass: false, Severity: severityMedium, Detail: "PMF (802.11w) not advertised — susceptible to deauth frames"}
	}
	return SafetyCheck{Name: "PMF & WPS", Pass: true, Severity: "INFO", Detail: "PMF (802.11w) active and WPS is safe"}
}

func checkEvilTwinSafety(wids WIDSReport, ap APSnapshot, ok bool) SafetyCheck {
	if (ok && ap.EvilTwinSuspect) || wids.EvilTwinCount > 0 {
		return SafetyCheck{Name: "Evil Twin WIDS", Pass: false, Severity: severityCritical, Detail: fmt.Sprintf("%d Evil Twin suspect(s) detected on air", max(1, wids.EvilTwinCount))}
	}
	return SafetyCheck{Name: "Evil Twin WIDS", Pass: true, Severity: "INFO", Detail: "No rogue SSID clones or Karma bursts detected"}
}

func checkCaptivePortalSafety(res lanprobe.HTTPProbeResult) SafetyCheck {
	if res.CaptivePortal {
		return SafetyCheck{Name: "Captive Portal", Pass: false, Severity: severityMedium, Detail: fmt.Sprintf("Captive portal interception detected (HTTP %d)", res.StatusCode)}
	}
	if res.Error != "" {
		return SafetyCheck{Name: "Captive Portal", Pass: false, Severity: severityLow, Detail: "Connectivity probe failed: " + res.Error}
	}
	return SafetyCheck{Name: "Captive Portal", Pass: true, Severity: "INFO", Detail: "Direct internet connectivity (HTTP 204 clean)"}
}

func checkARPSafety(arp lanprobe.ARPSpoofAlert) SafetyCheck {
	if arp.Suspected {
		return SafetyCheck{Name: "ARP Gateway", Pass: false, Severity: severityCritical, Detail: arp.Detail}
	}
	return SafetyCheck{Name: "ARP Gateway", Pass: true, Severity: "INFO", Detail: "Gateway ARP binding looks consistent"}
}

func checkDNSSafety(res lanprobe.DNSCheckResult) SafetyCheck {
	if res.HijackSuspect {
		return SafetyCheck{Name: "DNS Integrity", Pass: false, Severity: severityHigh, Detail: "Local DNS diverges from direct public resolver"}
	}
	if res.Error != "" {
		return SafetyCheck{Name: "DNS Integrity", Pass: false, Severity: severityLow, Detail: "DNS check unavailable: " + res.Error}
	}
	return SafetyCheck{Name: "DNS Integrity", Pass: true, Severity: "INFO", Detail: "System DNS matches direct public resolver"}
}

func gradePublicSafety(score int) (string, string) {
	switch {
	case score >= 90:
		return "A", "Safe network — strong encryption and clean checks"
	case score >= 75:
		return "B", "Generally safe — minor hardening recommendations"
	case score >= 60:
		return "C", "Use caution — enable VPN for sensitive traffic"
	case score >= 40:
		return "D", "Risky public Wi-Fi — VPN strongly advised"
	default:
		return "F", "Unsafe network — avoid login or banking traffic"
	}
}
