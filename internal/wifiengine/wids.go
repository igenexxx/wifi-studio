package wifiengine

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"time"

	"wifi-studio/internal/ieparse"
	"wifi-studio/internal/lanprobe"
	"wifi-studio/internal/wifidrv"
	"wifi-studio/internal/wifiml"
	"wifi-studio/internal/wifistore"
)

const (
	severityCritical = "CRITICAL"
	severityHigh     = "HIGH"
	severityMedium   = "MEDIUM"
	severityLow      = "LOW"

	karmaMinSSIDCount  = 4
	karmaMaxMinimalIEs = 6
	macPrefixChars     = 8 // "AA:BB:CC"
)

// AnalyzeWIDS evaluates live APs, KnownEnv baseline, ARP table, and DNS status for threats.
// It returns the structured WIDSReport and a map of suspected Evil-Twin BSSID -> plain-English reason.
func AnalyzeWIDS(
	aps []APSnapshot,
	known wifistore.KnownEnv,
	adapter wifidrv.AdapterInfo,
	arpEntries []lanprobe.ARPEntry,
	dnsHijack bool,
) (WIDSReport, map[string]string) {
	now := time.Now().UTC().Format(time.RFC3339)
	evilReasons := map[string]string{}
	report := WIDSReport{DNSHijack: dnsHijack}

	checkTrustedEvilTwins(aps, known, evilReasons)
	checkLiveDuplicateEvilTwins(aps, evilReasons)
	report.Alerts = append(report.Alerts, checkKarmaBursts(aps, now, evilReasons)...)

	for _, ap := range aps {
		evaluateAPAlerts(ap, now, evilReasons, &report)
	}

	gwIP := cmp.Or(known.GatewayIP, adapter.GatewayIP)
	gwMAC := cmp.Or(known.GatewayMAC, adapter.GatewayMAC)
	report.ARPSpoof = lanprobe.DetectARPSpoof(gwIP, gwMAC, arpEntries)
	if report.ARPSpoof.Suspected {
		report.Alerts = append(report.Alerts, WIDSAlert{
			Timestamp: now, Kind: "ARP_SPOOF", Severity: severityCritical,
			BSSID: report.ARPSpoof.ObservedMAC, Detail: report.ARPSpoof.Detail,
		})
	}
	if dnsHijack {
		report.Alerts = append(report.Alerts, WIDSAlert{
			Timestamp: now, Kind: "DNS_HIJACK", Severity: severityHigh,
			Detail: "System DNS diverged from direct public resolver (possible DNS hijack)",
		})
	}

	sortWIDSAlerts(report.Alerts)
	report.Status = computeWIDSStatus(report)
	return report, evilReasons
}

func evaluateAPAlerts(ap APSnapshot, now string, evilReasons map[string]string, report *WIDSReport) {
	reason, isEvil := evilReasons[ap.BSSID]
	if isEvil {
		report.EvilTwinCount++
		if !strings.HasPrefix(reason, "Karma/Pineapple") {
			report.Alerts = append(report.Alerts, WIDSAlert{
				Timestamp: now, Kind: "EVIL_TWIN", Severity: severityCritical,
				SSID: ap.SSID, BSSID: ap.BSSID, Detail: reason, RSSI: ap.RSSI,
			})
		}
	}
	if ap.Threat.Valid && ap.Threat.AnomalyZ >= wifiml.ThreatAnomalyZThreshold {
		fault := cmp.Or(ap.Threat.FaultReason, "Anomalous AP beacon profile")
		report.Alerts = append(report.Alerts, WIDSAlert{
			Timestamp: now, Kind: "ML_ANOMALY", Severity: severityHigh,
			SSID: ap.SSID, BSSID: ap.BSSID, RSSI: ap.RSSI,
			Detail: fmt.Sprintf("WiFiThreatAE Z=%.1f: %s", ap.Threat.AnomalyZ, fault),
		})
	}
	if ap.IE.WPSPresent && !ap.IE.WPSLocked {
		report.WPSOpenCount++
		report.Alerts = append(report.Alerts, WIDSAlert{
			Timestamp: now, Kind: "WPS_OPEN", Severity: severityMedium,
			SSID: ap.SSID, BSSID: ap.BSSID, RSSI: ap.RSSI,
			Detail: fmt.Sprintf("Unlocked WPS PIN active on %s", displayAPName(ap)),
		})
	}
	if ap.IE.IsOpen || ap.IE.IsWEP {
		report.OpenAPCount++
		if !isEvil {
			sev := severityLow
			detail := fmt.Sprintf("Unencrypted open Wi-Fi %s", displayAPName(ap))
			if ap.IE.IsWEP {
				sev = severityMedium
				detail = fmt.Sprintf("Broken WEP encryption on %s", displayAPName(ap))
			}
			report.Alerts = append(report.Alerts, WIDSAlert{
				Timestamp: now, Kind: "OPEN_AP", Severity: sev,
				SSID: ap.SSID, BSSID: ap.BSSID, Detail: detail, RSSI: ap.RSSI,
			})
		}
	}
}

func checkTrustedEvilTwins(aps []APSnapshot, known wifistore.KnownEnv, evilReasons map[string]string) {
	if len(known.TrustedAPs) == 0 {
		return
	}
	byBSSID := make(map[string]wifistore.TrustedAP, len(known.TrustedAPs))
	bySSID := make(map[string][]wifistore.TrustedAP)
	for _, t := range known.TrustedAPs {
		norm := wifidrv.NormalizeMAC(t.BSSID)
		byBSSID[norm] = t
		if t.SSID != "" {
			bySSID[t.SSID] = append(bySSID[t.SSID], t)
		}
	}
	for _, ap := range aps {
		if t, ok := byBSSID[ap.BSSID]; ok {
			if reason := checkSingleTrustedMatch(ap, t); reason != "" {
				evilReasons[ap.BSSID] = reason
				continue
			}
		}
		if ap.SSID == "" || len(bySSID[ap.SSID]) == 0 {
			continue
		}
		if reason := checkTrustedSSIDClone(ap, bySSID[ap.SSID]); reason != "" {
			evilReasons[ap.BSSID] = reason
		}
	}
}

func checkSingleTrustedMatch(ap APSnapshot, t wifistore.TrustedAP) string {
	if isSecurityDowngrade(t.Security, ap.IE) {
		return fmt.Sprintf("Security downgraded on trusted AP %q (%s -> %s)", ap.SSID, t.Security, ap.IE.SecurityLabel)
	}
	if t.IEFingerprintHex != "" && ap.IE.FingerprintHex != "" && !strings.EqualFold(t.IEFingerprintHex, ap.IE.FingerprintHex) {
		return fmt.Sprintf("IE fingerprint mismatch on trusted AP %q (%s != %s)", ap.SSID, ap.IE.FingerprintHex, t.IEFingerprintHex)
	}
	return ""
}

func checkTrustedSSIDClone(ap APSnapshot, trustedList []wifistore.TrustedAP) string {
	for _, t := range trustedList {
		if wifidrv.NormalizeMAC(t.BSSID) == ap.BSSID {
			return ""
		}
	}
	for _, t := range trustedList {
		if isSecurityDowngrade(t.Security, ap.IE) {
			return fmt.Sprintf("Evil Twin: %q broadcast as %s (trusted baseline uses %s)", ap.SSID, ap.IE.SecurityLabel, t.Security)
		}
	}
	if ap.IE.FingerprintHex == "" {
		return ""
	}
	hasKnownFP := false
	for _, t := range trustedList {
		if t.IEFingerprintHex != "" {
			hasKnownFP = true
			if strings.EqualFold(t.IEFingerprintHex, ap.IE.FingerprintHex) {
				return ""
			}
		}
	}
	if hasKnownFP {
		return fmt.Sprintf("Evil Twin: untrusted BSSID %s for %q has mismatched IE fingerprint", ap.BSSID, ap.SSID)
	}
	return ""
}

func checkLiveDuplicateEvilTwins(aps []APSnapshot, evilReasons map[string]string) {
	bySSID := map[string][]APSnapshot{}
	for _, ap := range aps {
		if ap.SSID != "" {
			bySSID[ap.SSID] = append(bySSID[ap.SSID], ap)
		}
	}
	for ssid, group := range bySSID {
		if len(group) < 2 || !slices.ContainsFunc(group, func(a APSnapshot) bool { return a.IE.IsWPA2 || a.IE.IsWPA3 }) {
			continue
		}
		for _, ap := range group {
			if (ap.IE.IsOpen || ap.IE.IsWEP) && evilReasons[ap.BSSID] == "" {
				evilReasons[ap.BSSID] = fmt.Sprintf("Duplicate SSID %q advertising %s alongside encrypted WPA2/3 AP", ssid, ap.IE.SecurityLabel)
			}
		}
	}
}

func checkKarmaBursts(aps []APSnapshot, now string, evilReasons map[string]string) []WIDSAlert {
	type karmaGroup struct {
		ssids map[string]struct{}
		aps   []APSnapshot
	}
	groups := map[string]*karmaGroup{}
	for _, ap := range aps {
		if !ap.IE.IsOpen && ap.IE.IECount > karmaMaxMinimalIEs {
			continue
		}
		key := karmaGroupKey(ap.BSSID)
		if key == "" {
			continue
		}
		g := groups[key]
		if g == nil {
			g = &karmaGroup{ssids: map[string]struct{}{}}
			groups[key] = g
		}
		g.ssids[cmp.Or(ap.SSID, "<hidden>")] = struct{}{}
		g.aps = append(g.aps, ap)
	}

	var alerts []WIDSAlert
	for prefix, g := range groups {
		if len(g.ssids) < karmaMinSSIDCount {
			continue
		}
		detail := fmt.Sprintf("Karma/Pineapple burst: %d SSIDs from radio prefix %s", len(g.ssids), prefix)
		strongest := g.aps[0]
		for _, ap := range g.aps {
			evilReasons[ap.BSSID] = detail
			if ap.RSSI > strongest.RSSI {
				strongest = ap
			}
		}
		alerts = append(alerts, WIDSAlert{
			Timestamp: now, Kind: "KARMA_BURST", Severity: severityCritical,
			SSID: strongest.SSID, BSSID: strongest.BSSID, Detail: detail, RSSI: strongest.RSSI,
		})
	}
	return alerts
}

func karmaGroupKey(bssid string) string {
	norm := wifidrv.NormalizeMAC(bssid)
	if len(norm) < macPrefixChars {
		return ""
	}
	if ieparse.IsLocallyAdminMAC(norm) {
		return norm[:macPrefixChars]
	}
	return norm
}

func isSecurityDowngrade(trustedSec string, live ieparse.BeaconIEInfo) bool {
	ts := strings.ToUpper(strings.TrimSpace(trustedSec))
	return (strings.Contains(ts, "WPA2") || strings.Contains(ts, "WPA3")) && (live.IsOpen || live.IsWEP)
}

func severityRank(sev string) int {
	switch sev {
	case severityCritical:
		return 4
	case severityHigh:
		return 3
	case severityMedium:
		return 2
	default:
		return 1
	}
}

func sortWIDSAlerts(alerts []WIDSAlert) {
	slices.SortFunc(alerts, func(a, b WIDSAlert) int {
		if c := cmp.Compare(severityRank(b.Severity), severityRank(a.Severity)); c != 0 {
			return c
		}
		if c := cmp.Compare(b.RSSI, a.RSSI); c != 0 {
			return c
		}
		if c := cmp.Compare(a.Kind, b.Kind); c != 0 {
			return c
		}
		return cmp.Compare(a.BSSID, b.BSSID)
	})
}

func computeWIDSStatus(r WIDSReport) string {
	if r.EvilTwinCount > 0 || r.ARPSpoof.Suspected || r.DNSHijack {
		return WIDSStatusAlert
	}
	for _, a := range r.Alerts {
		if a.Severity == severityCritical || a.Severity == severityHigh {
			return WIDSStatusAlert
		}
	}
	if r.WPSOpenCount > 0 || r.OpenAPCount > 0 || len(r.Alerts) > 0 {
		return WIDSStatusWarn
	}
	return WIDSStatusClean
}

func displayAPName(ap APSnapshot) string {
	if ap.SSID != "" {
		return ap.SSID
	}
	return "<Hidden> (" + ap.BSSID + ")"
}
