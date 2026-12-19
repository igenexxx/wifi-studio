package wifiengine

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"wifi-studio/internal/ieparse"
	"wifi-studio/internal/lanprobe"
	"wifi-studio/internal/wifidrv"
)

const (
	hiddenCamNearbyRSSI = -65
	hiddenCamCloseRSSI  = -55
)

// SweepHiddenCameras correlates camera-OUI APs, hidden nearby IoT APs, LAN [CAM] hosts, and RTSP ports.
func SweepHiddenCameras(
	aps []APSnapshot,
	hosts []wifidrv.LANHost,
	openPorts map[string][]lanprobe.PortFinding,
) SpyCamReport {
	var candidates []SpyCamCandidate
	seenIP := map[string]bool{}

	for _, ap := range aps {
		if cand, ok := evaluateAPCameraSuspect(ap); ok {
			candidates = append(candidates, cand)
		}
	}

	for _, host := range hosts {
		rtspPorts := findOpenRTSPPorts(openPorts[host.IP])
		if cand, ok := evaluateHostCameraSuspect(host, rtspPorts); ok {
			candidates = append(candidates, cand)
			seenIP[host.IP] = true
		}
	}

	for ip, findings := range openPorts {
		if seenIP[ip] {
			continue
		}
		rtspPorts := findOpenRTSPPorts(findings)
		if len(rtspPorts) > 0 {
			candidates = append(candidates, SpyCamCandidate{
				Source:     "LAN_RTSP",
				Name:       ip,
				Identifier: ip,
				IP:         ip,
				Confidence: 94,
				Reason:     fmt.Sprintf("Open RTSP video stream port %v on LAN host", rtspPorts),
			})
		}
	}

	slices.SortFunc(candidates, func(a, b SpyCamCandidate) int {
		if c := cmp.Compare(b.Confidence, a.Confidence); c != 0 {
			return c
		}
		if c := cmp.Compare(b.RSSI, a.RSSI); c != 0 {
			return c
		}
		return cmp.Compare(a.Identifier, b.Identifier)
	})

	safe := len(candidates) == 0
	verdict := "No hidden camera APs or RTSP camera hosts detected"
	if !safe {
		verdict = fmt.Sprintf("%d camera suspect(s) found — inspect highlighted targets", len(candidates))
	}
	return SpyCamReport{
		Candidates: candidates,
		Verdict:    verdict,
		Safe:       safe,
	}
}

func evaluateAPCameraSuspect(ap APSnapshot) (SpyCamCandidate, bool) {
	oui := ieparse.LookupOUI(ap.BSSID)
	isCamOUI := oui.IsCamera || ap.OUICat == ieparse.OUICatIPCamera
	isMLCam := ap.APClass.Valid && ap.APClass.Label == "IP_Camera_NVR"
	hasCamSSID := containsCameraHint(ap.SSID)

	if isCamOUI || isMLCam || hasCamSSID {
		conf := 84
		if isCamOUI && ap.RSSI >= -60 {
			conf = 93
		} else if isCamOUI {
			conf = 88
		}
		reason := fmt.Sprintf("Camera vendor AP (%s) broadcasting at %d dBm", cmp.Or(ap.Vendor, "IP Camera"), ap.RSSI)
		if !isCamOUI && isMLCam {
			reason = fmt.Sprintf("ML classified AP as IP_Camera_NVR (%.0f%%)", ap.APClass.Confidence*100)
		}
		return SpyCamCandidate{
			Source:     "WIFI_AP",
			Name:       cmp.Or(ap.SSID, "<Hidden>"),
			Identifier: ap.BSSID,
			RSSI:       ap.RSSI,
			Reason:     reason,
			Confidence: conf,
			BSSID:      ap.BSSID,
		}, true
	}

	isIoT := oui.IsIoT || ap.OUICat == ieparse.OUICatIoTESP || (ap.APClass.Valid && ap.APClass.Label == "IoT_SoftAP")
	if ap.IE.HiddenSSID && ap.RSSI >= hiddenCamNearbyRSSI && isIoT {
		conf := 78
		if ap.RSSI >= hiddenCamCloseRSSI {
			conf = 86
		}
		return SpyCamCandidate{
			Source:     "WIFI_HIDDEN",
			Name:       "<Hidden IoT AP>",
			Identifier: ap.BSSID,
			RSSI:       ap.RSSI,
			Reason:     fmt.Sprintf("Nearby hidden SoftAP (%d dBm) from %s chipset", ap.RSSI, cmp.Or(ap.Vendor, "IoT/ESP")),
			Confidence: conf,
			BSSID:      ap.BSSID,
		}, true
	}
	return SpyCamCandidate{}, false
}

func evaluateHostCameraSuspect(host wifidrv.LANHost, rtspPorts []int) (SpyCamCandidate, bool) {
	oui := ieparse.LookupOUI(host.MAC)
	hasRTSPSvc := slices.ContainsFunc(host.Services, func(s string) bool {
		return strings.Contains(strings.ToLower(s), "_rtsp")
	})
	isCamRole := host.RoleTag == "[CAM]" || oui.IsCamera || hasRTSPSvc || len(rtspPorts) > 0
	isIoTCamName := host.RoleTag == "[IOT]" && containsCameraHint(host.Hostname)
	if !isCamRole && !isIoTCamName {
		return SpyCamCandidate{}, false
	}

	conf := 82
	source := "LAN_HOST"
	reason := fmt.Sprintf("LAN camera host (%s, %s)", cmp.Or(host.Vendor, "Unknown"), cmp.Or(host.RoleTag, "[CAM]"))
	if len(rtspPorts) > 0 {
		conf = 96
		source = "LAN_RTSP"
		reason = fmt.Sprintf("Open RTSP video stream port %v on %s", rtspPorts, cmp.Or(host.Vendor, host.IP))
	} else if hasRTSPSvc {
		conf = 90
		reason = fmt.Sprintf("LAN host advertising RTSP service (%s)", cmp.Or(host.Vendor, host.IP))
	} else if isIoTCamName {
		conf = 76
		reason = fmt.Sprintf("IoT LAN device with camera hostname (%s)", host.Hostname)
	}
	return SpyCamCandidate{
		Source:     source,
		Name:       cmp.Or(host.Hostname, host.Vendor, host.IP),
		Identifier: host.IP,
		IP:         host.IP,
		BSSID:      host.MAC,
		Reason:     reason,
		Confidence: conf,
	}, true
}

func findOpenRTSPPorts(findings []lanprobe.PortFinding) []int {
	var out []int
	for _, f := range findings {
		if f.Open && (f.Port == 554 || f.Port == 8554) {
			out = append(out, f.Port)
		}
	}
	return out
}

func containsCameraHint(s string) bool {
	low := strings.ToLower(s)
	for _, kw := range []string{"ipcam", "ipc_", "ipc-", "hikvision", "dahua", "reolink", "wyze", "esp32-cam", "cam_", "-cam"} {
		if strings.Contains(low, kw) {
			return true
		}
	}
	return false
}

// EstimateCrowdPulse aggregates BSS Load station counts, airtime utilization, and mobile hotspots.
func EstimateCrowdPulse(aps []APSnapshot) CrowdPulseReport {
	var totalStations, utilSum, utilCnt, hotspots int
	for _, ap := range aps {
		if ap.IE.HasBSSLoad {
			totalStations += int(ap.IE.StationCount)
			utilSum += int(ap.IE.ChannelUtilPct)
			utilCnt++
		}
		if isMobileHotspotAP(ap) {
			hotspots++
		}
	}
	avgUtil := 0
	if utilCnt > 0 {
		avgUtil = utilSum / utilCnt
	}

	score := min(45, totalStations*2) + (avgUtil*35)/100 + min(15, hotspots*8) + min(15, len(aps)*2)
	score = max(0, min(100, score))

	level := CrowdQuiet
	switch {
	case score >= 75:
		level = CrowdPacked
	case score >= 45:
		level = CrowdBusy
	case score >= 20:
		level = CrowdModerate
	}

	summary := fmt.Sprintf("%s (%d/100): %d clients, %d%% airtime, %d hotspots", level, score, totalStations, avgUtil, hotspots)
	return CrowdPulseReport{
		Level:         level,
		Score:         score,
		TotalStations: totalStations,
		AvgUtilPct:    avgUtil,
		HotspotCount:  hotspots,
		Summary:       summary,
	}
}

func isMobileHotspotAP(ap APSnapshot) bool {
	if ap.APClass.Valid && (ap.APClass.Label == "iOS_Hotspot" || ap.APClass.Label == "Android_Hotspot") {
		return true
	}
	if ap.OUICat == ieparse.OUICatApplePhone || ap.OUICat == ieparse.OUICatAndroidPhone {
		return true
	}
	low := strings.ToLower(ap.SSID)
	for _, kw := range []string{"iphone", "ipad", "galaxy", "pixel", "androidap", "hotspot"} {
		if strings.Contains(low, kw) {
			return true
		}
	}
	return false
}
