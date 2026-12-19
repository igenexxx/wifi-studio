package lanprobe

import (
	"fmt"
	"os"
	"slices"
	"strings"
)

// ARPEntry represents one parsed row from /proc/net/arp.
type ARPEntry struct {
	IP        string `json:"ip"`
	MAC       string `json:"mac"`
	Interface string `json:"interface"`
	Flags     string `json:"flags"`
}

// ARPSpoofAlert reports gateway MAC substitution or duplicate-MAC ARP poisoning evidence.
type ARPSpoofAlert struct {
	Suspected   bool   `json:"suspected"`
	GatewayIP   string `json:"gateway_ip,omitempty"`
	ExpectedMAC string `json:"expected_mac,omitempty"`
	ObservedMAC string `json:"observed_mac,omitempty"`
	Detail      string `json:"detail,omitempty"`
}

// ParseProcNetARP decodes Linux /proc/net/arp rows into structured ARPEntry values.
func ParseProcNetARP(raw string) []ARPEntry {
	var out []ARPEntry
	for line := range strings.SplitSeq(raw, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 6 || fields[0] == "IP" {
			continue
		}
		mac := strings.ToUpper(strings.TrimSpace(fields[3]))
		if mac == "00:00:00:00:00:00" {
			continue
		}
		out = append(out, ARPEntry{
			IP:        fields[0],
			Flags:     fields[2],
			MAC:       mac,
			Interface: fields[5],
		})
	}
	return out
}

// ReadARPTable reads and parses /proc/net/arp without root privileges.
func ReadARPTable() ([]ARPEntry, error) {
	raw, err := os.ReadFile("/proc/net/arp")
	if err != nil {
		return nil, fmt.Errorf("lanprobe: read /proc/net/arp: %w", err)
	}
	return ParseProcNetARP(string(raw)), nil
}

// DetectARPSpoof checks whether the gateway MAC changed or another IP claims the gateway MAC.
func DetectARPSpoof(gwIP, expectedGWMAC string, entries []ARPEntry) ARPSpoofAlert {
	expMAC := strings.ToUpper(strings.TrimSpace(expectedGWMAC))
	gwIP = strings.TrimSpace(gwIP)
	var observedGW string
	macToIPs := map[string][]string{}
	for _, e := range entries {
		mac := strings.ToUpper(strings.TrimSpace(e.MAC))
		if mac == "" || mac == "00:00:00:00:00:00" {
			continue
		}
		macToIPs[mac] = append(macToIPs[mac], e.IP)
		if gwIP != "" && e.IP == gwIP {
			observedGW = mac
		}
	}
	if gwIP != "" && expMAC != "" && observedGW != "" && observedGW != expMAC {
		return ARPSpoofAlert{
			Suspected:   true,
			GatewayIP:   gwIP,
			ExpectedMAC: expMAC,
			ObservedMAC: observedGW,
			Detail:      fmt.Sprintf("Gateway %s MAC changed from %s to %s", gwIP, expMAC, observedGW),
		}
	}
	if observedGW != "" && len(macToIPs[observedGW]) > 1 {
		return ARPSpoofAlert{
			Suspected:   true,
			GatewayIP:   gwIP,
			ExpectedMAC: expMAC,
			ObservedMAC: observedGW,
			Detail:      fmt.Sprintf("Duplicate ARP MAC %s shared by gateway %s and %v", observedGW, gwIP, macToIPs[observedGW]),
		}
	}
	return ARPSpoofAlert{GatewayIP: gwIP, ExpectedMAC: expMAC, ObservedMAC: observedGW}
}

// ClassifyHostRole assigns a compact role tag ([RTR], [CAM], [TV], [IOT], [PRT], [NAS], [DEV]).
func ClassifyHostRole(vendor, hostname string, services []string, openPorts []int) string {
	v := strings.ToLower(vendor)
	h := strings.ToLower(hostname)
	svcJoined := strings.ToLower(strings.Join(services, " "))

	if slices.Contains(openPorts, 554) || slices.Contains(openPorts, 8554) ||
		strings.Contains(svcJoined, "_rtsp") ||
		containsAny(v, "hikvision", "dahua", "reolink", "wyze", "axis", "ring") ||
		containsAny(h, "cam", "ipc", "nvr", "doorbell") {
		return "[CAM]"
	}
	if slices.Contains(openPorts, 9100) || strings.Contains(svcJoined, "_ipp") ||
		containsAny(v, "hp", "canon", "epson", "brother") || containsAny(h, "printer", "laserjet") {
		return "[PRT]"
	}
	if strings.Contains(svcJoined, "_googlecast") || strings.Contains(svcJoined, "_airplay") ||
		containsAny(h, "chromecast", "appletv", "roku", "bravia", "webos", "smarttv", "-tv") {
		return "[TV]"
	}
	if containsAny(v, "synology", "qnap", "truenas") || containsAny(h, "nas", "synology", "truenas") ||
		(slices.Contains(openPorts, 445) && slices.Contains(openPorts, 5000)) {
		return "[NAS]"
	}
	if strings.Contains(svcJoined, "_esphome") || slices.Contains(openPorts, 1883) ||
		slices.Contains(openPorts, 8123) || slices.Contains(openPorts, 7125) ||
		containsAny(v, "espressif", "tuya", "sonoff", "shelly") ||
		containsAny(h, "esp", "shelly", "tasmota", "plug", "sensor", "klipper", "k1c") {
		return "[IOT]"
	}
	if containsAny(v, "ubiquiti", "cisco", "aruba", "mikrotik", "keenetic", "tp-link", "asus", "netgear", "eero", "sagemcom", "huawei", "zte") ||
		containsAny(h, "router", "gateway", "openwrt", "unifi", "fritz") || slices.Contains(openPorts, 53) {
		return "[RTR]"
	}
	return "[DEV]"
}

func containsAny(s string, subs ...string) bool {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}
