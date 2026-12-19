package wifidrv

import (
	"context"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"wifi-studio/internal/ieparse"
)

// AdapterInfo gathers local Wi-Fi hardware, driver, IP/gateway, and optional external dongle status.
func (t *LinuxTransport) AdapterInfo(ctx context.Context) (AdapterInfo, error) {
	info := AdapterInfo{Name: t.iface, IsSim: false}
	if macBytes, err := os.ReadFile(filepath.Join(t.sysRoot, "class/net", t.iface, "address")); err == nil {
		info.MAC = NormalizeMAC(string(macBytes))
	}
	if drvLink, err := os.Readlink(filepath.Join(t.sysRoot, "class/net", t.iface, "device/driver")); err == nil {
		info.Driver = filepath.Base(drvLink)
	}
	if strings.Contains(strings.ToLower(info.Driver), "brcmfmac") {
		info.Band24Only = true
	}

	if out, err := t.runCmd(ctx, "iw", "list"); err == nil {
		iwText := string(out)
		info.MonitorCapable = strings.Contains(iwText, "* monitor")
		if strings.Contains(iwText, "Band 2:") || strings.Contains(iwText, "5180 MHz") {
			info.Band24Only = false
		}
	}
	info.ExternalIface = t.detectExternalDongle()
	info.IPv4 = ifaceIPv4(t.iface)

	if routeBytes, err := os.ReadFile(filepath.Join(t.procRoot, "net/route")); err == nil {
		info.GatewayIP = parseProcNetRoute(string(routeBytes), t.iface)
	}
	if link, err := t.LinkMetrics(ctx); err == nil && link.Connected {
		info.ConnectedSSID = link.SSID
		info.ConnectedBSSID = link.BSSID
	}
	if hosts, err := t.LANNeighbors(ctx); err == nil {
		for _, h := range hosts {
			if h.IsGateway {
				info.GatewayMAC = h.MAC
				break
			}
		}
	}
	return info, nil
}

// LinkMetrics queries live connected-link RSSI, bitrate, and TX retry counters without root.
func (t *LinuxTransport) LinkMetrics(ctx context.Context) (LinkSample, error) {
	sample := LinkSample{Timestamp: time.Now().UTC()}
	if out, err := t.runCmd(ctx, "iw", "dev", t.iface, "link"); err == nil {
		parseIWLinkOutput(string(out), &sample)
	}
	if out, err := t.runCmd(ctx, "iw", "dev", t.iface, "station", "dump"); err == nil {
		parseIWStationDump(string(out), &sample)
	}
	if sample.RSSI == 0 {
		if raw, err := os.ReadFile(filepath.Join(t.procRoot, "net/wireless")); err == nil {
			if rssi, ok := parseProcNetWireless(string(raw), t.iface); ok {
				sample.RSSI = rssi
			}
		}
	}
	if sample.Channel == 0 && sample.FreqMHz > 0 {
		sample.Channel = FreqToChannel(sample.FreqMHz)
	}
	if sample.TxPackets > 0 {
		sample.RetryRate = float32(sample.TxRetries) / float32(sample.TxPackets)
	}
	return sample, nil
}

// LANNeighbors returns ARP/NDP neighbors enriched with OUI vendor and gateway flags.
func (t *LinuxTransport) LANNeighbors(ctx context.Context) ([]LANHost, error) {
	var gwIP string
	if routeBytes, err := os.ReadFile(filepath.Join(t.procRoot, "net/route")); err == nil {
		gwIP = parseProcNetRoute(string(routeBytes), t.iface)
	}
	now := time.Now().UTC()
	var hosts []LANHost
	if out, err := t.runCmd(ctx, "ip", "neigh", "show", "dev", t.iface); err == nil {
		hosts = parseIPNeighOutput(string(out), gwIP, now)
	}
	if len(hosts) == 0 {
		if raw, err := os.ReadFile(filepath.Join(t.procRoot, "net/arp")); err == nil {
			hosts = parseProcARPNeighbors(string(raw), gwIP, now)
		}
	}
	return hosts, nil
}

func (t *LinuxTransport) detectExternalDongle() string {
	entries, err := os.ReadDir(filepath.Join(t.sysRoot, "class/net"))
	if err != nil {
		return ""
	}
	for _, e := range entries {
		name := e.Name()
		if name == t.iface || (!strings.HasPrefix(name, "wlan") && !strings.HasPrefix(name, "wlx")) {
			continue
		}
		if _, err := os.Stat(filepath.Join(t.sysRoot, "class/net", name, "wireless")); err == nil {
			return name
		}
	}
	return ""
}

func ifaceIPv4(name string) string {
	ifi, err := net.InterfaceByName(name)
	if err != nil {
		return ""
	}
	addrs, err := ifi.Addrs()
	if err != nil {
		return ""
	}
	for _, a := range addrs {
		if ipNet, ok := a.(*net.IPNet); ok {
			if v4 := ipNet.IP.To4(); v4 != nil {
				return v4.String()
			}
		}
	}
	return ""
}

func parseIWLinkOutput(raw string, s *LinkSample) {
	if strings.Contains(raw, "Not connected") {
		s.Connected = false
		return
	}
	for line := range strings.SplitSeq(raw, "\n") {
		trim := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(trim, "Connected to "):
			s.Connected = true
			rest := strings.TrimPrefix(trim, "Connected to ")
			mac, _, _ := strings.Cut(rest, " ")
			s.BSSID = NormalizeMAC(mac)
		case strings.HasPrefix(trim, "SSID: "):
			s.SSID = strings.TrimSpace(strings.TrimPrefix(trim, "SSID: "))
		case strings.HasPrefix(trim, "freq: "):
			valStr, _, _ := strings.Cut(strings.TrimPrefix(trim, "freq: "), ".")
			s.FreqMHz, _ = strconv.Atoi(strings.TrimSpace(valStr))
		case strings.HasPrefix(trim, "signal: "):
			vStr, _, _ := strings.Cut(strings.TrimPrefix(trim, "signal: "), " ")
			if v, err := strconv.Atoi(vStr); err == nil {
				s.RSSI = v
			}
		case strings.HasPrefix(trim, "tx bitrate: "):
			s.TxBitrateMbps = parseLeadingFloat32(strings.TrimPrefix(trim, "tx bitrate: "))
		case strings.HasPrefix(trim, "rx bitrate: "):
			s.RxBitrateMbps = parseLeadingFloat32(strings.TrimPrefix(trim, "rx bitrate: "))
		}
	}
}

func parseIWStationDump(raw string, s *LinkSample) {
	for line := range strings.SplitSeq(raw, "\n") {
		trim := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(trim, "tx packets:"):
			s.TxPackets = parseTrailingUint64(trim)
		case strings.HasPrefix(trim, "tx retries:"):
			s.TxRetries = parseTrailingUint64(trim)
		case strings.HasPrefix(trim, "tx failed:"):
			s.TxFailed = parseTrailingUint64(trim)
		case strings.HasPrefix(trim, "tx bitrate:") && s.TxBitrateMbps == 0:
			s.TxBitrateMbps = parseLeadingFloat32(strings.TrimPrefix(trim, "tx bitrate:"))
		case strings.HasPrefix(trim, "rx bitrate:") && s.RxBitrateMbps == 0:
			s.RxBitrateMbps = parseLeadingFloat32(strings.TrimPrefix(trim, "rx bitrate:"))
		}
	}
}

func parseProcNetWireless(raw, iface string) (int, bool) {
	prefix := iface + ":"
	for line := range strings.SplitSeq(raw, "\n") {
		trim := strings.TrimSpace(line)
		if !strings.HasPrefix(trim, prefix) {
			continue
		}
		fields := strings.Fields(strings.TrimPrefix(trim, prefix))
		if len(fields) < 3 {
			continue
		}
		lvl := strings.TrimSuffix(fields[2], ".")
		if v, err := strconv.Atoi(lvl); err == nil {
			if v > 0 {
				v -= 256
			}
			return v, true
		}
	}
	return 0, false
}

func parseProcNetRoute(raw, iface string) string {
	var fallback string
	for line := range strings.SplitSeq(raw, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 || fields[1] != "00000000" {
			continue
		}
		ip := decodeHexIPv4LE(fields[2])
		if ip == "" {
			continue
		}
		if fields[0] == iface {
			return ip
		}
		if fallback == "" {
			fallback = ip
		}
	}
	return fallback
}

func decodeHexIPv4LE(hexStr string) string {
	b, err := hex.DecodeString(strings.TrimSpace(hexStr))
	if err != nil || len(b) != 4 {
		return ""
	}
	return fmt.Sprintf("%d.%d.%d.%d", b[3], b[2], b[1], b[0])
}

func parseIPNeighOutput(raw, gwIP string, now time.Time) []LANHost {
	var hosts []LANHost
	for line := range strings.SplitSeq(raw, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		ip := fields[0]
		if net.ParseIP(ip) == nil || strings.Contains(ip, ":") {
			continue
		}
		var mac, state string
		for i := 1; i < len(fields); i++ {
			if fields[i] == "lladdr" && i+1 < len(fields) {
				mac = NormalizeMAC(fields[i+1])
				i++
			} else {
				state = fields[i]
			}
		}
		if mac == "" || state == "FAILED" {
			continue
		}
		hosts = append(hosts, buildLANHost(ip, mac, state, ip == gwIP, now))
	}
	return hosts
}

func parseProcARPNeighbors(raw, gwIP string, now time.Time) []LANHost {
	var hosts []LANHost
	for line := range strings.SplitSeq(raw, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 4 || fields[0] == "IP" {
			continue
		}
		ip, mac := fields[0], NormalizeMAC(fields[3])
		if net.ParseIP(ip) == nil || mac == "00:00:00:00:00:00" {
			continue
		}
		hosts = append(hosts, buildLANHost(ip, mac, "REACHABLE", ip == gwIP, now))
	}
	return hosts
}

func buildLANHost(ip, mac, state string, isGateway bool, now time.Time) LANHost {
	oui := ieparse.LookupOUI(mac)
	role := "[DEV]"
	switch {
	case isGateway || oui.Category == ieparse.OUICatConsumerRouter || oui.Category == ieparse.OUICatEnterprise || oui.Category == ieparse.OUICatISP:
		role = "[RTR]"
	case oui.IsCamera:
		role = "[CAM]"
	case oui.IsIoT:
		role = "[IOT]"
	case oui.Category == ieparse.OUICatPrinter:
		role = "[PRT]"
	}
	return LANHost{
		IP:        ip,
		MAC:       mac,
		Vendor:    oui.Vendor,
		State:     state,
		IsGateway: isGateway,
		RoleTag:   role,
		FirstSeen: now,
		LastSeen:  now,
	}
}

func parseLeadingFloat32(s string) float32 {
	fields := strings.Fields(s)
	if len(fields) == 0 {
		return 0
	}
	v, _ := strconv.ParseFloat(fields[0], 32)
	return float32(v)
}

func parseTrailingUint64(line string) uint64 {
	fields := strings.Fields(line)
	if len(fields) == 0 {
		return 0
	}
	v, _ := strconv.ParseUint(fields[len(fields)-1], 10, 64)
	return v
}
