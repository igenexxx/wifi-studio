package wifidrv

import (
	"context"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/godbus/dbus/v5"

	"wifi-studio/internal/ieparse"
)

const (
	wpaBusName       = "fi.w1.wpa_supplicant1"
	wpaRootPath      = dbus.ObjectPath("/fi/w1/wpa_supplicant1")
	wpaIfaceName     = "fi.w1.wpa_supplicant1.Interface"
	wpaBSSName       = "fi.w1.wpa_supplicant1.BSS"
	dbusPropsGetAll  = "org.freedesktop.DBus.Properties.GetAll"
)

type cmdRunnerFunc func(ctx context.Context, name string, args ...string) ([]byte, error)

// LinuxTransport implements Transport via non-root wpa_supplicant D-Bus, iw, ip, and /proc.
type LinuxTransport struct {
	mu       sync.Mutex
	iface    string
	sysRoot  string
	procRoot string
	runCmd   cmdRunnerFunc
	dbusScan func(ctx context.Context, active bool) ([]APRecord, error)
}

// NewLinuxTransport constructs a non-root Linux Wi-Fi transport for iface (default "wlan0").
func NewLinuxTransport(iface string) *LinuxTransport {
	iface = strings.TrimSpace(iface)
	if iface == "" {
		iface = "wlan0"
	}
	t := &LinuxTransport{
		iface:    iface,
		sysRoot:  "/sys",
		procRoot: "/proc",
		runCmd:   defaultCmdRunner,
	}
	t.dbusScan = t.scanViaDBus
	return t
}

func defaultCmdRunner(ctx context.Context, name string, args ...string) ([]byte, error) {
	return exec.CommandContext(ctx, name, args...).Output()
}

// IsSim reports false for the real Linux hardware transport.
func (t *LinuxTransport) IsSim() bool { return false }

// ScanAPs discovers nearby Wi-Fi Access Points via non-root wpa_supplicant D-Bus,
// falling back cleanly to nmcli or iw scan dump when D-Bus is unavailable.
func (t *LinuxTransport) ScanAPs(ctx context.Context, active bool) ([]APRecord, error) {
	t.mu.Lock()
	defer t.mu.Unlock()

	if aps, err := t.dbusScan(ctx, active); err == nil {
		SortAPsByRSSI(aps)
		return aps, nil
	}
	if out, err := t.runCmd(ctx, "nmcli", "-t", "-f", "BSSID,SSID,CHAN,FREQ,SIGNAL,SECURITY", "dev", "wifi", "list", "--rescan", "no"); err == nil {
		aps := parseNMCLIOutput(string(out), time.Now().UTC())
		SortAPsByRSSI(aps)
		return aps, nil
	}
	if out, err := t.runCmd(ctx, "iw", "dev", t.iface, "scan", "dump"); err == nil {
		aps := parseIWScanOutput(string(out), time.Now().UTC())
		SortAPsByRSSI(aps)
		return aps, nil
	}
	return nil, fmt.Errorf("wifidrv: unable to scan via wpa_supplicant D-Bus, nmcli, or iw on %s", t.iface)
}

func (t *LinuxTransport) scanViaDBus(ctx context.Context, active bool) ([]APRecord, error) {
	conn, err := dbus.ConnectSystemBus()
	if err != nil {
		return nil, fmt.Errorf("wifidrv: connect system dbus: %w", err)
	}
	defer func() { _ = conn.Close() }()

	ifacePath, err := resolveWPAInterface(ctx, conn, t.iface)
	if err != nil {
		return nil, err
	}
	ifaceObj := conn.Object(wpaBusName, ifacePath)
	scanType := "passive"
	if active {
		scanType = "active"
	}
	_ = ifaceObj.CallWithContext(ctx, wpaIfaceName+".Scan", 0, map[string]dbus.Variant{
		"Type": dbus.MakeVariant(scanType),
	}).Err

	prop, err := ifaceObj.GetProperty(wpaIfaceName + ".BSSs")
	if err != nil {
		return nil, fmt.Errorf("wifidrv: read BSSs: %w", err)
	}
	paths, ok := prop.Value().([]dbus.ObjectPath)
	if !ok {
		return nil, fmt.Errorf("wifidrv: unexpected BSSs property type %T", prop.Value())
	}

	now := time.Now().UTC()
	aps := make([]APRecord, 0, len(paths))
	for _, bssPath := range paths {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		var props map[string]dbus.Variant
		err := conn.Object(wpaBusName, bssPath).CallWithContext(ctx, dbusPropsGetAll, 0, wpaBSSName).Store(&props)
		if err != nil {
			continue
		}
		if ap, ok := parseDBusBSSProps(props, now); ok {
			aps = append(aps, ap)
		}
	}
	return aps, nil
}

func resolveWPAInterface(ctx context.Context, conn *dbus.Conn, iface string) (dbus.ObjectPath, error) {
	root := conn.Object(wpaBusName, wpaRootPath)
	var ifacePath dbus.ObjectPath
	if err := root.CallWithContext(ctx, wpaBusName+".GetInterface", 0, iface).Store(&ifacePath); err == nil && ifacePath != "" {
		return ifacePath, nil
	}
	prop, err := root.GetProperty(wpaBusName + ".Interfaces")
	if err != nil {
		return "", fmt.Errorf("wifidrv: wpa_supplicant interfaces: %w", err)
	}
	paths, ok := prop.Value().([]dbus.ObjectPath)
	if !ok || len(paths) == 0 {
		return "", fmt.Errorf("wifidrv: no wpa_supplicant interface found for %s", iface)
	}
	return paths[0], nil
}

func parseDBusBSSProps(props map[string]dbus.Variant, now time.Time) (APRecord, bool) {
	rawBSSID, ok := variantBytes(props["BSSID"])
	if !ok || len(rawBSSID) != 6 {
		return APRecord{}, false
	}
	ap := APRecord{
		BSSID:          FormatMAC(rawBSSID),
		BeaconInterval: 100,
		LastSeen:       now,
	}
	if rawSSID, ok := variantBytes(props["SSID"]); ok {
		ap.SSID = sanitizeSSIDBytes(rawSSID)
	}
	if v, ok := props["Frequency"]; ok {
		ap.FreqMHz = variantInt(v)
	}
	if v, ok := props["Signal"]; ok {
		ap.RSSI = variantInt(v)
	}
	if v, ok := props["Privacy"]; ok {
		if p, ok := v.Value().(bool); ok {
			ap.Privacy = p
		}
	}
	if rawIEs, ok := variantBytes(props["IEs"]); ok && len(rawIEs) > 0 {
		ap.RawIEs = append([]byte(nil), rawIEs...)
	}
	EnrichAPRecord(&ap)
	return ap, true
}

func variantBytes(v dbus.Variant) ([]byte, bool) {
	b, ok := v.Value().([]byte)
	return b, ok
}

func variantInt(v dbus.Variant) int {
	switch x := v.Value().(type) {
	case uint16:
		return int(x)
	case int16:
		return int(x)
	case uint32:
		return int(x)
	case int32:
		return int(x)
	case int:
		return x
	default:
		return 0
	}
}

func sanitizeSSIDBytes(b []byte) string {
	out := make([]byte, 0, len(b))
	for _, c := range b {
		if c >= 0x20 && c <= 0x7E {
			out = append(out, c)
		}
	}
	return strings.TrimSpace(string(out))
}

func parseNMCLIOutput(raw string, now time.Time) []APRecord {
	var out []APRecord
	for line := range strings.SplitSeq(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := splitEscapedColon(line)
		if len(fields) < 6 {
			continue
		}
		bssid := NormalizeMAC(fields[0])
		if len(bssid) != 17 {
			continue
		}
		ch, _ := strconv.Atoi(strings.TrimSpace(fields[2]))
		freqStr, _, _ := strings.Cut(strings.TrimSpace(fields[3]), " ")
		freq, _ := strconv.Atoi(freqStr)
		sigPct, _ := strconv.Atoi(strings.TrimSpace(fields[4]))
		rssi := -100 + sigPct/2 // nmcli 0..100 -> -100..-50 dBm estimate
		sec := strings.ToUpper(strings.TrimSpace(fields[5]))
		ap := APRecord{
			BSSID:          bssid,
			SSID:           strings.TrimSpace(fields[1]),
			Channel:        ch,
			FreqMHz:        freq,
			RSSI:           rssi,
			Privacy:        sec != "" && sec != "--",
			BeaconInterval: 100,
			LastSeen:       now,
		}
		applyNMCLISecurity(&ap, sec)
		EnrichAPRecord(&ap)
		out = append(out, ap)
	}
	return out
}

func applyNMCLISecurity(ap *APRecord, sec string) {
	ap.IE.SSID = ap.SSID
	ap.IE.HiddenSSID = ap.SSID == ""
	ap.IE.DSChannel = uint8(max(0, min(255, ap.Channel)))
	switch {
	case strings.Contains(sec, "WPA3") && strings.Contains(sec, "WPA2"):
		ap.IE.IsWPA3, ap.IE.IsWPA2, ap.IE.PMFCapable, ap.IE.HasCCMP, ap.IE.SecurityLabel = true, true, true, true, "WPA2/3"
	case strings.Contains(sec, "WPA3"):
		ap.IE.IsWPA3, ap.IE.PMFCapable, ap.IE.PMFRequired, ap.IE.HasCCMP, ap.IE.SecurityLabel = true, true, true, true, "WPA3"
	case strings.Contains(sec, "802.1X"):
		ap.IE.IsWPA2, ap.IE.IsEnterprise, ap.IE.HasCCMP, ap.IE.SecurityLabel = true, true, true, "WPA2-ENT"
	case strings.Contains(sec, "WPA2"):
		ap.IE.IsWPA2, ap.IE.HasCCMP, ap.IE.SecurityLabel = true, true, "WPA2"
	case strings.Contains(sec, "WPA1"):
		ap.IE.IsWPA1, ap.IE.HasTKIP, ap.IE.SecurityLabel = true, true, "WPA1"
	case strings.Contains(sec, "WEP"):
		ap.IE.IsWEP, ap.IE.SecurityLabel = true, "WEP"
	default:
		ap.IE.IsOpen, ap.IE.SecurityLabel = true, "OPEN"
	}
	ap.Grade = ieparse.EvaluateSecurityGrade(ap.IE, false)
}

func splitEscapedColon(line string) []string {
	var fields []string
	var cur strings.Builder
	for i := 0; i < len(line); i++ {
		if line[i] == '\\' && i+1 < len(line) && line[i+1] == ':' {
			cur.WriteByte(':')
			i++
			continue
		}
		if line[i] == ':' {
			fields = append(fields, cur.String())
			cur.Reset()
			continue
		}
		cur.WriteByte(line[i])
	}
	fields = append(fields, cur.String())
	return fields
}

func parseIWScanOutput(raw string, now time.Time) []APRecord {
	var out []APRecord
	var cur *APRecord
	flush := func() {
		if cur != nil && cur.BSSID != "" {
			EnrichAPRecord(cur)
			out = append(out, *cur)
		}
		cur = nil
	}
	for line := range strings.SplitSeq(raw, "\n") {
		trim := strings.TrimSpace(line)
		if rest, ok := strings.CutPrefix(trim, "BSS "); ok {
			flush()
			mac, _, _ := strings.Cut(rest, "(")
			cur = &APRecord{BSSID: NormalizeMAC(mac), BeaconInterval: 100, LastSeen: now}
			continue
		}
		if cur == nil {
			continue
		}
		switch {
		case strings.HasPrefix(trim, "freq: "):
			cur.FreqMHz, _ = strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(trim, "freq: ")))
		case strings.HasPrefix(trim, "signal: "):
			vStr, _, _ := strings.Cut(strings.TrimPrefix(trim, "signal: "), " ")
			if f, err := strconv.ParseFloat(vStr, 64); err == nil {
				cur.RSSI = int(f)
			}
		case strings.HasPrefix(trim, "SSID: "):
			cur.SSID = strings.TrimSpace(strings.TrimPrefix(trim, "SSID: "))
		case strings.HasPrefix(trim, "capability: "):
			cur.Privacy = strings.Contains(trim, "Privacy")
		case strings.HasPrefix(trim, "RSN:"):
			cur.Privacy, cur.IE.IsWPA2, cur.IE.HasCCMP, cur.IE.SecurityLabel = true, true, true, "WPA2"
		case strings.Contains(trim, "SAE"):
			cur.IE.IsWPA3, cur.IE.PMFRequired, cur.IE.SecurityLabel = true, true, "WPA3"
		}
	}
	flush()
	return out
}
