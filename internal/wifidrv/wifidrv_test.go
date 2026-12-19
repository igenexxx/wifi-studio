package wifidrv

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"

	"wifi-studio/internal/ieparse"
)

func TestChannelFreqAndMACHelpers(t *testing.T) {
	if ch := FreqToChannel(2412); ch != 1 {
		t.Errorf("2412 -> %d, want 1", ch)
	}
	if ch := FreqToChannel(2484); ch != 14 {
		t.Errorf("2484 -> %d, want 14", ch)
	}
	if ch := FreqToChannel(5180); ch != 36 {
		t.Errorf("5180 -> %d, want 36", ch)
	}
	if ch := FreqToChannel(5955); ch != 1 {
		t.Errorf("5955 -> %d, want 1", ch)
	}
	if ch := FreqToChannel(100); ch != 0 {
		t.Errorf("100 -> %d, want 0", ch)
	}
	if f := ChannelToFreq(6); f != 2437 {
		t.Errorf("ch6 -> %d, want 2437", f)
	}
	if f := ChannelToFreq(14); f != 2484 {
		t.Errorf("ch14 -> %d, want 2484", f)
	}
	if f := ChannelToFreq(36); f != 5180 {
		t.Errorf("ch36 -> %d, want 5180", f)
	}
	if mac := FormatMAC([]byte{0x74, 0x83, 0xC2, 0x01, 0x02, 0x03}); mac != "74:83:C2:01:02:03" {
		t.Errorf("FormatMAC = %q", mac)
	}
	if FormatMAC([]byte{1, 2}) != "" {
		t.Error("short MAC should return empty")
	}
}

func TestSimTransportAllScenesAndAuthenticIEs(t *testing.T) {
	ctx := t.Context()
	for _, sc := range AllSimScenes() {
		t.Run(sc.String(), func(t *testing.T) {
			parsed, ok := ParseSimScene(sc.String())
			if !ok || parsed != sc {
				t.Fatalf("ParseSimScene(%q) = (%v,%v)", sc.String(), parsed, ok)
			}
			sim := NewSimTransport(sc)
			if !sim.IsSim() || sim.Scene() != sc {
				t.Fatalf("unexpected sim metadata")
			}
			info, err := sim.AdapterInfo(ctx)
			if err != nil || !info.IsSim || info.Name != "wlan0" || info.GatewayIP == "" {
				t.Fatalf("AdapterInfo = %+v, err=%v", info, err)
			}
			aps1, err := sim.ScanAPs(ctx, true)
			if err != nil || len(aps1) == 0 {
				t.Fatalf("ScanAPs = %d, err=%v", len(aps1), err)
			}
			aps2, err := sim.ScanAPs(ctx, false)
			if err != nil || len(aps2) != len(aps1) {
				t.Fatalf("second ScanAPs mismatch")
			}
			// Every simulated AP must have real binary IEs and stable FingerprintHex across TIM ticks!
			fpByBSSID := make(map[string]string, len(aps1))
			for _, ap := range aps1 {
				if len(ap.RawIEs) == 0 || len(ap.IE.FingerprintHex) != 16 || ap.Grade.Grade == "" {
					t.Fatalf("AP %s missing parsed IE/grade: %+v", ap.BSSID, ap)
				}
				fpByBSSID[ap.BSSID] = ap.IE.FingerprintHex
			}
			for _, ap := range aps2 {
				if fpByBSSID[ap.BSSID] != ap.IE.FingerprintHex {
					t.Errorf("AP %s fingerprint drifted across scans: %s vs %s", ap.BSSID, fpByBSSID[ap.BSSID], ap.IE.FingerprintHex)
				}
			}
			if sc == SceneEvilTwinAttack {
				// CorpWiFi legit vs Evil Twin MUST have different fingerprints!
				var corpFPs []string
				for _, ap := range aps1 {
					if ap.SSID == "CorpWiFi" {
						corpFPs = append(corpFPs, ap.IE.FingerprintHex)
					}
				}
				if len(corpFPs) != 2 || corpFPs[0] == corpFPs[1] {
					t.Fatalf("EvilTwin CorpWiFi expected 2 distinct fingerprints, got %v", corpFPs)
				}
			}
			// Sample 10 Hz link stream.
			for range 15 {
				ls, err := sim.LinkMetrics(ctx)
				if err != nil || !ls.Connected || ls.RSSI >= 0 {
					t.Fatalf("LinkMetrics = %+v, err=%v", ls, err)
				}
			}
			hosts, err := sim.LANNeighbors(ctx)
			if err != nil || len(hosts) < 2 {
				t.Fatalf("LANNeighbors = %+v, err=%v", hosts, err)
			}
		})
	}

	// Test SetScene and canceled context handling.
	sim := NewSimTransport(SceneOfficeMix)
	sim.SetScene(SceneCleanHome)
	if sim.Scene() != SceneCleanHome {
		t.Fatal("SetScene failed")
	}
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := sim.ScanAPs(cctx, false); err == nil {
		t.Fatal("expected canceled context error on ScanAPs")
	}
	if _, err := sim.LinkMetrics(cctx); err == nil {
		t.Fatal("expected canceled context error on LinkMetrics")
	}
	if _, err := sim.LANNeighbors(cctx); err == nil {
		t.Fatal("expected canceled context error on LANNeighbors")
	}
}

func TestLinuxParsersAndFallbacks(t *testing.T) {
	now := time.Now().UTC()

	// 1. D-Bus BSS properties parser with authentic binary IEs.
	rawIEs := buildSimBeaconIEs(simAPSpec{
		ssid: "DBusLab", channel: 6, privacy: true, sec: secWPA3PMF, he: true,
		staCount: 7, chanUtil: 102, vendorOUI: [3]byte{0x74, 0x83, 0xC2}, country: "US",
	}, 0)
	props := map[string]dbus.Variant{
		"BSSID":     dbus.MakeVariant([]byte{0x74, 0x83, 0xC2, 0x11, 0x22, 0x33}),
		"SSID":      dbus.MakeVariant([]byte("DBusLab")),
		"Frequency": dbus.MakeVariant(uint16(2437)),
		"Signal":    dbus.MakeVariant(int16(-52)),
		"Privacy":   dbus.MakeVariant(true),
		"IEs":       dbus.MakeVariant(rawIEs),
	}
	ap, ok := parseDBusBSSProps(props, now)
	if !ok || ap.BSSID != "74:83:C2:11:22:33" || ap.SSID != "DBusLab" || ap.IE.SecurityLabel != "WPA3" || ap.Vendor != "Ubiquiti" {
		t.Fatalf("parseDBusBSSProps = (%+v,%v)", ap, ok)
	}
	if _, ok := parseDBusBSSProps(map[string]dbus.Variant{}, now); ok {
		t.Fatal("empty D-Bus props should return false")
	}

	// 2. nmcli fallback parser (including escaped colons in BSSID).
	nmcliOut := `50\:C7\:BF\:01\:02\:03:HomeNet:6:2437 MHz:84:WPA2
44\:19\:B6\:AA\:BB\:CC:CamAP:11:2462 MHz:60:WPA3
DE\:AD\:BE\:EF\:00\:01:FreeWiFi:1:2412 MHz:90:--`
	nmAPs := parseNMCLIOutput(nmcliOut, now)
	if len(nmAPs) != 3 || nmAPs[0].BSSID != "50:C7:BF:01:02:03" || nmAPs[0].IE.SecurityLabel != "WPA2" || nmAPs[2].IE.SecurityLabel != "OPEN" {
		t.Fatalf("parseNMCLIOutput = %+v", nmAPs)
	}

	// 3. iw scan dump parser.
	iwScan := `BSS 04:d4:c4:11:22:33(on wlan0)
	freq: 2412
	capability: ESS Privacy ShortSlotTime
	signal: -47.00 dBm
	SSID: StudioASUS
	RSN: * Version: 1
		 * Authentication suites: SAE
`
	iwAPs := parseIWScanOutput(iwScan, now)
	if len(iwAPs) != 1 || iwAPs[0].SSID != "StudioASUS" || iwAPs[0].RSSI != -47 || iwAPs[0].IE.SecurityLabel != "WPA3" {
		t.Fatalf("parseIWScanOutput = %+v", iwAPs)
	}
}

func TestLinuxTransportWithMockSysfsAndCommands(t *testing.T) {
	tmp := t.TempDir()
	sysDir := filepath.Join(tmp, "sys")
	procDir := filepath.Join(tmp, "proc")
	if err := os.MkdirAll(filepath.Join(sysDir, "class/net/wlan0/device"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(sysDir, "class/net/wlan1/wireless"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(procDir, "net"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sysDir, "class/net/wlan0/address"), []byte("2c:cf:67:01:02:03\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/fake/drivers/brcmfmac", filepath.Join(sysDir, "class/net/wlan0/device/driver")); err != nil {
		t.Fatal(err)
	}
	routeTxt := "Iface\tDestination\tGateway\tFlags\nwlan0\t00000000\t0101A8C0\t0003\n"
	if err := os.WriteFile(filepath.Join(procDir, "net/route"), []byte(routeTxt), 0o600); err != nil {
		t.Fatal(err)
	}
	wirelessTxt := "Inter-| sta-|   Quality\n wlan0: 0000   55.  -57.  -95\n"
	if err := os.WriteFile(filepath.Join(procDir, "net/wireless"), []byte(wirelessTxt), 0o600); err != nil {
		t.Fatal(err)
	}
	arpTxt := "IP address HW type Flags HW address Mask Device\n192.168.1.1 0x1 0x2 74:83:c2:aa:bb:cc * wlan0\n"
	if err := os.WriteFile(filepath.Join(procDir, "net/arp"), []byte(arpTxt), 0o600); err != nil {
		t.Fatal(err)
	}

	drv := NewLinuxTransport("wlan0")
	drv.sysRoot = sysDir
	drv.procRoot = procDir
	drv.dbusScan = func(context.Context, bool) ([]APRecord, error) {
		return nil, errors.New("no dbus in test")
	}
	drv.runCmd = func(_ context.Context, name string, args ...string) ([]byte, error) {
		switch name {
		case "nmcli":
			return []byte(`74\:83\:C2\:AA\:BB\:CC:OfficeAP:6:2437 MHz:88:WPA2`), nil
		case "iw":
			if len(args) > 0 && args[0] == "list" {
				return []byte("Supported interface modes:\n * managed\n * monitor\n"), nil
			}
			if len(args) >= 3 && args[2] == "link" {
				return []byte("Connected to 74:83:c2:aa:bb:cc (on wlan0)\n\tSSID: OfficeAP\n\tfreq: 2437.0\n\tsignal: -53 dBm\n\ttx bitrate: 65.0 MBit/s\n\trx bitrate: 72.2 MBit/s\n"), nil
			}
			if len(args) >= 3 && args[2] == "station" {
				return []byte("Station 74:83:c2:aa:bb:cc (on wlan0)\n\ttx packets:\t1000\n\ttx retries:\t45\n\ttx failed:\t2\n"), nil
			}
		case "ip":
			return []byte("192.168.1.1 lladdr 74:83:c2:aa:bb:cc REACHABLE\n192.168.1.50 lladdr 44:19:b6:01:02:03 STALE\n"), nil
		}
		return nil, errors.New("unsupported mock cmd")
	}

	ctx := t.Context()
	if drv.IsSim() {
		t.Fatal("LinuxTransport.IsSim must be false")
	}
	info, err := drv.AdapterInfo(ctx)
	if err != nil {
		t.Fatalf("AdapterInfo error: %v", err)
	}
	if info.MAC != "2C:CF:67:01:02:03" || info.Driver != "brcmfmac" || !info.Band24Only || !info.MonitorCapable || info.ExternalIface != "wlan1" || info.GatewayIP != "192.168.1.1" || info.GatewayMAC != "74:83:C2:AA:BB:CC" {
		t.Fatalf("AdapterInfo mismatch: %+v", info)
	}

	aps, err := drv.ScanAPs(ctx, true)
	if err != nil || len(aps) != 1 || aps[0].Vendor != "Ubiquiti" {
		t.Fatalf("ScanAPs fallback = %+v, err=%v", aps, err)
	}

	link, err := drv.LinkMetrics(ctx)
	if err != nil || !link.Connected || link.RSSI != -53 || link.Channel != 6 || link.TxRetries != 45 || link.RetryRate < 0.04 {
		t.Fatalf("LinkMetrics = %+v, err=%v", link, err)
	}

	hosts, err := drv.LANNeighbors(ctx)
	if err != nil || len(hosts) != 2 || !hosts[0].IsGateway || hosts[1].RoleTag != "[CAM]" || ieparse.LookupOUI(hosts[1].MAC).Vendor != "Hikvision" {
		t.Fatalf("LANNeighbors = %+v, err=%v", hosts, err)
	}

	// Verify /proc/net/arp fallback + /proc/net/wireless fallback + iw scan dump fallback.
	drv.runCmd = func(_ context.Context, name string, args ...string) ([]byte, error) {
		if name == "iw" && len(args) >= 4 && args[2] == "scan" {
			return []byte("BSS 50:c7:bf:11:22:33(on wlan0)\n\tfreq: 2437\n\tsignal: -61.00 dBm\n\tSSID: FallbackAP\n\tRSN: * Version: 1\n"), nil
		}
		return nil, errors.New("cmd unavailable")
	}
	if fallbackAPs, err := drv.ScanAPs(ctx, false); err != nil || len(fallbackAPs) != 1 || fallbackAPs[0].SSID != "FallbackAP" {
		t.Fatalf("iw scan dump fallback = (%+v, %v)", fallbackAPs, err)
	}
	if fallbackLink, err := drv.LinkMetrics(ctx); err != nil || fallbackLink.RSSI != -57 {
		t.Fatalf("/proc/net/wireless fallback = (%+v, %v)", fallbackLink, err)
	}
	if fallbackHosts, err := drv.LANNeighbors(ctx); err != nil || len(fallbackHosts) != 1 || !fallbackHosts[0].IsGateway {
		t.Fatalf("/proc/net/arp fallback = (%+v, %v)", fallbackHosts, err)
	}
	if _, ok := ParseSimScene("unknown_scene"); ok {
		t.Fatal("unknown scene must return false")
	}
	if variantInt(dbus.MakeVariant(uint32(2412))) != 2412 || variantInt(dbus.MakeVariant(int32(-50))) != -50 || variantInt(dbus.MakeVariant("bad")) != 0 {
		t.Fatal("variantInt mismatch")
	}
}
