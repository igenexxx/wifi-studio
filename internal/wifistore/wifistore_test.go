package wifistore

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"wifi-studio/internal/ieparse"
	"wifi-studio/internal/wifidrv"
)

func TestCaptureStoreCRUDAndSandbox(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "captures")
	st := NewCaptureStore(dir)
	if st.Dir() != dir {
		t.Fatalf("Dir() = %q, want %q", st.Dir(), dir)
	}
	// Empty / nonexistent dir returns nil list with no error.
	if list, err := st.List(); err != nil || len(list) != 0 {
		t.Fatalf("initial List = (%v, %v)", list, err)
	}

	// Path traversal & illegal names must fail with ErrInvalidName.
	for _, bad := range []string{"", "   ", "../secret", "a/b", `a\b`, "..", "."} {
		if _, err := st.Save(CaptureRecord{Name: bad}); !errors.Is(err, ErrInvalidName) {
			t.Errorf("Save(%q) err = %v, want ErrInvalidName", bad, err)
		}
		if _, err := st.Load(bad); !errors.Is(err, ErrInvalidName) {
			t.Errorf("Load(%q) err = %v, want ErrInvalidName", bad, err)
		}
		if err := st.Delete(bad); !errors.Is(err, ErrInvalidName) {
			t.Errorf("Delete(%q) err = %v, want ErrInvalidName", bad, err)
		}
	}

	saved1, err := st.Save(CaptureRecord{
		Name:      "office scan 01",
		CreatedAt: "2026-11-24T10:00:00Z",
		Scene:     "office_mix",
		APs:       []wifidrv.APRecord{{BSSID: "74:83:C2:AA:BB:01", SSID: "StudioLab", RSSI: -49}},
	})
	if err != nil || saved1.Name != "office_scan_01.wifijson" {
		t.Fatalf("Save1 = (%+v, %v)", saved1, err)
	}
	saved2, err := st.Save(CaptureRecord{
		Name:      "hotel_scan.wifijson",
		CreatedAt: "2026-11-24T12:00:00Z",
		Scene:     "hotel_spycam",
	})
	if err != nil || saved2.Name != "hotel_scan.wifijson" {
		t.Fatalf("Save2 = (%+v, %v)", saved2, err)
	}

	// Check 0600 permissions.
	fi, err := os.Stat(filepath.Join(dir, saved1.Name))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("capture file mode = %v, err=%v", fi, err)
	}

	loaded, err := st.Load("office_scan_01")
	if err != nil || len(loaded.APs) != 1 || loaded.APs[0].SSID != "StudioLab" {
		t.Fatalf("Load = (%+v, %v)", loaded, err)
	}

	list, err := st.List()
	if err != nil || len(list) != 2 || list[0].Name != "hotel_scan.wifijson" {
		t.Fatalf("List newest-first = (%+v, %v)", list, err)
	}

	if err := st.Delete("office_scan_01"); err != nil {
		t.Fatalf("Delete error: %v", err)
	}
	if list, _ := st.List(); len(list) != 1 {
		t.Fatalf("after Delete list len = %d, want 1", len(list))
	}
}

func TestJSONLLogStoresAlertsAndMotion(t *testing.T) {
	dir := t.TempDir()
	alerts := NewAlertLogStore(filepath.Join(dir, "alerts.jsonl"), 3)
	for i := range 5 {
		if err := alerts.Append(AlertEvent{
			Timestamp: "2026-11-24T12:00:00Z",
			Kind:      "EVIL_TWIN",
			SSID:      "CorpWiFi",
			Detail:    "clone detected",
			RSSI:      -40 - i,
		}); err != nil {
			t.Fatalf("alerts.Append error: %v", err)
		}
	}
	got := alerts.List(0)
	if len(got) != 3 || got[0].RSSI != -44 {
		t.Fatalf("bounded alerts = %+v", got)
	}
	if top := alerts.List(1); len(top) != 1 {
		t.Fatalf("List(1) len = %d", len(top))
	}
	if err := alerts.Clear(); err != nil || len(alerts.List(0)) != 0 {
		t.Fatalf("Clear failed: err=%v len=%d", err, len(alerts.List(0)))
	}

	motion := NewMotionLogStore(filepath.Join(dir, "motion_log.jsonl"), 2)
	if err := motion.Append(MotionEvent{Timestamp: "2026-11-24T12:01:00Z", Kind: "HUMAN_WALK", Confidence: 0.91, PeakDeltaDB: 6.4}); err != nil {
		t.Fatalf("motion.Append error: %v", err)
	}
	if list := motion.List(10); len(list) != 1 || list[0].Kind != "HUMAN_WALK" {
		t.Fatalf("motion.List = %+v", list)
	}
}

func TestKnownEnvStorePersistenceAndWoL(t *testing.T) {
	path := filepath.Join(t.TempDir(), "known_env.json")
	store := NewKnownEnvStore(path)

	aps := []wifidrv.APRecord{
		{
			BSSID:   "74:83:c2:10:20:01",
			SSID:    "CorpWiFi",
			Channel: 6,
			Vendor:  "Ubiquiti",
			IE:      ieparse.BeaconIEInfo{SecurityLabel: "WPA2-ENT", FingerprintHex: "0123456789abcdef"},
		},
	}
	hosts := []wifidrv.LANHost{
		{IP: "192.168.1.1", MAC: "74:83:c2:10:20:01", Hostname: "gw.local", RoleTag: "[RTR]"},
		{IP: "192.168.1.20", MAC: "00:1e:0b:33:44:55", Hostname: "printer.local", RoleTag: "[PRT]"},
	}
	if err := store.Learn(aps, hosts, "192.168.1.1", "74:83:c2:10:20:01"); err != nil {
		t.Fatalf("Learn error: %v", err)
	}
	if err := store.AddWoLHost(WoLHost{Name: "HomeServer", MAC: "aa:bb:cc:dd:ee:ff"}); err != nil {
		t.Fatalf("AddWoLHost error: %v", err)
	}
	if err := store.AddWoLHost(WoLHost{Name: "", MAC: "aa:bb:cc:dd:ee:ff"}); err == nil {
		t.Fatal("empty WoL name must fail")
	}
	if err := store.AddWoLHost(WoLHost{Name: "Bad", MAC: "invalid"}); err == nil {
		t.Fatal("invalid WoL MAC must fail")
	}

	// Verify 0600 permissions & reload from disk.
	fi, err := os.Stat(path)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("known_env perm = %v, err=%v", fi, err)
	}

	reloaded := NewKnownEnvStore(path)
	ap, ok := reloaded.IsTrustedAP("74-83-C2-10-20-01")
	if !ok || ap.IEFingerprintHex != "0123456789abcdef" || ap.Security != "WPA2-ENT" {
		t.Fatalf("IsTrustedAP = (%+v, %v)", ap, ok)
	}
	if !reloaded.IsTrustedHost("00:1E:0B:33:44:55") || reloaded.IsTrustedHost("DE:AD:BE:EF:00:01") {
		t.Fatal("IsTrustedHost mismatch")
	}
	snap := reloaded.Snapshot()
	if snap.GatewayIP != "192.168.1.1" || snap.GatewayMAC != "74:83:C2:10:20:01" || len(snap.WoLHosts) != 1 || snap.WoLHosts[0].BroadcastIP != "255.255.255.255" {
		t.Fatalf("Snapshot mismatch: %+v", snap)
	}
	// Mutating Snapshot must not affect internal store state.
	snap.TrustedAPs[0].SSID = "Mutated"
	if again, _ := reloaded.IsTrustedAP("74:83:C2:10:20:01"); again.SSID != "CorpWiFi" {
		t.Fatal("Snapshot did not return a defensive copy")
	}

	if err := reloaded.Clear(); err != nil {
		t.Fatalf("Clear error: %v", err)
	}
	if _, ok := reloaded.IsTrustedAP("74:83:C2:10:20:01"); ok {
		t.Fatal("AP should not remain trusted after Clear")
	}

	// Corrupt JSON returns decode error and resets baseline cleanly.
	if err := os.WriteFile(path, []byte("{bad json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := reloaded.Load(); err == nil {
		t.Fatal("expected error on corrupt known_env.json")
	}
	// Empty file loads cleanly.
	if err := os.WriteFile(path, []byte("   \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := reloaded.Load(); err != nil {
		t.Fatalf("empty known_env.json Load error: %v", err)
	}
	// In-memory store with empty path works without touching disk.
	mem := NewKnownEnvStore("")
	if err := mem.Learn(aps, hosts, "10.0.0.1", "AA:BB:CC:DD:EE:FF"); err != nil {
		t.Fatalf("in-memory Learn error: %v", err)
	}
	if err := mem.Learn(aps, hosts, "10.0.0.1", "AA:BB:CC:DD:EE:FF"); err != nil {
		t.Fatalf("in-memory re-Learn upsert error: %v", err)
	}
	if err := mem.AddWoLHost(WoLHost{Name: "PC", MAC: "AA:BB:CC:DD:EE:FF"}); err != nil {
		t.Fatal(err)
	}
	if err := mem.AddWoLHost(WoLHost{Name: "PC", MAC: "AA:BB:CC:DD:EE:FF", BroadcastIP: "10.0.0.255"}); err != nil {
		t.Fatal(err)
	}
	if err := mem.Clear(); err != nil {
		t.Fatal(err)
	}
}
