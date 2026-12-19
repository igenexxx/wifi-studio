package pcap

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestEncodeBeaconFrameStructure(t *testing.T) {
	ts := time.Date(2026, 11, 24, 12, 0, 0, 123456000, time.UTC)
	rawIEs := []byte{0x00, 0x05, 'L', 'a', 'b', 'A', 'P', 0x03, 0x01, 0x06}
	frame := EncodeBeaconFrame(BeaconCapture{
		Timestamp:      ts,
		BSSID:          "74:83:C2:11:22:33",
		SSID:           "LabAP",
		FreqMHz:        2437,
		RSSI:           -54,
		BeaconInterval: 100,
		Capabilities:   0x0411,
		RawIEs:         rawIEs,
	})

	// Check Radiotap header (15 bytes).
	if len(frame) != 15+24+12+len(rawIEs) {
		t.Fatalf("frame len = %d, want %d", len(frame), 15+24+12+len(rawIEs))
	}
	if binary.LittleEndian.Uint16(frame[2:4]) != rtHeaderLen {
		t.Fatalf("radiotap len = %d, want %d", binary.LittleEndian.Uint16(frame[2:4]), rtHeaderLen)
	}
	if binary.LittleEndian.Uint16(frame[10:12]) != 2437 {
		t.Fatalf("radiotap freq = %d, want 2437", binary.LittleEndian.Uint16(frame[10:12]))
	}
	if int8(frame[14]) != -54 {
		t.Fatalf("radiotap RSSI = %d, want -54", int8(frame[14]))
	}

	// Check 802.11 Management Beacon Header.
	mgmt := frame[15:]
	if fc := binary.LittleEndian.Uint16(mgmt[0:2]); fc != beaconFrameControl {
		t.Fatalf("frame control = 0x%04x, want 0x%04x", fc, beaconFrameControl)
	}
	if !bytes.Equal(mgmt[4:10], []byte{0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}) {
		t.Fatal("DA must be broadcast ff:ff:ff:ff:ff:ff")
	}
	wantMAC := []byte{0x74, 0x83, 0xC2, 0x11, 0x22, 0x33}
	if !bytes.Equal(mgmt[10:16], wantMAC) || !bytes.Equal(mgmt[16:22], wantMAC) {
		t.Fatal("SA/BSSID mismatch")
	}
	if !bytes.Equal(mgmt[36:], rawIEs) {
		t.Fatal("RawIEs tail mismatch")
	}
}

func TestEncodeBeaconFrameDefaultsAnd5GHz(t *testing.T) {
	frame := EncodeBeaconFrame(BeaconCapture{
		BSSID:   "AA-BB-CC-DD-EE-FF",
		SSID:    "FiveGNet",
		FreqMHz: 5180,
		RSSI:    -62,
	})
	if flags := binary.LittleEndian.Uint16(frame[12:14]); flags != 0x0140 {
		t.Fatalf("5GHz flags = 0x%04x, want 0x0140", flags)
	}
	// Synthesized SSID + DS Param IEs should follow the 36-byte 802.11 header+fixed params.
	ies := frame[15+36:]
	if len(ies) < 2+len("FiveGNet")+3 || ies[0] != 0x00 || ies[1] != byte(len("FiveGNet")) {
		t.Fatalf("unexpected synthesized IEs: %x", ies)
	}
}

func TestWriteBeaconsPCAPAndSecurityGuards(t *testing.T) {
	dir := t.TempDir()
	outPath := filepath.Join(dir, "exports", "scan.pcap")
	ts := time.Date(2026, 11, 24, 15, 30, 0, 500000000, time.UTC)

	beacons := []BeaconCapture{
		{Timestamp: ts, BSSID: "50:C7:BF:01:02:03", SSID: "HomeWiFi", FreqMHz: 2412, RSSI: -48},
		{Timestamp: ts.Add(time.Second), BSSID: "44:19:B6:AA:BB:CC", SSID: "Cam_01", FreqMHz: 2462, RSSI: -72},
	}
	n, err := WriteBeaconsPCAP(outPath, beacons)
	if err != nil {
		t.Fatalf("WriteBeaconsPCAP error: %v", err)
	}
	if n != 2 {
		t.Fatalf("written count = %d, want 2", n)
	}

	info, err := os.Stat(outPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("file perm = %o, want 0600", info.Mode().Perm())
	}

	raw, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) < 24 {
		t.Fatalf("pcap too short: %d", len(raw))
	}
	if magic := binary.LittleEndian.Uint32(raw[0:4]); magic != pcapMagicLE {
		t.Fatalf("magic = 0x%08x, want 0x%08x", magic, pcapMagicLE)
	}
	if maj := binary.LittleEndian.Uint16(raw[4:6]); maj != 2 {
		t.Fatalf("major = %d, want 2", maj)
	}
	if min := binary.LittleEndian.Uint16(raw[6:8]); min != 4 {
		t.Fatalf("minor = %d, want 4", min)
	}
	if dlt := binary.LittleEndian.Uint32(raw[20:24]); dlt != dltIEEE80211Rad {
		t.Fatalf("DLT = %d, want %d", dlt, dltIEEE80211Rad)
	}

	// Walk both packet records to verify exact framing.
	pos := 24
	count := 0
	for pos < len(raw) {
		if pos+16 > len(raw) {
			t.Fatalf("truncated record header at %d", pos)
		}
		inclLen := int(binary.LittleEndian.Uint32(raw[pos+8 : pos+12]))
		origLen := int(binary.LittleEndian.Uint32(raw[pos+12 : pos+16]))
		if inclLen != origLen || pos+16+inclLen > len(raw) {
			t.Fatalf("invalid record lengths incl=%d orig=%d at %d", inclLen, origLen, pos)
		}
		pos += 16 + inclLen
		count++
	}
	if count != 2 {
		t.Fatalf("decoded packet count = %d, want 2", count)
	}

	// Path traversal and empty paths MUST be rejected.
	for _, bad := range []string{"", "   ", "../evil.pcap", dir + "/../escape.pcap"} {
		if _, err := WriteBeaconsPCAP(bad, beacons); !errors.Is(err, ErrInvalidPath) {
			t.Errorf("WriteBeaconsPCAP(%q) err = %v, want ErrInvalidPath", bad, err)
		}
	}
	// Verify long SSID (>32 bytes) truncation and channel edge cases.
	longFrame := EncodeBeaconFrame(BeaconCapture{
		BSSID:   "invalid",
		SSID:    "0123456789012345678901234567890123456789",
		FreqMHz: 2484,
		RSSI:    -70,
	})
	if len(longFrame) < 15+36+34 {
		t.Fatalf("longFrame too short: %d", len(longFrame))
	}
	if freqToChan(2484) != 14 || freqToChan(100) != 1 {
		t.Fatal("freqToChan edge case mismatch")
	}
}
