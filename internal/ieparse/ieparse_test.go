package ieparse

import (
	"encoding/binary"
	"testing"
)

func buildTLV(id byte, body []byte) []byte {
	out := make([]byte, 0, 2+len(body))
	out = append(out, id, byte(len(body)))
	return append(out, body...)
}

func buildTestRSN(akms []byte, ciphers []byte, rsnCaps uint16) []byte {
	body := []byte{0x01, 0x00, 0x00, 0x0F, 0xAC, 0x04} // v1 + group CCMP
	body = binary.LittleEndian.AppendUint16(body, uint16(len(ciphers)))
	for _, c := range ciphers {
		body = append(body, 0x00, 0x0F, 0xAC, c)
	}
	body = binary.LittleEndian.AppendUint16(body, uint16(len(akms)))
	for _, a := range akms {
		body = append(body, 0x00, 0x0F, 0xAC, a)
	}
	body = binary.LittleEndian.AppendUint16(body, rsnCaps)
	return buildTLV(ieRSN, body)
}

func buildTestWPS(configured, locked bool, vendor, model string) []byte {
	body := []byte{0x00, 0x50, 0xF2, 0x04}
	addAttr := func(t uint16, val []byte) {
		body = binary.BigEndian.AppendUint16(body, t)
		body = binary.BigEndian.AppendUint16(body, uint16(len(val)))
		body = append(body, val...)
	}
	state := byte(0x01)
	if configured {
		state = 0x02
	}
	addAttr(wpsAttrState, []byte{state})
	lockByte := byte(0x00)
	if locked {
		lockByte = 0x01
	}
	addAttr(wpsAttrAPSetupLock, []byte{lockByte})
	if vendor != "" {
		addAttr(wpsAttrManufacturer, []byte(vendor))
	}
	if model != "" {
		addAttr(wpsAttrModelName, []byte(model))
	}
	return buildTLV(ieVendorSpec, body)
}

func buildFullModernBeacon(timByte byte, bssSta uint16, bssUtil byte) []byte {
	var raw []byte
	raw = append(raw, buildTLV(ieSSID, []byte("StudioLab-5G"))...)
	raw = append(raw, buildTLV(ieDSParam, []byte{6})...)
	raw = append(raw, buildTLV(ieTIM, []byte{timByte, 2, 0, 0})...)
	raw = append(raw, buildTLV(ieCountry, []byte("US \x01\x0b\x1e"))...)
	bss := make([]byte, 5)
	binary.LittleEndian.PutUint16(bss[0:2], bssSta)
	bss[2] = bssUtil
	raw = append(raw, buildTLV(ieBSSLoad, bss)...)
	raw = append(raw, buildTLV(ieHTCaps, []byte{0x6E, 0x01, 0x17, 0xFF})...) // bit 1 = HT40
	raw = append(raw, buildTLV(ieHTOp, []byte{6, 0x05})...)
	raw = append(raw, buildTestRSN([]byte{8}, []byte{4}, 0x00C0)...) // WPA3-SAE + MFPC + MFPR
	raw = append(raw, buildTLV(ieMobilityDom, []byte{0x11, 0x22, 0x01})...)
	raw = append(raw, buildTLV(ieRMEnabled, []byte{0x73, 0x00, 0x00, 0x00, 0x00})...)
	raw = append(raw, buildTLV(ieExtCaps, []byte{0x04, 0x00, 0x08, 0x02})...) // bit 19 = 802.11v
	raw = append(raw, buildTLV(ieVHTCaps, []byte{0x32, 0x00, 0x00, 0x00})...)
	raw = append(raw, buildTLV(ieExtension, []byte{extHECaps, 0x01, 0x02})...)
	raw = append(raw, buildTestWPS(true, true, "Ubiquiti", "U6-Pro")...)
	raw = append(raw, buildTLV(ieVendorSpec, []byte{0x74, 0x83, 0xC2, 0x01, 0x02})...)
	return raw
}

func TestParseBeaconIEsFullAndFingerprintStability(t *testing.T) {
	raw1 := buildFullModernBeacon(0, 12, 128)
	raw2 := buildFullModernBeacon(1, 25, 220) // dynamic TIM + BSS Load changed!

	info1 := ParseBeaconIEs(raw1, true)
	info2 := ParseBeaconIEs(raw2, true)

	if info1.SSID != "StudioLab-5G" || info1.HiddenSSID {
		t.Fatalf("SSID = %q Hidden=%v", info1.SSID, info1.HiddenSSID)
	}
	if info1.DSChannel != 6 || info1.CountryCode != "US" {
		t.Fatalf("Channel=%d Country=%q", info1.DSChannel, info1.CountryCode)
	}
	if !info1.HasHT || !info1.HasHT40 || !info1.HasVHT || !info1.HasHE {
		t.Fatalf("PHY flags missing: %+v", info1)
	}
	if !info1.Has80211k || !info1.Has80211v || !info1.Has80211r {
		t.Fatalf("roaming flags missing: k=%v v=%v r=%v", info1.Has80211k, info1.Has80211v, info1.Has80211r)
	}
	if !info1.HasBSSLoad || info1.StationCount != 12 || info1.ChannelUtilPct != 50 {
		t.Fatalf("BSS load = has:%v sta:%d util:%d", info1.HasBSSLoad, info1.StationCount, info1.ChannelUtilPct)
	}
	if !info1.IsWPA3 || !info1.PMFRequired || !info1.PMFCapable || !info1.HasCCMP || info1.SecurityLabel != "WPA3" {
		t.Fatalf("security = %+v", info1)
	}
	if !info1.WPSPresent || !info1.WPSConfigured || !info1.WPSLocked || info1.WPSVendor != "Ubiquiti" || info1.WPSModel != "U6-Pro" {
		t.Fatalf("WPS = present:%v cfg:%v lock:%v vendor:%q model:%q", info1.WPSPresent, info1.WPSConfigured, info1.WPSLocked, info1.WPSVendor, info1.WPSModel)
	}
	if len(info1.FingerprintHex) != 16 {
		t.Fatalf("FingerprintHex len = %d (%q)", len(info1.FingerprintHex), info1.FingerprintHex)
	}
	if info1.FingerprintHex != info2.FingerprintHex {
		t.Fatalf("fingerprint changed across dynamic TIM/BSS Load updates: %s vs %s", info1.FingerprintHex, info2.FingerprintHex)
	}
	if info1.VendorOUICount != 2 {
		t.Fatalf("VendorOUICount = %d, want 2", info1.VendorOUICount)
	}

	// Evil Twin clone with different IE structure MUST produce a distinct fingerprint.
	clone := append(buildTLV(ieSSID, []byte("StudioLab-5G")), buildTLV(ieDSParam, []byte{6})...)
	cloneInfo := ParseBeaconIEs(clone, false)
	if cloneInfo.FingerprintHex == info1.FingerprintHex {
		t.Fatalf("Evil Twin clone collided with legit fingerprint: %s", cloneInfo.FingerprintHex)
	}
	if !cloneInfo.IsOpen || cloneInfo.SecurityLabel != "OPEN" {
		t.Fatalf("clone expected OPEN, got %+v", cloneInfo)
	}
}

func TestSecurityModesAndGrades(t *testing.T) {
	wpa1Body := []byte{
		0x00, 0x50, 0xF2, 0x01,
		0x01, 0x00,
		0x00, 0x50, 0xF2, 0x02, // multicast TKIP
		0x01, 0x00, 0x00, 0x50, 0xF2, 0x02, // unicast TKIP
		0x01, 0x00, 0x00, 0x50, 0xF2, 0x02, // PSK
	}
	cases := []struct {
		name      string
		raw       []byte
		privacy   bool
		evilTwin  bool
		wantLabel string
		wantGrade string
	}{
		{"Open", buildTLV(ieSSID, []byte("CafeFree")), false, false, "OPEN", "F"},
		{"WEP", buildTLV(ieSSID, []byte("OldWEP")), true, false, "WEP", "F"},
		{"EvilTwin overrides WPA3", buildFullModernBeacon(0, 1, 10), true, true, "WPA3", "F"},
		{"WPA1 TKIP", buildTLV(ieVendorSpec, wpa1Body), true, false, "WPA1", "D"},
		{"WPA2 + Unlocked WPS", append(buildTestRSN([]byte{2}, []byte{4}, 0x0080), buildTestWPS(true, false, "TP-Link", "Archer")...), true, false, "WPA2", "D"},
		{"WPA2-PSK without PMF", buildTestRSN([]byte{2}, []byte{4}, 0x0000), true, false, "WPA2", "C"},
		{"WPA2-PSK + PMF", buildTestRSN([]byte{2}, []byte{4}, 0x0080), true, false, "WPA2", "B"},
		{"WPA2-ENT", buildTestRSN([]byte{1}, []byte{4}, 0x0000), true, false, "WPA2-ENT", "B"},
		{"WPA2-ENT + PMF", buildTestRSN([]byte{3}, []byte{4}, 0x00C0), true, false, "WPA2-ENT", "B"},
		{"WPA3 without PMF", buildTestRSN([]byte{8}, []byte{4}, 0x0000), true, false, "WPA3", "B"},
		{"WPA2/3 Transition + PMF", buildTestRSN([]byte{2, 8}, []byte{4}, 0x0080), true, false, "WPA2/3", "A"},
		{"WPA3-SAE + PMF Capable", buildTestRSN([]byte{9}, []byte{4}, 0x0080), true, false, "WPA3", "A"},
		{"WPA3-SAE + PMF Required", buildTestRSN([]byte{8}, []byte{4}, 0x00C0), true, false, "WPA3", "A"},
		{"WPA2 + TKIP cipher", buildTestRSN([]byte{4}, []byte{2, 4}, 0x0080), true, false, "WPA2", "D"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			info := ParseBeaconIEs(tc.raw, tc.privacy)
			if info.SecurityLabel != tc.wantLabel {
				t.Errorf("SecurityLabel = %q, want %q", info.SecurityLabel, tc.wantLabel)
			}
			g := EvaluateSecurityGrade(info, tc.evilTwin)
			if g.Grade != tc.wantGrade || g.PlainSummary == "" || len(g.Findings) == 0 {
				t.Errorf("Grade = %+v, want %q", g, tc.wantGrade)
			}
		})
	}
}

func TestHiddenSSIDAndMalformedIEs(t *testing.T) {
	// Zero-length SSID IE -> Hidden.
	if info := ParseBeaconIEs(buildTLV(ieSSID, nil), false); !info.HiddenSSID || info.SSID != "" {
		t.Fatalf("empty SSID should be hidden: %+v", info)
	}
	// Null-padded SSID IE -> Hidden.
	if info := ParseBeaconIEs(buildTLV(ieSSID, []byte{0, 0, 0, 0}), false); !info.HiddenSSID {
		t.Fatalf("all-zero SSID should be hidden: %+v", info)
	}
	// Truncated IE length exceeding buffer must stop safely.
	truncated := []byte{ieSSID, 20, 'A', 'B'}
	info := ParseBeaconIEs(truncated, false)
	if !info.HiddenSSID || info.IECount != 0 {
		t.Fatalf("truncated IE should stop cleanly: %+v", info)
	}
	// Nil out pointer in ParseBeaconIEsFast must not panic.
	ParseBeaconIEsFast(truncated, false, nil)
	// HT Operation channel fallback when DS Param is absent, plus WPA1 Enterprise + CCMP.
	wpa1Ent := []byte{
		0x00, 0x50, 0xF2, 0x01, 0x01, 0x00,
		0x00, 0x50, 0xF2, 0x04,
		0x01, 0x00, 0x00, 0x50, 0xF2, 0x04,
		0x01, 0x00, 0x00, 0x50, 0xF2, 0x01,
	}
	htFallback := append(buildTLV(ieHTOp, []byte{11, 0x01}), buildTLV(ieVendorSpec, wpa1Ent)...)
	htInfo := ParseBeaconIEs(htFallback, true)
	if htInfo.DSChannel != 11 || !htInfo.HasHT40 || !htInfo.IsWPA1 || !htInfo.IsEnterprise || !htInfo.HasCCMP {
		t.Fatalf("HT fallback + WPA1-ENT failed: %+v", htInfo)
	}
	// Verify all OUICategory.String() branches.
	for c := OUICatUnknown; c <= OUICatCarDrone; c++ {
		if c.String() == "" {
			t.Errorf("empty OUICategory(%d).String()", c)
		}
	}
}

func TestOUILookupAndLocallyAdminMAC(t *testing.T) {
	cases := []struct {
		mac      string
		vendor   string
		cat      OUICategory
		isCam    bool
		isIoT    bool
		isLocal  bool
	}{
		{"74:83:C2:11:22:33", "Ubiquiti", OUICatEnterprise, false, false, false},
		{"44-19-b6-aa-bb-cc", "Hikvision", OUICatIPCamera, true, true, false},
		{"24:0a:c4:01:02:03", "Espressif", OUICatIoTESP, false, true, false},
		{"50C7BF998877", "TP-Link", OUICatConsumerRouter, false, false, false},
		{"60:60:1F:00:01:02", "DJI", OUICatCarDrone, false, false, false},
		{"DA:A1:19:01:02:03", "Randomized/Local", OUICatUnknown, false, false, true},
		{"00:11:22:33:44:55", "Unknown", OUICatUnknown, false, false, false},
		{"invalid", "Unknown", OUICatUnknown, false, false, false},
	}
	for _, tc := range cases {
		t.Run(tc.mac, func(t *testing.T) {
			info := LookupOUI(tc.mac)
			if info.Vendor != tc.vendor || info.Category != tc.cat || info.IsCamera != tc.isCam || info.IsIoT != tc.isIoT {
				t.Errorf("LookupOUI(%q) = %+v, want vendor=%q cat=%v cam=%v iot=%v", tc.mac, info, tc.vendor, tc.cat, tc.isCam, tc.isIoT)
			}
			if got := IsLocallyAdminMAC(tc.mac); got != tc.isLocal {
				t.Errorf("IsLocallyAdminMAC(%q) = %v, want %v", tc.mac, got, tc.isLocal)
			}
			_ = info.Category.String()
		})
	}
}

func FuzzParseBeaconIEs(f *testing.F) {
	f.Add(buildFullModernBeacon(0, 5, 100), true)
	f.Add(buildTLV(ieRSN, []byte{1, 0, 0, 0x0F, 0xAC, 4, 0xFF, 0xFF}), true)
	f.Add(buildTLV(ieVendorSpec, []byte{0x00, 0x50, 0xF2, 0x04, 0x10, 0x44, 0xFF, 0xFF}), false)
	f.Add([]byte{ieBSSLoad, 2, 0x01, 0x02}, false)
	f.Add([]byte{}, false)

	f.Fuzz(func(t *testing.T, raw []byte, privacy bool) {
		var fast BeaconIEInfo
		ParseBeaconIEsFast(raw, privacy, &fast)
		full := ParseBeaconIEs(raw, privacy)
		if fast.FingerprintDigest != full.FingerprintDigest {
			t.Fatalf("digest mismatch between fast and full parsers")
		}
		if fast.SecurityLabel != full.SecurityLabel {
			t.Fatalf("SecurityLabel mismatch: %q vs %q", fast.SecurityLabel, full.SecurityLabel)
		}
		_ = EvaluateSecurityGrade(full, false)
	})
}

func BenchmarkParseBeaconIEsFast(b *testing.B) {
	raw := buildFullModernBeacon(0, 14, 160)
	var out BeaconIEInfo
	b.ReportAllocs()
	for b.Loop() {
		ParseBeaconIEsFast(raw, true, &out)
	}
	if out.DSChannel != 6 || !out.IsWPA3 {
		b.Fatalf("unexpected parsed result: %+v", out)
	}
}
