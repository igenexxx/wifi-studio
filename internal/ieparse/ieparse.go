package ieparse

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
)

const (
	// MaxRawIETags caps captured raw IE tag descriptors inside BeaconIEInfo.
	MaxRawIETags  = 32
	maxVendorOUIs = 8
	maxFPBytes    = 384

	ieSSID        uint8 = 0x00
	ieDSParam     uint8 = 0x03
	ieTIM         uint8 = 0x05 // dynamic: excluded from structural fingerprint
	ieCountry     uint8 = 0x07
	ieBSSLoad     uint8 = 0x0B // dynamic: excluded from structural fingerprint
	ieHTCaps      uint8 = 0x2D
	ieRSN         uint8 = 0x30
	ieMobilityDom uint8 = 0x36 // 802.11r
	ieHTOp        uint8 = 0x3D
	ieRMEnabled   uint8 = 0x46 // 802.11k
	ieExtCaps     uint8 = 0x7F // 802.11v bit 19
	ieVHTCaps     uint8 = 0xBF
	ieVHTOp       uint8 = 0xC0
	ieVendorSpec  uint8 = 0xDD
	ieExtension   uint8 = 0xFF

	extHECaps uint8 = 35
	extHEOp   uint8 = 36

	wpsAttrManufacturer uint16 = 0x1021
	wpsAttrModelName    uint16 = 0x1023
	wpsAttrState        uint16 = 0x1044
	wpsAttrAPSetupLock  uint16 = 0x1057
)

// RawIETag summarizes one IEEE 802.11 Information Element header in order.
type RawIETag struct {
	ID        uint8 `json:"id"`
	Len       uint8 `json:"len"`
	FirstByte uint8 `json:"first_byte"`
	IsVendor  bool  `json:"is_vendor,omitzero"`
}

// BeaconIEInfo holds decoded IEEE 802.11 Beacon/Probe Response Information Elements.
type BeaconIEInfo struct {
	SSID           string `json:"ssid,omitempty"`
	HiddenSSID     bool   `json:"hidden_ssid,omitzero"`
	DSChannel      uint8  `json:"ds_channel,omitzero"`
	CountryCode    string `json:"country_code,omitempty"`
	HasHT          bool   `json:"has_ht,omitzero"`
	HasHT40        bool   `json:"has_ht40,omitzero"`
	HasVHT         bool   `json:"has_vht,omitzero"`
	HasHE          bool   `json:"has_he,omitzero"`
	Has80211k      bool   `json:"has_80211k,omitzero"`
	Has80211v      bool   `json:"has_80211v,omitzero"`
	Has80211r      bool   `json:"has_80211r,omitzero"`
	HasBSSLoad     bool   `json:"has_bss_load,omitzero"`
	StationCount   uint16 `json:"station_count,omitzero"`
	ChannelUtilPct uint8  `json:"channel_util_pct,omitzero"`

	IsOpen        bool   `json:"is_open,omitzero"`
	IsWEP         bool   `json:"is_wep,omitzero"`
	IsWPA1        bool   `json:"is_wpa1,omitzero"`
	IsWPA2        bool   `json:"is_wpa2,omitzero"`
	IsWPA3        bool   `json:"is_wpa3,omitzero"`
	IsEnterprise  bool   `json:"is_enterprise,omitzero"`
	PMFCapable    bool   `json:"pmf_capable,omitzero"`
	PMFRequired   bool   `json:"pmf_required,omitzero"`
	HasTKIP       bool   `json:"has_tkip,omitzero"`
	HasCCMP       bool   `json:"has_ccmp,omitzero"`
	SecurityLabel string `json:"security_label,omitempty"`

	WPSPresent    bool   `json:"wps_present,omitzero"`
	WPSConfigured bool   `json:"wps_configured,omitzero"`
	WPSLocked     bool   `json:"wps_locked,omitzero"`
	WPSVendor     string `json:"wps_vendor,omitempty"`
	WPSModel      string `json:"wps_model,omitempty"`

	IECount           uint8                  `json:"ie_count,omitzero"`
	VendorIECount     uint8                  `json:"vendor_ie_count,omitzero"`
	TotalIEBytes      uint16                 `json:"total_ie_bytes,omitzero"`
	RawTags           [MaxRawIETags]RawIETag `json:"raw_tags"`
	VendorOUIs        [maxVendorOUIs][3]byte `json:"vendor_ouis"`
	VendorOUICount    uint8                  `json:"vendor_oui_count,omitzero"`
	FingerprintDigest [8]byte                `json:"-"`
	FingerprintHex    string                 `json:"fingerprint_hex,omitempty"`
}

type textSpan struct {
	off int
	ln  int
}

type ieTextSpans struct {
	ssid      textSpan
	country   textSpan
	wpsVendor textSpan
	wpsModel  textSpan
}

// ParseBeaconIEsFast parses raw IEEE 802.11 Beacon IEs into out with 0 heap allocations.
// It populates all numeric/boolean flags, RawTags, VendorOUIs, SecurityLabel, and FingerprintDigest.
func ParseBeaconIEsFast(raw []byte, privacyCap bool, out *BeaconIEInfo) {
	if out == nil {
		return
	}
	_ = parseBeaconIEsCore(raw, privacyCap, out)
}

// ParseBeaconIEs parses raw IEEE 802.11 Beacon IEs including string fields and FingerprintHex.
func ParseBeaconIEs(raw []byte, privacyCap bool) BeaconIEInfo {
	var info BeaconIEInfo
	spans := parseBeaconIEsCore(raw, privacyCap, &info)
	if spans.ssid.ln > 0 {
		info.SSID = sanitizePrintableBytes(raw[spans.ssid.off : spans.ssid.off+spans.ssid.ln])
	}
	if spans.country.ln == 2 {
		info.CountryCode = sanitizePrintableBytes(raw[spans.country.off : spans.country.off+2])
	}
	if spans.wpsVendor.ln > 0 {
		info.WPSVendor = sanitizePrintableBytes(raw[spans.wpsVendor.off : spans.wpsVendor.off+spans.wpsVendor.ln])
	}
	if spans.wpsModel.ln > 0 {
		info.WPSModel = sanitizePrintableBytes(raw[spans.wpsModel.off : spans.wpsModel.off+spans.wpsModel.ln])
	}
	var hexBuf [16]byte
	hex.Encode(hexBuf[:], info.FingerprintDigest[:])
	info.FingerprintHex = string(hexBuf[:])
	return info
}

func parseBeaconIEsCore(raw []byte, privacyCap bool, out *BeaconIEInfo) ieTextSpans {
	*out = BeaconIEInfo{}
	var spans ieTextSpans
	var fpBuf [maxFPBytes]byte
	fpLen := 0
	seenSSID := false

	out.TotalIEBytes = uint16(min(len(raw), 0xFFFF))
	for pos := 0; pos+2 <= len(raw); {
		id := raw[pos]
		ieLen := int(raw[pos+1])
		bodyStart := pos + 2
		if bodyStart+ieLen > len(raw) {
			break
		}
		body := raw[bodyStart : bodyStart+ieLen]
		pos = bodyStart + ieLen

		recordRawTag(out, id, uint8(ieLen), body)
		fpLen = appendFingerprintToken(fpBuf[:], fpLen, id, uint8(ieLen), body)
		if dispatchIE(id, body, bodyStart, out, &spans) {
			seenSSID = true
		}
	}

	if !seenSSID {
		out.HiddenSSID = true
	}
	finalizeSecurity(out, privacyCap)
	sum := sha256.Sum256(fpBuf[:fpLen])
	copy(out.FingerprintDigest[:], sum[:8])
	return spans
}

func dispatchIE(id uint8, body []byte, bodyStart int, out *BeaconIEInfo, spans *ieTextSpans) bool {
	ieLen := len(body)
	switch id {
	case ieSSID:
		if isAllZero(body) {
			out.HiddenSSID = true
		} else {
			spans.ssid = textSpan{off: bodyStart, ln: ieLen}
		}
		return true
	case ieDSParam:
		if ieLen >= 1 {
			out.DSChannel = body[0]
		}
	case ieCountry:
		if ieLen >= 2 {
			spans.country = textSpan{off: bodyStart, ln: 2}
		}
	case ieBSSLoad:
		parseBSSLoad(body, out)
	case ieHTCaps:
		out.HasHT = true
		if ieLen >= 2 && (binary.LittleEndian.Uint16(body[0:2])&0x0002) != 0 {
			out.HasHT40 = true
		}
	case ieHTOp:
		out.HasHT = true
		if ieLen >= 1 && out.DSChannel == 0 {
			out.DSChannel = body[0]
		}
		if ieLen >= 2 && ((body[1]&0x03) == 1 || (body[1]&0x03) == 3 || (body[1]&0x04) != 0) {
			out.HasHT40 = true
		}
	case ieRSN:
		parseRSNIE(body, out)
	case ieMobilityDom:
		out.Has80211r = true
	case ieRMEnabled:
		out.Has80211k = true
	case ieExtCaps:
		if ieLen >= 3 && (body[2]&0x08) != 0 {
			out.Has80211v = true
		}
	case ieVHTCaps, ieVHTOp:
		out.HasVHT = true
	case ieVendorSpec:
		parseVendorIE(body, bodyStart, out, spans)
	case ieExtension:
		if ieLen >= 1 && (body[0] == extHECaps || body[0] == extHEOp) {
			out.HasHE = true
		}
	}
	return false
}

func recordRawTag(out *BeaconIEInfo, id, ieLen uint8, body []byte) {
	idx := int(out.IECount)
	if out.IECount < 255 {
		out.IECount++
	}
	if idx >= MaxRawIETags {
		return
	}
	var first uint8
	if len(body) > 0 {
		first = body[0]
	}
	out.RawTags[idx] = RawIETag{
		ID:        id,
		Len:       ieLen,
		FirstByte: first,
		IsVendor:  id == ieVendorSpec,
	}
}

func appendFingerprintToken(buf []byte, fpLen int, id, ieLen uint8, body []byte) int {
	// Dynamic per-beacon elements are excluded so fingerprint stays stable across beacons.
	if id == ieTIM || id == ieBSSLoad {
		return fpLen
	}
	need := 2
	if id == ieVendorSpec && len(body) >= 3 {
		need = 5
	} else if id == ieExtension && len(body) >= 1 {
		need = 3
	}
	if fpLen+need > len(buf) {
		return fpLen
	}
	buf[fpLen] = id
	buf[fpLen+1] = ieLen
	fpLen += 2
	if id == ieVendorSpec && len(body) >= 3 {
		buf[fpLen] = body[0]
		buf[fpLen+1] = body[1]
		buf[fpLen+2] = body[2]
		fpLen += 3
	} else if id == ieExtension && len(body) >= 1 {
		buf[fpLen] = body[0]
		fpLen++
	}
	return fpLen
}

func parseBSSLoad(body []byte, out *BeaconIEInfo) {
	if len(body) < 3 {
		return
	}
	out.HasBSSLoad = true
	out.StationCount = binary.LittleEndian.Uint16(body[0:2])
	out.ChannelUtilPct = uint8((uint16(body[2])*100 + 127) / 255)
}

func isAllZero(b []byte) bool {
	if len(b) == 0 {
		return true
	}
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}

func sanitizePrintableBytes(b []byte) string {
	end := len(b)
	for end > 0 && (b[end-1] == 0 || b[end-1] == ' ') {
		end--
	}
	if end == 0 {
		return ""
	}
	out := make([]byte, 0, end)
	for _, c := range b[:end] {
		if c >= 0x20 && c <= 0x7E {
			out = append(out, c)
		}
	}
	return string(out)
}
