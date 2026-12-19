package ieparse

import "encoding/binary"

func parseRSNIE(body []byte, out *BeaconIEInfo) {
	if len(body) < 2 || binary.LittleEndian.Uint16(body[0:2]) != 1 {
		return
	}
	pos := 2
	if pos+4 > len(body) {
		return
	}
	classifyRSNCipher(body[pos:pos+4], out)
	pos += 4

	if pos+2 > len(body) {
		return
	}
	pairwiseCount := int(binary.LittleEndian.Uint16(body[pos : pos+2]))
	pos += 2
	for range pairwiseCount {
		if pos+4 > len(body) {
			return
		}
		classifyRSNCipher(body[pos:pos+4], out)
		pos += 4
	}

	if pos+2 > len(body) {
		return
	}
	akmCount := int(binary.LittleEndian.Uint16(body[pos : pos+2]))
	pos += 2
	for range akmCount {
		if pos+4 > len(body) {
			return
		}
		classifyRSNAKM(body[pos:pos+4], out)
		pos += 4
	}

	if pos+2 <= len(body) {
		caps := binary.LittleEndian.Uint16(body[pos : pos+2])
		out.PMFRequired = (caps & 0x0040) != 0
		out.PMFCapable = (caps & 0x0080) != 0
	}
}

func classifyRSNCipher(suite []byte, out *BeaconIEInfo) {
	if suite[0] != 0x00 || suite[1] != 0x0F || suite[2] != 0xAC {
		return
	}
	switch suite[3] {
	case 2:
		out.HasTKIP = true
	case 4, 8, 9, 10:
		out.HasCCMP = true
	}
}

func classifyRSNAKM(suite []byte, out *BeaconIEInfo) {
	if suite[0] != 0x00 || suite[1] != 0x0F || suite[2] != 0xAC {
		return
	}
	switch suite[3] {
	case 1, 5, 11, 12:
		out.IsEnterprise = true
		out.IsWPA2 = true
	case 3, 13:
		out.IsEnterprise = true
		out.IsWPA2 = true
		out.Has80211r = true
	case 2, 6:
		out.IsWPA2 = true
	case 4:
		out.IsWPA2 = true
		out.Has80211r = true
	case 8, 18, 24:
		out.IsWPA3 = true
	case 9:
		out.IsWPA3 = true
		out.Has80211r = true
	}
}

func parseVendorIE(body []byte, bodyStart int, out *BeaconIEInfo, spans *ieTextSpans) {
	if out.VendorIECount < 255 {
		out.VendorIECount++
	}
	if len(body) < 3 {
		return
	}
	oui := [3]byte{body[0], body[1], body[2]}
	recordVendorOUI(out, oui)

	// Microsoft OUI 00:50:F2 carries WPA1 (type 0x01) and WPS (type 0x04).
	if oui != [3]byte{0x00, 0x50, 0xF2} || len(body) < 4 {
		return
	}
	switch body[3] {
	case 0x01:
		parseWPA1IE(body[4:], out)
	case 0x04:
		parseWPSTLVs(body[4:], bodyStart+4, out, spans)
	}
}

func recordVendorOUI(out *BeaconIEInfo, oui [3]byte) {
	for i := range int(out.VendorOUICount) {
		if out.VendorOUIs[i] == oui {
			return
		}
	}
	if int(out.VendorOUICount) < maxVendorOUIs {
		out.VendorOUIs[out.VendorOUICount] = oui
		out.VendorOUICount++
	}
}

func parseWPA1IE(body []byte, out *BeaconIEInfo) {
	if len(body) < 6 || binary.LittleEndian.Uint16(body[0:2]) != 1 {
		return
	}
	out.IsWPA1 = true
	pos := 2
	classifyWPACipher(body[pos:pos+4], out)
	pos += 4
	if pos+2 > len(body) {
		return
	}
	uCount := int(binary.LittleEndian.Uint16(body[pos : pos+2]))
	pos += 2
	for range uCount {
		if pos+4 > len(body) {
			return
		}
		classifyWPACipher(body[pos:pos+4], out)
		pos += 4
	}
	if pos+2 > len(body) {
		return
	}
	aCount := int(binary.LittleEndian.Uint16(body[pos : pos+2]))
	pos += 2
	for range aCount {
		if pos+4 > len(body) {
			return
		}
		if body[pos] == 0x00 && body[pos+1] == 0x50 && body[pos+2] == 0xF2 && body[pos+3] == 1 {
			out.IsEnterprise = true
		}
		pos += 4
	}
}

func classifyWPACipher(suite []byte, out *BeaconIEInfo) {
	if suite[0] != 0x00 || suite[1] != 0x50 || suite[2] != 0xF2 {
		return
	}
	switch suite[3] {
	case 2:
		out.HasTKIP = true
	case 4:
		out.HasCCMP = true
	}
}

func parseWPSTLVs(body []byte, baseOff int, out *BeaconIEInfo, spans *ieTextSpans) {
	out.WPSPresent = true
	for pos := 0; pos+4 <= len(body); {
		attrType := binary.BigEndian.Uint16(body[pos : pos+2])
		attrLen := int(binary.BigEndian.Uint16(body[pos+2 : pos+4]))
		valStart := pos + 4
		if valStart+attrLen > len(body) {
			break
		}
		val := body[valStart : valStart+attrLen]
		switch attrType {
		case wpsAttrState:
			if attrLen >= 1 && val[0] == 0x02 {
				out.WPSConfigured = true
			}
		case wpsAttrAPSetupLock:
			if attrLen >= 1 && val[0] == 0x01 {
				out.WPSLocked = true
			}
		case wpsAttrManufacturer:
			if attrLen > 0 {
				spans.wpsVendor = textSpan{off: baseOff + valStart, ln: attrLen}
			}
		case wpsAttrModelName:
			if attrLen > 0 {
				spans.wpsModel = textSpan{off: baseOff + valStart, ln: attrLen}
			}
		}
		pos = valStart + attrLen
	}
}

func finalizeSecurity(out *BeaconIEInfo, privacyCap bool) {
	if !out.IsWPA1 && !out.IsWPA2 && !out.IsWPA3 {
		if privacyCap {
			out.IsWEP = true
		} else {
			out.IsOpen = true
		}
	}
	switch {
	case out.IsWPA3 && out.IsWPA2:
		out.SecurityLabel = "WPA2/3"
	case out.IsWPA3:
		out.SecurityLabel = "WPA3"
	case out.IsWPA2 && out.IsEnterprise:
		out.SecurityLabel = "WPA2-ENT"
	case out.IsWPA2:
		out.SecurityLabel = "WPA2"
	case out.IsWPA1:
		out.SecurityLabel = "WPA1"
	case out.IsWEP:
		out.SecurityLabel = "WEP"
	default:
		out.SecurityLabel = "OPEN"
	}
}
