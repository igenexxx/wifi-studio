package ui

import (
	"fmt"
	"strings"

	"wifi-studio/internal/fb"
	"wifi-studio/internal/ieparse"
	"wifi-studio/internal/input"
	"wifi-studio/internal/wifiengine"
)

func (a *App) activeForensicsAP() (wifiengine.APSnapshot, bool) {
	if a.IEForensics.TargetBSSID != "" {
		if ap, ok := a.findAPByBSSID(a.IEForensics.TargetBSSID); ok {
			return ap, true
		}
	}
	if len(a.snap.APs) > 0 {
		a.IEForensics.TargetBSSID = a.snap.APs[0].BSSID
		return a.snap.APs[0], true
	}
	return wifiengine.APSnapshot{}, false
}

func (a *App) handleIEForensicsKey(k input.KeyAction) {
	ap, ok := a.activeForensicsAP()
	tagCount := 0
	if ok {
		tagCount = min(int(ap.IE.IECount), ieparse.MaxRawIETags)
	}
	switch k {
	case input.KeyUp:
		if a.IEForensics.Scroll > 0 {
			a.IEForensics.Scroll--
		}
	case input.KeyDown:
		maxRows := tagCount
		if a.IEForensics.ShowAudit && ok {
			maxRows = len(ap.Grade.Findings)
		}
		if a.IEForensics.Scroll+4 < maxRows {
			a.IEForensics.Scroll++
		}
	case input.KeyLeft, input.KeyRight, input.KeySoft5:
		if len(a.snap.APs) == 0 {
			return
		}
		cur := 0
		for i, cand := range a.snap.APs {
			if cand.BSSID == a.IEForensics.TargetBSSID {
				cur = i
				break
			}
		}
		dir := 1
		if k == input.KeyLeft {
			dir = -1
		}
		next := (cur + len(a.snap.APs) + dir) % len(a.snap.APs)
		a.IEForensics.TargetBSSID = a.snap.APs[next].BSSID
		a.IEForensics.Scroll = 0
	case input.KeySoft4, input.KeyTab:
		a.IEForensics.ShowAudit = !a.IEForensics.ShowAudit
		a.IEForensics.Scroll = 0
	case input.KeySoft6:
		if ok {
			a.exportPCAPToast("", ap.BSSID)
		}
	case input.KeySoft7:
		if ok {
			a.lockFoxhuntAP(ap.BSSID)
			a.SetTab(TabFoxhunt)
		}
	case input.KeySoft8:
		a.SetTab(TabHome)
	}
}

func (a *App) drawIEForensics(c *fb.Canvas) {
	ap, ok := a.activeForensicsAP()
	if !ok {
		c.FillRect(14, 52, 292, 54, fb.ColSurface)
		c.DrawRect(14, 52, 292, 54, fb.ColBorder)
		c.DrawTextCentered(160, 74, "No AP selected for 802.11 IE dissection", fb.ColMuted, 1)
		a.drawNavBar(c, [5]string{"AUDIT", "NEXT", "PCAP", "HUNT", "HOME"})
		return
	}

	ie := ap.IE
	gc := gradeCol(ap.Grade.Grade)
	ssid := ap.SSID
	if ssid == "" {
		ssid = "<HIDDEN>"
	}
	// Header strip (y = 19..33).
	c.FillRect(6, 19, 308, 14, fb.ColSurfaceAlt)
	c.DrawRect(6, 19, 308, 14, gc)
	c.DrawText(10, 22, fmt.Sprintf("[%s]", ap.Grade.Grade), gc, 1)
	c.DrawText(32, 22, truncate(asciiClean(ssid), 17), fb.ColCyan, 1)
	c.DrawText(140, 22, fmt.Sprintf("C%02d %ddB", ap.Channel, ap.RSSI), rssiCol(ap.RSSI), 1)
	c.DrawText(206, 22, truncate(ap.BSSID, 17), fb.ColMuted, 1)

	// Dissection summary box (y = 35..81).
	c.FillRect(6, 35, 308, 46, fb.ColSurface)
	c.DrawRect(6, 35, 308, 46, fb.ColBorder)
	pmf := "NO"
	if ie.PMFRequired {
		pmf = "REQ"
	} else if ie.PMFCapable {
		pmf = "CAP"
	}
	c.DrawText(10, 38, truncate(fmt.Sprintf("SEC:%-16s PMF:%-3s SCORE:%d/100",
		asciiClean(ie.SecurityLabel), pmf, ap.Grade.Score), 49), gc, 1)

	wpsTxt, wpsCol := "WPS:NONE", fb.ColMuted
	if ie.WPSPresent {
		if ie.WPSLocked {
			wpsTxt, wpsCol = "WPS:LOCKED", fb.ColEmerald
		} else {
			wpsTxt, wpsCol = "WPS:UNLOCKED!", fb.ColRed
		}
		if ie.WPSVendor != "" || ie.WPSModel != "" {
			wpsTxt += " " + strings.TrimSpace(ie.WPSVendor+" "+ie.WPSModel)
		}
	}
	c.DrawText(10, 49, truncate(asciiClean(wpsTxt), 49), wpsCol, 1)

	bssTxt := fmt.Sprintf("BSS:%d stas (%d%%)", ie.StationCount, ie.ChannelUtilPct)
	if !ie.HasBSSLoad {
		bssTxt = "BSS:n/a"
	}
	phyTxt := formatPHYCapabilities(ie)
	c.DrawText(10, 60, truncate(bssTxt+" | "+phyTxt, 49), fb.ColCyan, 1)
	c.DrawText(10, 71, truncate(fmt.Sprintf("IE FP:%s  IEs:%d (%dB)",
		ie.FingerprintHex, ie.IECount, ie.TotalIEBytes), 49), fb.ColMagenta, 1)

	// Bottom panel (y = 84..140): Raw IE Tag list OR Security Audit Findings.
	c.FillRect(6, 84, 308, 56, fb.ColSurface)
	c.DrawRect(6, 84, 308, 56, fb.ColBorder)
	if a.IEForensics.ShowAudit {
		c.DrawText(10, 87, "SECURITY AUDIT FINDINGS (F/X scroll)", fb.ColAmber, 1)
		c.DrawText(10, 98, truncate(asciiClean(ap.Grade.PlainSummary), 49), gc, 1)
		for i := range min(3, len(ap.Grade.Findings)-a.IEForensics.Scroll) {
			f := ap.Grade.Findings[a.IEForensics.Scroll+i]
			c.DrawText(10, 109+i*10, truncate("- "+asciiClean(f), 49), fb.ColFg, 1)
		}
	} else {
		nTags := min(int(ie.IECount), ieparse.MaxRawIETags)
		c.DrawText(10, 87, fmt.Sprintf("RAW 802.11 IE TAGS (%d/%d) F/X scroll", min(a.IEForensics.Scroll+4, nTags), nTags), fb.ColCyan, 1)
		for i := range min(4, nTags-a.IEForensics.Scroll) {
			idx := a.IEForensics.Scroll + i
			t := ie.RawTags[idx]
			col := fb.ColFg
			if t.ID == 0x30 {
				col = fb.ColEmerald
			} else if t.IsVendor {
				col = fb.ColAmber
			} else if t.ID == 0x0B {
				col = fb.ColCyan
			}
			row := fmt.Sprintf("#%02d 0x%02X %-15s len:%3d b0:0x%02X", idx+1, t.ID, ieTagName(t.ID), t.Len, t.FirstByte)
			c.DrawText(10, 98+i*10, truncate(row, 49), col, 1)
		}
	}

	btn4 := "AUDIT"
	if a.IEForensics.ShowAudit {
		btn4 = "TAGS"
	}
	a.drawNavBarStyled(c, [5]string{btn4, "NEXT", "PCAP", "HUNT", "HOME"}, [5]uint16{fb.ColAmber, fb.ColCyan, fb.ColEmerald, 0, 0})
}

func formatPHYCapabilities(ie ieparse.BeaconIEInfo) string {
	var parts []string
	if ie.HasHE {
		parts = append(parts, "HE")
	} else if ie.HasVHT {
		parts = append(parts, "VHT")
	} else if ie.HasHT40 {
		parts = append(parts, "HT40")
	} else if ie.HasHT {
		parts = append(parts, "HT20")
	}
	kvr := ""
	if ie.Has80211k {
		kvr += "k"
	}
	if ie.Has80211v {
		kvr += "v"
	}
	if ie.Has80211r {
		kvr += "r"
	}
	if kvr != "" {
		parts = append(parts, "11"+kvr)
	}
	if ie.CountryCode != "" {
		parts = append(parts, "CC:"+ie.CountryCode)
	}
	if len(parts) == 0 {
		return "PHY:legacy"
	}
	return "PHY:" + strings.Join(parts, " ")
}

func ieTagName(id uint8) string {
	switch id {
	case 0x00:
		return "SSID"
	case 0x01:
		return "Supp Rates"
	case 0x03:
		return "DS Channel"
	case 0x05:
		return "TIM"
	case 0x07:
		return "Country"
	case 0x0B:
		return "BSS Load"
	case 0x2D:
		return "HT Caps"
	case 0x30:
		return "RSN Security"
	case 0x36:
		return "Mobility 11r"
	case 0x3D:
		return "HT Oper"
	case 0x46:
		return "RM 802.11k"
	case 0x7F:
		return "Ext Caps 11v"
	case 0xBF:
		return "VHT Caps"
	case 0xC0:
		return "VHT Oper"
	case 0xDD:
		return "Vendor Spec"
	case 0xFF:
		return "Ext / HE 11ax"
	default:
		return "802.11 IE"
	}
}
