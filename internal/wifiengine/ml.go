package wifiengine

import (
	"strings"

	"wifi-studio/internal/ieparse"
	"wifi-studio/internal/wifidrv"
	"wifi-studio/internal/wifiml"
)

func (e *Engine) buildAPSnapshotLocked(ap wifidrv.APRecord) APSnapshot {
	zone, distM := ClassifyProximity(ap.RSSI)
	var feat wifiml.APFeatureInput
	fillAPFeatureInput(&feat, ap)
	wifiml.ExtractAPFeatures(&feat, &e.ml.rawIEBuf, &e.ml.tabBuf)

	var apRes wifiml.APResult
	if e.deps.suite != nil && e.deps.suite.APNet != nil {
		apRes = wifiml.InferAP(e.deps.suite.APNet, &e.ml.apWS, &e.ml.rawIEBuf, &e.ml.tabBuf)
	} else {
		apRes = fallbackClassifyAP(ap)
	}

	var threatRes wifiml.ThreatResult
	if e.deps.suite != nil && e.deps.suite.ThreatAE != nil {
		threatRes = wifiml.InferThreat(e.deps.suite.ThreatAE, &e.ml.threatWS, &e.ml.tabBuf)
	} else {
		threatRes = fallbackThreatScore(ap)
	}

	snap := APSnapshot{
		APRecord:      ap,
		ProximityZone: zone,
		EstDistanceM:  distM,
		APClass:       apRes,
		Threat:        threatRes,
	}
	snap.HumanLabel = HumanizeAP(snap)
	return snap
}

func fillAPFeatureInput(out *wifiml.APFeatureInput, ap wifidrv.APRecord) {
	out.RSSI = ap.RSSI
	out.Channel = ap.Channel
	out.BeaconIntervalTU = ap.BeaconInterval
	out.OUICategory = uint8(ap.OUICat)
	out.LocallyAdminMAC = ieparse.IsLocallyAdminMAC(ap.BSSID)
	out.HasHT = ap.IE.HasHT
	out.HasHT40 = ap.IE.HasHT40
	out.HasVHT = ap.IE.HasVHT
	out.HasHE = ap.IE.HasHE
	out.IsOpen = ap.IE.IsOpen
	out.IsWEP = ap.IE.IsWEP
	out.IsWPA1 = ap.IE.IsWPA1
	out.IsWPA2 = ap.IE.IsWPA2
	out.IsWPA3 = ap.IE.IsWPA3
	out.IsEnterprise = ap.IE.IsEnterprise
	out.PMFCapable = ap.IE.PMFCapable
	out.PMFRequired = ap.IE.PMFRequired
	out.WPSPresent = ap.IE.WPSPresent
	out.WPSUnlocked = ap.IE.WPSPresent && !ap.IE.WPSLocked
	out.HasBSSLoad = ap.IE.HasBSSLoad
	out.StationCount = ap.IE.StationCount
	out.ChannelUtilPct = ap.IE.ChannelUtilPct
	out.Has80211k = ap.IE.Has80211k
	out.Has80211v = ap.IE.Has80211v
	out.Has80211r = ap.IE.Has80211r
	out.HasCountryIE = ap.IE.CountryCode != ""
	out.HiddenSSID = ap.IE.HiddenSSID
	out.SSIDLen = len(ap.SSID)
	out.TotalIEBytes = ap.IE.TotalIEBytes
	out.IECount = ap.IE.IECount
	out.VendorIECount = ap.IE.VendorIECount
	n := min(int(ap.IE.IECount), wifiml.APRawLen)
	for i := range n {
		rt := ap.IE.RawTags[i]
		out.RawTags[i] = wifiml.RawTagSlot{
			ID:        rt.ID,
			Len:       rt.Len,
			FirstByte: rt.FirstByte,
			IsVendor:  rt.IsVendor,
		}
	}
}

func fallbackClassifyAP(ap wifidrv.APRecord) wifiml.APResult {
	idx, label := 13, "Unknown_AP"
	switch ap.OUICat {
	case ieparse.OUICatConsumerRouter:
		idx, label = 0, "Consumer_Router"
	case ieparse.OUICatEnterprise:
		idx, label = 1, "Enterprise_AP"
	case ieparse.OUICatMesh:
		idx, label = 2, "Mesh_Node"
	case ieparse.OUICatISP:
		idx, label = 3, "ISP_Gateway"
	case ieparse.OUICatApplePhone:
		idx, label = 4, "iOS_Hotspot"
	case ieparse.OUICatAndroidPhone:
		idx, label = 5, "Android_Hotspot"
	case ieparse.OUICatIPCamera:
		idx, label = 6, "IP_Camera_NVR"
	case ieparse.OUICatIoTESP:
		idx, label = 7, "IoT_SoftAP"
	case ieparse.OUICatPrinter:
		idx, label = 8, "Printer_Direct"
	case ieparse.OUICatCarDrone:
		idx, label = 9, "Car_WiFi"
	default:
		if ieparse.IsLocallyAdminMAC(ap.BSSID) && ap.IE.IsOpen {
			idx, label = 11, "Rogue_Hostapd"
		} else if ap.IE.IsEnterprise {
			idx, label = 1, "Enterprise_AP"
		}
	}
	if strings.Contains(strings.ToLower(ap.SSID), "drone") || strings.EqualFold(ap.Vendor, "DJI") {
		idx, label = 10, "Drone_FPV"
	}
	return wifiml.APResult{ClassIdx: idx, Label: label, Confidence: 0.72, Valid: true}
}

func fallbackThreatScore(ap wifidrv.APRecord) wifiml.ThreatResult {
	switch {
	case ieparse.IsLocallyAdminMAC(ap.BSSID) && ap.IE.IsOpen && ap.IE.IECount <= 8:
		return wifiml.ThreatResult{
			MSE: 0.08, AnomalyZ: 3.6, IsAnomaly: true, FaultIdx: 2,
			FaultReason: "Suspicious hostapd/ESP32 IE or spoofed MAC", Valid: true,
		}
	case ap.IE.IsWEP:
		return wifiml.ThreatResult{
			MSE: 0.04, AnomalyZ: 2.4, IsAnomaly: false, FaultIdx: 0,
			FaultReason: "Security downgrade / open or legacy cipher", Valid: true,
		}
	case ap.IE.WPSPresent && !ap.IE.WPSLocked:
		return wifiml.ThreatResult{
			MSE: 0.03, AnomalyZ: 1.9, IsAnomaly: false, FaultIdx: 1,
			FaultReason: "Unlocked WPS PIN vulnerability", Valid: true,
		}
	default:
		return wifiml.ThreatResult{
			MSE: 0.008, AnomalyZ: 0.4, IsAnomaly: false, FaultIdx: 3,
			FaultReason: "RF band/capability or BSS load anomaly", Valid: true,
		}
	}
}
