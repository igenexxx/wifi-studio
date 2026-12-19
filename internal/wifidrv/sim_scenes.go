package wifidrv

import (
	"encoding/binary"
	"time"

	"wifi-studio/internal/ieparse"
)

type simSecMode uint8

const (
	secOpen simSecMode = iota
	secWEP
	secWPA1
	secWPA2NoPMF
	secWPA2PMF
	secWPA2Ent
	secWPA23Trans
	secWPA3PMF
)

type simAPSpec struct {
	bssid       string
	ssid        string
	hidden      bool
	channel     int
	baseRSSI    int
	privacy     bool
	sec         simSecMode
	ht40        bool
	vht         bool
	he          bool
	kvr         bool
	staCount    uint16
	chanUtil    uint8 // 0..255 raw QBSS load
	wps         bool
	wpsLocked   bool
	wpsVendor   string
	wpsModel    string
	vendorOUI   [3]byte
	country     string
}

func sceneConnectionMeta(scene SimScene) (ssid, bssid, gwIP, gwMAC string) {
	switch scene {
	case SceneEvilTwinAttack:
		return "CorpWiFi", "74:83:C2:10:20:01", "10.0.0.1", "74:83:C2:10:20:01"
	case SceneHotelSpyCam:
		return "GrandHotel_Guest", "00:1A:A1:22:33:01", "172.16.0.1", "00:1A:A1:22:33:01"
	case SceneMotionTripwireWalk, SceneCleanHome:
		return "HomeStudio_WiFi", "04:D4:C4:11:22:33", "192.168.1.1", "04:D4:C4:11:22:33"
	case SceneCongestedCh6:
		return "Apt4B_Router", "50:C7:BF:06:06:01", "192.168.1.1", "50:C7:BF:06:06:01"
	default:
		return "StudioLab_Corp", "74:83:C2:AA:BB:01", "192.168.1.1", "74:83:C2:AA:BB:01"
	}
}

func sceneAPSpecs(scene SimScene) []simAPSpec {
	switch scene {
	case SceneEvilTwinAttack:
		return []simAPSpec{
			{bssid: "74:83:C2:10:20:01", ssid: "CorpWiFi", channel: 6, baseRSSI: -56, privacy: true, sec: secWPA2Ent, ht40: true, vht: true, he: true, kvr: true, staCount: 18, chanUtil: 92, vendorOUI: [3]byte{0x74, 0x83, 0xC2}, country: "US"},
			// Rogue Evil Twin: locally administered MAC, minimal hostapd IEs, open/clone SSID, stronger RSSI!
			{bssid: "DE:AD:BE:EF:66:01", ssid: "CorpWiFi", channel: 6, baseRSSI: -39, privacy: false, sec: secOpen, staCount: 1, chanUtil: 15, country: "US"},
			{bssid: "50:FF:20:44:55:01", ssid: "Cafe_WPA3", channel: 1, baseRSSI: -64, privacy: true, sec: secWPA3PMF, he: true, staCount: 5, chanUtil: 40, vendorOUI: [3]byte{0x50, 0xFF, 0x20}, country: "US"},
			{bssid: "04:D4:C4:77:88:01", ssid: "Neighbor_24", channel: 11, baseRSSI: -74, privacy: true, sec: secWPA2PMF, staCount: 7, chanUtil: 55, vendorOUI: [3]byte{0x04, 0xD4, 0xC4}, country: "US"},
		}
	case SceneHotelSpyCam:
		return []simAPSpec{
			{bssid: "00:1A:A1:22:33:01", ssid: "GrandHotel_Guest", channel: 1, baseRSSI: -51, privacy: true, sec: secWPA2NoPMF, kvr: true, staCount: 34, chanUtil: 140, vendorOUI: [3]byte{0x00, 0x1A, 0xA1}, country: "US"},
			{bssid: "44:19:B6:90:12:34", ssid: "IPC_Room412", channel: 6, baseRSSI: -44, privacy: true, sec: secWPA2NoPMF, wps: true, wpsLocked: false, wpsVendor: "Hikvision", wpsModel: "DS-2CD2", vendorOUI: [3]byte{0x44, 0x19, 0xB6}, country: "CN"},
			{bssid: "24:0A:C4:FE:ED:01", ssid: "", hidden: true, channel: 6, baseRSSI: -46, privacy: false, sec: secOpen, vendorOUI: [3]byte{0x24, 0x0A, 0xC4}, country: "US"},
			{bssid: "EC:71:DB:12:34:56", ssid: "Reolink_Cam", channel: 11, baseRSSI: -67, privacy: true, sec: secWPA2NoPMF, vendorOUI: [3]byte{0xEC, 0x71, 0xDB}, country: "US"},
		}
	case SceneMotionTripwireWalk:
		return []simAPSpec{
			{bssid: "04:D4:C4:11:22:33", ssid: "HomeStudio_WiFi", channel: 6, baseRSSI: -55, privacy: true, sec: secWPA3PMF, ht40: true, he: true, staCount: 6, chanUtil: 35, vendorOUI: [3]byte{0x04, 0xD4, 0xC4}, country: "US"},
			{bssid: "50:DE:06:12:34:56", ssid: "Hallway_Mesh", channel: 1, baseRSSI: -66, privacy: true, sec: secWPA23Trans, kvr: true, staCount: 3, chanUtil: 22, vendorOUI: [3]byte{0x50, 0xDE, 0x06}, country: "US"},
		}
	case SceneCongestedCh6:
		return []simAPSpec{
			{bssid: "50:C7:BF:06:06:01", ssid: "Apt4B_Router", channel: 6, baseRSSI: -52, privacy: true, sec: secWPA2NoPMF, ht40: true, staCount: 14, chanUtil: 220, wps: true, wpsLocked: false, wpsVendor: "TP-Link", wpsModel: "Archer C6", vendorOUI: [3]byte{0x50, 0xC7, 0xBF}, country: "US"},
			{bssid: "A0:04:60:06:06:02", ssid: "NETGEAR_4A", channel: 6, baseRSSI: -58, privacy: true, sec: secWPA2NoPMF, ht40: true, staCount: 11, chanUtil: 215, vendorOUI: [3]byte{0xA0, 0x04, 0x60}, country: "US"},
			{bssid: "64:CC:2E:06:06:03", ssid: "MiRouter_5F", channel: 5, baseRSSI: -61, privacy: true, sec: secWPA2PMF, staCount: 9, chanUtil: 198, vendorOUI: [3]byte{0x64, 0xCC, 0x2E}, country: "US"},
			{bssid: "E8:F1:B0:06:06:04", ssid: "ISP_Box_77", channel: 7, baseRSSI: -63, privacy: true, sec: secWPA2NoPMF, ht40: true, staCount: 16, chanUtil: 230, vendorOUI: [3]byte{0xE8, 0xF1, 0xB0}, country: "US"},
			{bssid: "00:E0:FC:06:06:05", ssid: "Huawei_3C", channel: 6, baseRSSI: -66, privacy: true, sec: secWPA1, staCount: 8, chanUtil: 205, vendorOUI: [3]byte{0x00, 0xE0, 0xFC}, country: "US"},
			{bssid: "C4:04:15:06:06:06", ssid: "Apt6D_24G", channel: 6, baseRSSI: -70, privacy: true, sec: secWPA2NoPMF, staCount: 10, chanUtil: 210, vendorOUI: [3]byte{0xC4, 0x04, 0x15}, country: "US"},
			{bssid: "4C:5E:0C:01:01:01", ssid: "QuietCh1_AP", channel: 1, baseRSSI: -79, privacy: true, sec: secWPA3PMF, staCount: 2, chanUtil: 18, vendorOUI: [3]byte{0x4C, 0x5E, 0x0C}, country: "US"},
		}
	case SceneCleanHome:
		return []simAPSpec{
			{bssid: "04:D4:C4:11:22:33", ssid: "HomeStudio_WiFi", channel: 1, baseRSSI: -48, privacy: true, sec: secWPA3PMF, he: true, kvr: true, staCount: 5, chanUtil: 20, vendorOUI: [3]byte{0x04, 0xD4, 0xC4}, country: "US"},
			{bssid: "50:DE:06:99:88:77", ssid: "HomeStudio_Mesh", channel: 11, baseRSSI: -62, privacy: true, sec: secWPA3PMF, he: true, kvr: true, staCount: 2, chanUtil: 15, vendorOUI: [3]byte{0x50, 0xDE, 0x06}, country: "US"},
		}
	default: // SceneOfficeMix
		return []simAPSpec{
			{bssid: "74:83:C2:AA:BB:01", ssid: "StudioLab_Corp", channel: 1, baseRSSI: -49, privacy: true, sec: secWPA2Ent, ht40: true, vht: true, he: true, kvr: true, staCount: 15, chanUtil: 78, vendorOUI: [3]byte{0x74, 0x83, 0xC2}, country: "US"},
			{bssid: "04:D4:C4:AA:BB:02", ssid: "StudioLab_WPA3", channel: 6, baseRSSI: -53, privacy: true, sec: secWPA3PMF, he: true, kvr: true, staCount: 8, chanUtil: 52, vendorOUI: [3]byte{0x04, 0xD4, 0xC4}, country: "US"},
			{bssid: "50:C7:BF:AA:BB:03", ssid: "Lobby_Guest", channel: 6, baseRSSI: -61, privacy: false, sec: secOpen, staCount: 12, chanUtil: 88, vendorOUI: [3]byte{0x50, 0xC7, 0xBF}, country: "US"},
			{bssid: "A0:04:60:AA:BB:04", ssid: "Legacy_Office", channel: 11, baseRSSI: -68, privacy: true, sec: secWPA2NoPMF, wps: true, wpsLocked: false, wpsVendor: "Netgear", wpsModel: "R6400", staCount: 4, chanUtil: 36, vendorOUI: [3]byte{0xA0, 0x04, 0x60}, country: "US"},
			{bssid: "24:0A:C4:AA:BB:05", ssid: "ESP32_SensorAP", channel: 11, baseRSSI: -72, privacy: true, sec: secWPA2NoPMF, staCount: 1, chanUtil: 14, vendorOUI: [3]byte{0x24, 0x0A, 0xC4}, country: "US"},
			{bssid: "00:1E:0B:AA:BB:06", ssid: "HP-Setup-LaserJet", channel: 1, baseRSSI: -76, privacy: true, sec: secWEP, staCount: 0, chanUtil: 10, vendorOUI: [3]byte{0x00, 0x1E, 0x0B}, country: "US"},
		}
	}
}

func sceneLANHosts(scene SimScene, now time.Time) []LANHost {
	_, _, gwIP, gwMAC := sceneConnectionMeta(scene)
	hosts := []LANHost{
		{IP: gwIP, MAC: gwMAC, Vendor: ieparse.LookupOUI(gwMAC).Vendor, Hostname: "gateway.local", State: "REACHABLE", IsGateway: true, Services: []string{"_http._tcp", "_ssh._tcp"}, RoleTag: "[RTR]", FirstSeen: now, LastSeen: now},
		{IP: "192.168.1.48", MAC: "2C:CF:67:AA:10:01", Vendor: "Raspberry Pi", Hostname: "cardputer-zero.local", State: "REACHABLE", Services: []string{"_ssh._tcp"}, RoleTag: "[DEV]", FirstSeen: now, LastSeen: now},
	}
	switch scene {
	case SceneHotelSpyCam:
		hosts = append(hosts,
			LANHost{IP: "172.16.0.42", MAC: "44:19:B6:90:12:34", Vendor: "Hikvision", Hostname: "ipcam-412.local", State: "REACHABLE", Services: []string{"_rtsp._tcp", "_http._tcp"}, RoleTag: "[CAM]", FirstSeen: now, LastSeen: now},
			LANHost{IP: "172.16.0.55", MAC: "24:0A:C4:FE:ED:01", Vendor: "Espressif", Hostname: "esp32-cam.local", State: "REACHABLE", Services: []string{"_esphome._tcp"}, RoleTag: "[IOT]", FirstSeen: now, LastSeen: now},
		)
	default:
		hosts = append(hosts,
			LANHost{IP: "192.168.1.20", MAC: "00:1E:0B:33:44:55", Vendor: "HP", Hostname: "hp-laserjet.local", State: "REACHABLE", Services: []string{"_ipp._tcp"}, RoleTag: "[PRT]", FirstSeen: now, LastSeen: now},
			LANHost{IP: "192.168.1.31", MAC: "E8:DB:84:12:34:56", Vendor: "Shelly", Hostname: "shelly-plug.local", State: "STALE", Services: []string{"_http._tcp", "_esphome._tcp"}, RoleTag: "[IOT]", FirstSeen: now, LastSeen: now},
			LANHost{IP: "192.168.1.60", MAC: "F0:18:98:AA:BB:CC", Vendor: "Apple", Hostname: "macbook-pro.local", State: "REACHABLE", Services: []string{"_airplay._tcp"}, RoleTag: "[DEV]", FirstSeen: now, LastSeen: now},
		)
	}
	return hosts
}

func buildSimBeaconIEs(sp simAPSpec, dtimTick uint8) []byte {
	var raw []byte
	add := func(id byte, body []byte) {
		raw = append(raw, id, byte(len(body)))
		raw = append(raw, body...)
	}

	if sp.hidden {
		add(0x00, nil)
	} else {
		add(0x00, []byte(sp.ssid))
	}
	add(0x01, []byte{0x82, 0x84, 0x8B, 0x96, 0x0C, 0x12, 0x18, 0x24}) // Supported Rates
	add(0x03, []byte{byte(sp.channel)})                               // DS Param Set
	add(0x05, []byte{dtimTick % 3, 2, 0, 0})                          // Dynamic TIM
	if len(sp.country) == 2 {
		add(0x07, []byte{sp.country[0], sp.country[1], ' ', 1, 11, 20})
	}
	if sp.staCount > 0 || sp.chanUtil > 0 {
		var bss [5]byte
		binary.LittleEndian.PutUint16(bss[0:2], sp.staCount)
		bss[2] = sp.chanUtil
		add(0x0B, bss[:])
	}

	htCaps := uint16(0x016C)
	if sp.ht40 {
		htCaps |= 0x0002
	}
	var htBuf [4]byte
	binary.LittleEndian.PutUint16(htBuf[0:2], htCaps)
	add(0x2D, htBuf[:])
	if sp.ht40 {
		add(0x3D, []byte{byte(sp.channel), 0x05})
	}
	if rsn := buildSimRSN(sp.sec); len(rsn) > 0 {
		add(0x30, rsn)
	}
	if sp.sec == secWPA1 {
		add(0xDD, []byte{
			0x00, 0x50, 0xF2, 0x01, 0x01, 0x00,
			0x00, 0x50, 0xF2, 0x02,
			0x01, 0x00, 0x00, 0x50, 0xF2, 0x02,
			0x01, 0x00, 0x00, 0x50, 0xF2, 0x02,
		})
	}
	if sp.kvr {
		add(0x36, []byte{0x10, 0x20, 0x01}) // 802.11r
		add(0x46, []byte{0x73, 0, 0, 0, 0}) // 802.11k
		add(0x7F, []byte{0x04, 0, 0x08, 0}) // 802.11v
	}
	if sp.vht {
		add(0xBF, []byte{0x32, 0, 0, 0})
	}
	if sp.he {
		add(0xFF, []byte{35, 0x01, 0x02})
	}
	if sp.wps {
		add(0xDD, buildSimWPSBody(sp.wpsLocked, sp.wpsVendor, sp.wpsModel))
	}
	if sp.vendorOUI != [3]byte{} {
		add(0xDD, []byte{sp.vendorOUI[0], sp.vendorOUI[1], sp.vendorOUI[2], 0x01, 0x00})
	}
	return raw
}

func buildSimRSN(sec simSecMode) []byte {
	var akms []byte
	var caps uint16
	switch sec {
	case secWPA2NoPMF:
		akms, caps = []byte{2}, 0x0000
	case secWPA2PMF:
		akms, caps = []byte{2}, 0x0080
	case secWPA2Ent:
		akms, caps = []byte{1}, 0x0080
	case secWPA23Trans:
		akms, caps = []byte{2, 8}, 0x0080
	case secWPA3PMF:
		akms, caps = []byte{8}, 0x00C0
	default:
		return nil
	}
	b := []byte{0x01, 0x00, 0x00, 0x0F, 0xAC, 0x04, 0x01, 0x00, 0x00, 0x0F, 0xAC, 0x04}
	b = binary.LittleEndian.AppendUint16(b, uint16(len(akms)))
	for _, a := range akms {
		b = append(b, 0x00, 0x0F, 0xAC, a)
	}
	return binary.LittleEndian.AppendUint16(b, caps)
}

func buildSimWPSBody(locked bool, vendor, model string) []byte {
	b := []byte{0x00, 0x50, 0xF2, 0x04}
	addAttr := func(t uint16, v []byte) {
		b = binary.BigEndian.AppendUint16(b, t)
		b = binary.BigEndian.AppendUint16(b, uint16(len(v)))
		b = append(b, v...)
	}
	addAttr(0x1044, []byte{0x02}) // Configured
	lockVal := byte(0x00)
	if locked {
		lockVal = 0x01
	}
	addAttr(0x1057, []byte{lockVal})
	if vendor != "" {
		addAttr(0x1021, []byte(vendor))
	}
	if model != "" {
		addAttr(0x1023, []byte(model))
	}
	return b
}
