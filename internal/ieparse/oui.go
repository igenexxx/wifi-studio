package ieparse

// OUICategory classifies a Wi-Fi device manufacturer by common RF & LAN role.
type OUICategory uint8

const (
	OUICatUnknown        OUICategory = 0
	OUICatConsumerRouter OUICategory = 1
	OUICatEnterprise     OUICategory = 2
	OUICatMesh           OUICategory = 3
	OUICatISP            OUICategory = 4
	OUICatApplePhone     OUICategory = 5
	OUICatAndroidPhone   OUICategory = 6
	OUICatIPCamera       OUICategory = 7
	OUICatIoTESP         OUICategory = 8
	OUICatPrinter        OUICategory = 9
	OUICatCarDrone       OUICategory = 10
)

// String returns a human-readable category label.
func (c OUICategory) String() string {
	switch c {
	case OUICatConsumerRouter:
		return "Consumer Router"
	case OUICatEnterprise:
		return "Enterprise AP"
	case OUICatMesh:
		return "Mesh Wi-Fi"
	case OUICatISP:
		return "ISP Gateway"
	case OUICatApplePhone:
		return "Apple"
	case OUICatAndroidPhone:
		return "Android"
	case OUICatIPCamera:
		return "IP Camera"
	case OUICatIoTESP:
		return "IoT / ESP"
	case OUICatPrinter:
		return "Printer"
	case OUICatCarDrone:
		return "Vehicle / Drone"
	default:
		return "Unknown"
	}
}

// OUIInfo describes a vendor and role classification resolved from a 24-bit IEEE OUI.
type OUIInfo struct {
	Vendor   string      `json:"vendor"`
	Category OUICategory `json:"category"`
	IsCamera bool        `json:"is_camera,omitzero"`
	IsIoT    bool        `json:"is_iot,omitzero"`
}

// LookupOUI resolves a MAC address (colon, dash, or bare hex) into OUIInfo.
func LookupOUI(mac string) OUIInfo {
	prefix, ok := parseOUIPrefix(mac)
	if !ok {
		return OUIInfo{Vendor: "Unknown", Category: OUICatUnknown}
	}
	if info, found := ouiTable[prefix]; found {
		return info
	}
	if (prefix[0] & 0x02) != 0 {
		return OUIInfo{Vendor: "Randomized/Local", Category: OUICatUnknown}
	}
	return OUIInfo{Vendor: "Unknown", Category: OUICatUnknown}
}

// IsLocallyAdminMAC reports whether bit 1 (0x02) of the first MAC octet is set.
func IsLocallyAdminMAC(mac string) bool {
	prefix, ok := parseOUIPrefix(mac)
	if !ok {
		return false
	}
	return (prefix[0] & 0x02) != 0
}

func parseOUIPrefix(mac string) ([3]byte, bool) {
	var out [3]byte
	var nibbles [6]byte
	n := 0
	for i := 0; i < len(mac) && n < 6; i++ {
		ch := mac[i]
		if ch == ':' || ch == '-' || ch == '.' || ch == ' ' {
			continue
		}
		v, ok := hexNibble(ch)
		if !ok {
			return out, false
		}
		nibbles[n] = v
		n++
	}
	if n < 6 {
		return out, false
	}
	out[0] = (nibbles[0] << 4) | nibbles[1]
	out[1] = (nibbles[2] << 4) | nibbles[3]
	out[2] = (nibbles[4] << 4) | nibbles[5]
	return out, true
}

func hexNibble(ch byte) (byte, bool) {
	switch {
	case ch >= '0' && ch <= '9':
		return ch - '0', true
	case ch >= 'a' && ch <= 'f':
		return ch - 'a' + 10, true
	case ch >= 'A' && ch <= 'F':
		return ch - 'A' + 10, true
	default:
		return 0, false
	}
}

// Curated 95+ high-signal IEEE Wi-Fi OUI assignments across routers, enterprise APs,
// mesh systems, ISP gateways, mobile devices, IP cameras, IoT chips, printers, and drones.
var ouiTable = map[[3]byte]OUIInfo{
	// Consumer Routers (TP-Link, ASUS, Netgear, Xiaomi, Keenetic, MikroTik, GL.iNet, D-Link, Linksys)
	{0x50, 0xC7, 0xBF}: {Vendor: "TP-Link", Category: OUICatConsumerRouter},
	{0xC0, 0x06, 0xC3}: {Vendor: "TP-Link", Category: OUICatConsumerRouter},
	{0x98, 0xDA, 0xC4}: {Vendor: "TP-Link", Category: OUICatConsumerRouter},
	{0x14, 0xCC, 0x20}: {Vendor: "TP-Link", Category: OUICatConsumerRouter},
	{0xB0, 0x95, 0x75}: {Vendor: "TP-Link", Category: OUICatConsumerRouter},
	{0x04, 0xD4, 0xC4}: {Vendor: "ASUS", Category: OUICatConsumerRouter},
	{0x1C, 0x87, 0x2C}: {Vendor: "ASUS", Category: OUICatConsumerRouter},
	{0x2C, 0xFD, 0xA1}: {Vendor: "ASUS", Category: OUICatConsumerRouter},
	{0xF0, 0x2F, 0x74}: {Vendor: "ASUS", Category: OUICatConsumerRouter},
	{0xA0, 0x04, 0x60}: {Vendor: "Netgear", Category: OUICatConsumerRouter},
	{0xC4, 0x04, 0x15}: {Vendor: "Netgear", Category: OUICatConsumerRouter},
	{0x28, 0xC6, 0x8E}: {Vendor: "Netgear", Category: OUICatConsumerRouter},
	{0xB0, 0x7F, 0xB9}: {Vendor: "Netgear", Category: OUICatConsumerRouter},
	{0x64, 0xCC, 0x2E}: {Vendor: "Xiaomi", Category: OUICatConsumerRouter},
	{0x50, 0xEC, 0x50}: {Vendor: "Xiaomi", Category: OUICatConsumerRouter},
	{0x28, 0x6C, 0x07}: {Vendor: "Xiaomi", Category: OUICatConsumerRouter},
	{0x78, 0x11, 0xDC}: {Vendor: "Xiaomi", Category: OUICatConsumerRouter},
	{0x50, 0xFF, 0x20}: {Vendor: "Keenetic", Category: OUICatConsumerRouter},
	{0xE8, 0x28, 0xC1}: {Vendor: "Keenetic", Category: OUICatConsumerRouter},
	{0x4C, 0x5E, 0x0C}: {Vendor: "MikroTik", Category: OUICatConsumerRouter},
	{0x6C, 0x3B, 0x6B}: {Vendor: "MikroTik", Category: OUICatConsumerRouter},
	{0xD4, 0xCA, 0x6D}: {Vendor: "MikroTik", Category: OUICatConsumerRouter},
	{0x74, 0x4D, 0x28}: {Vendor: "MikroTik", Category: OUICatConsumerRouter},
	{0x94, 0x83, 0xC4}: {Vendor: "GL.iNet", Category: OUICatConsumerRouter},
	{0x1C, 0x7E, 0xE5}: {Vendor: "D-Link", Category: OUICatConsumerRouter},
	{0xB8, 0xA3, 0x86}: {Vendor: "D-Link", Category: OUICatConsumerRouter},
	{0x20, 0xAA, 0x4B}: {Vendor: "Linksys", Category: OUICatConsumerRouter},
	{0xC0, 0x56, 0x27}: {Vendor: "Linksys", Category: OUICatConsumerRouter},

	// Enterprise APs (Ubiquiti, Cisco, Aruba, Ruckus, Meraki)
	{0x74, 0x83, 0xC2}: {Vendor: "Ubiquiti", Category: OUICatEnterprise},
	{0x24, 0x5A, 0x4C}: {Vendor: "Ubiquiti", Category: OUICatEnterprise},
	{0xFC, 0xEC, 0xDA}: {Vendor: "Ubiquiti", Category: OUICatEnterprise},
	{0x80, 0x2A, 0xA8}: {Vendor: "Ubiquiti", Category: OUICatEnterprise},
	{0x68, 0xD7, 0x9A}: {Vendor: "Ubiquiti", Category: OUICatEnterprise},
	{0x00, 0x1A, 0xA1}: {Vendor: "Cisco", Category: OUICatEnterprise},
	{0x00, 0x26, 0xCB}: {Vendor: "Cisco", Category: OUICatEnterprise},
	{0x6C, 0x20, 0x56}: {Vendor: "Cisco", Category: OUICatEnterprise},
	{0xF4, 0xCF, 0xE2}: {Vendor: "Cisco", Category: OUICatEnterprise},
	{0x00, 0x0B, 0x86}: {Vendor: "Aruba", Category: OUICatEnterprise},
	{0x24, 0xDE, 0xC6}: {Vendor: "Aruba", Category: OUICatEnterprise},
	{0x9C, 0x1C, 0x12}: {Vendor: "Aruba", Category: OUICatEnterprise},
	{0xC4, 0x10, 0x8A}: {Vendor: "Ruckus", Category: OUICatEnterprise},
	{0x58, 0x93, 0x96}: {Vendor: "Ruckus", Category: OUICatEnterprise},
	{0x2C, 0xE6, 0xCC}: {Vendor: "Ruckus", Category: OUICatEnterprise},
	{0x0C, 0x8D, 0xDB}: {Vendor: "Meraki", Category: OUICatEnterprise},
	{0x88, 0x15, 0x44}: {Vendor: "Meraki", Category: OUICatEnterprise},

	// Mesh Wi-Fi (Eero, Google Nest)
	{0x50, 0xDE, 0x06}: {Vendor: "Eero", Category: OUICatMesh},
	{0x90, 0x9A, 0x4A}: {Vendor: "Eero", Category: OUICatMesh},
	{0xC8, 0x9E, 0x43}: {Vendor: "Eero", Category: OUICatMesh},
	{0xF4, 0xF5, 0xD8}: {Vendor: "Google Nest", Category: OUICatMesh},
	{0x18, 0xB4, 0x30}: {Vendor: "Google Nest", Category: OUICatMesh},
	{0x54, 0x60, 0x09}: {Vendor: "Google Nest", Category: OUICatMesh},

	// ISP Gateways (Huawei, ZTE, Sagemcom, Technicolor, Arris)
	{0x00, 0xE0, 0xFC}: {Vendor: "Huawei", Category: OUICatISP},
	{0x48, 0x46, 0xFB}: {Vendor: "Huawei", Category: OUICatISP},
	{0xC8, 0xD1, 0x5E}: {Vendor: "Huawei", Category: OUICatISP},
	{0x00, 0x19, 0xC6}: {Vendor: "ZTE", Category: OUICatISP},
	{0x54, 0x22, 0xF8}: {Vendor: "ZTE", Category: OUICatISP},
	{0x9C, 0xD2, 0x4B}: {Vendor: "ZTE", Category: OUICatISP},
	{0xE8, 0xF1, 0xB0}: {Vendor: "Sagemcom", Category: OUICatISP},
	{0x34, 0x8A, 0xAE}: {Vendor: "Sagemcom", Category: OUICatISP},
	{0x7C, 0x03, 0xD8}: {Vendor: "Sagemcom", Category: OUICatISP},
	{0xA4, 0xB1, 0xE9}: {Vendor: "Technicolor", Category: OUICatISP},
	{0x00, 0x1D, 0xD0}: {Vendor: "Arris", Category: OUICatISP},

	// Apple Phones & Laptops
	{0x00, 0x1C, 0xB3}: {Vendor: "Apple", Category: OUICatApplePhone},
	{0x3C, 0x15, 0xC2}: {Vendor: "Apple", Category: OUICatApplePhone},
	{0xA4, 0x83, 0xE7}: {Vendor: "Apple", Category: OUICatApplePhone},
	{0xF0, 0x18, 0x98}: {Vendor: "Apple", Category: OUICatApplePhone},
	{0xD0, 0x81, 0x7A}: {Vendor: "Apple", Category: OUICatApplePhone},
	{0x88, 0x66, 0x5A}: {Vendor: "Apple", Category: OUICatApplePhone},

	// Android Phones (Samsung, Google Pixel, OnePlus)
	{0x00, 0x26, 0x37}: {Vendor: "Samsung", Category: OUICatAndroidPhone},
	{0x34, 0x23, 0xBA}: {Vendor: "Samsung", Category: OUICatAndroidPhone},
	{0x8C, 0xF5, 0xA3}: {Vendor: "Samsung", Category: OUICatAndroidPhone},
	{0xCC, 0x07, 0xAB}: {Vendor: "Samsung", Category: OUICatAndroidPhone},
	{0x3C, 0x5A, 0xB4}: {Vendor: "Google Pixel", Category: OUICatAndroidPhone},
	{0x94, 0xEB, 0x2C}: {Vendor: "Google Pixel", Category: OUICatAndroidPhone},
	{0xD8, 0x6C, 0x63}: {Vendor: "Google Pixel", Category: OUICatAndroidPhone},
	{0x94, 0x65, 0x2D}: {Vendor: "OnePlus", Category: OUICatAndroidPhone},

	// IP Cameras (Hikvision, Dahua, Reolink, Wyze, Axis, Ring)
	{0x44, 0x19, 0xB6}: {Vendor: "Hikvision", Category: OUICatIPCamera, IsCamera: true, IsIoT: true},
	{0xC0, 0x56, 0xE3}: {Vendor: "Hikvision", Category: OUICatIPCamera, IsCamera: true, IsIoT: true},
	{0x54, 0xC4, 0x15}: {Vendor: "Hikvision", Category: OUICatIPCamera, IsCamera: true, IsIoT: true},
	{0xBC, 0xAD, 0x28}: {Vendor: "Hikvision", Category: OUICatIPCamera, IsCamera: true, IsIoT: true},
	{0x3C, 0xEF, 0x8C}: {Vendor: "Dahua", Category: OUICatIPCamera, IsCamera: true, IsIoT: true},
	{0xA0, 0xBD, 0x1D}: {Vendor: "Dahua", Category: OUICatIPCamera, IsCamera: true, IsIoT: true},
	{0xE0, 0x50, 0x8B}: {Vendor: "Dahua", Category: OUICatIPCamera, IsCamera: true, IsIoT: true},
	{0xEC, 0x71, 0xDB}: {Vendor: "Reolink", Category: OUICatIPCamera, IsCamera: true, IsIoT: true},
	{0x9C, 0x8E, 0xCD}: {Vendor: "Reolink", Category: OUICatIPCamera, IsCamera: true, IsIoT: true},
	{0x2C, 0xAA, 0x8E}: {Vendor: "Wyze", Category: OUICatIPCamera, IsCamera: true, IsIoT: true},
	{0x7C, 0x78, 0xB2}: {Vendor: "Wyze", Category: OUICatIPCamera, IsCamera: true, IsIoT: true},
	{0x00, 0x40, 0x8C}: {Vendor: "Axis", Category: OUICatIPCamera, IsCamera: true, IsIoT: true},
	{0xB0, 0x09, 0xDA}: {Vendor: "Ring", Category: OUICatIPCamera, IsCamera: true, IsIoT: true},

	// IoT & ESP (Espressif, Tuya, Sonoff/Shelly, Raspberry Pi)
	{0x24, 0x0A, 0xC4}: {Vendor: "Espressif", Category: OUICatIoTESP, IsIoT: true},
	{0x30, 0xAE, 0xA4}: {Vendor: "Espressif", Category: OUICatIoTESP, IsIoT: true},
	{0x7C, 0x9E, 0xBD}: {Vendor: "Espressif", Category: OUICatIoTESP, IsIoT: true},
	{0xA4, 0xCF, 0x12}: {Vendor: "Espressif", Category: OUICatIoTESP, IsIoT: true},
	{0xEC, 0x62, 0x60}: {Vendor: "Espressif", Category: OUICatIoTESP, IsIoT: true},
	{0xDC, 0x54, 0x75}: {Vendor: "Espressif", Category: OUICatIoTESP, IsIoT: true},
	{0xD8, 0x1F, 0x12}: {Vendor: "Tuya", Category: OUICatIoTESP, IsIoT: true},
	{0x70, 0x89, 0x76}: {Vendor: "Tuya", Category: OUICatIoTESP, IsIoT: true},
	{0x10, 0xD5, 0x61}: {Vendor: "Tuya", Category: OUICatIoTESP, IsIoT: true},
	{0x60, 0x01, 0x94}: {Vendor: "Sonoff", Category: OUICatIoTESP, IsIoT: true},
	{0xCC, 0x50, 0xE3}: {Vendor: "Sonoff", Category: OUICatIoTESP, IsIoT: true},
	{0xE8, 0xDB, 0x84}: {Vendor: "Shelly", Category: OUICatIoTESP, IsIoT: true},
	{0x3C, 0x61, 0x05}: {Vendor: "Shelly", Category: OUICatIoTESP, IsIoT: true},
	{0xB8, 0x27, 0xEB}: {Vendor: "Raspberry Pi", Category: OUICatIoTESP, IsIoT: true},
	{0xDC, 0xA6, 0x32}: {Vendor: "Raspberry Pi", Category: OUICatIoTESP, IsIoT: true},
	{0xE4, 0x5F, 0x01}: {Vendor: "Raspberry Pi", Category: OUICatIoTESP, IsIoT: true},
	{0x2C, 0xCF, 0x67}: {Vendor: "Raspberry Pi", Category: OUICatIoTESP, IsIoT: true},

	// Printers (HP, Canon, Epson, Brother)
	{0x00, 0x1E, 0x0B}: {Vendor: "HP", Category: OUICatPrinter},
	{0x3C, 0xD9, 0x2B}: {Vendor: "HP", Category: OUICatPrinter},
	{0xB4, 0xB5, 0x2F}: {Vendor: "HP", Category: OUICatPrinter},
	{0x00, 0x1E, 0x8F}: {Vendor: "Canon", Category: OUICatPrinter},
	{0x88, 0x87, 0x17}: {Vendor: "Canon", Category: OUICatPrinter},
	{0x00, 0x26, 0xAB}: {Vendor: "Epson", Category: OUICatPrinter},
	{0xAC, 0x18, 0x26}: {Vendor: "Epson", Category: OUICatPrinter},
	{0x00, 0x1B, 0xA9}: {Vendor: "Brother", Category: OUICatPrinter},
	{0x30, 0x05, 0x5C}: {Vendor: "Brother", Category: OUICatPrinter},

	// Vehicles & Drones (DJI, Tesla)
	{0x60, 0x60, 0x1F}: {Vendor: "DJI", Category: OUICatCarDrone},
	{0x34, 0xD2, 0x62}: {Vendor: "DJI", Category: OUICatCarDrone},
	{0x48, 0x1C, 0xB9}: {Vendor: "DJI", Category: OUICatCarDrone},
	{0x4C, 0xFC, 0xAA}: {Vendor: "Tesla", Category: OUICatCarDrone},
	{0xDC, 0x44, 0x27}: {Vendor: "Tesla", Category: OUICatCarDrone},
}
