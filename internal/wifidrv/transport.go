package wifidrv

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"wifi-studio/internal/ieparse"
)

// AdapterInfo describes the local Wi-Fi radio interface, link state, and optional external dongle.
type AdapterInfo struct {
	Name           string `json:"name"`
	Driver         string `json:"driver"`
	MAC            string `json:"mac"`
	Band24Only     bool   `json:"band_24_only"`
	MonitorCapable bool   `json:"monitor_capable"`
	ExternalIface  string `json:"external_iface,omitempty"`
	ConnectedSSID  string `json:"connected_ssid,omitempty"`
	ConnectedBSSID string `json:"connected_bssid,omitempty"`
	IPv4           string `json:"ipv4,omitempty"`
	GatewayIP      string `json:"gateway_ip,omitempty"`
	GatewayMAC     string `json:"gateway_mac,omitempty"`
	IsSim          bool   `json:"is_sim"`
}

// APRecord represents one discovered Wi-Fi Access Point and its parsed Beacon IEs.
type APRecord struct {
	BSSID          string                `json:"bssid"`
	SSID           string                `json:"ssid"`
	FreqMHz        int                   `json:"freq_mhz"`
	Channel        int                   `json:"channel"`
	RSSI           int                   `json:"rssi"`
	NoiseDBm       int                   `json:"noise_dbm"`
	BeaconInterval uint16                `json:"beacon_interval"`
	Capabilities   uint16                `json:"capabilities"`
	Privacy        bool                  `json:"privacy"`
	RawIEs         []byte                `json:"raw_ies,omitempty"`
	LastSeen       time.Time             `json:"last_seen"`
	IE             ieparse.BeaconIEInfo  `json:"ie"`
	Vendor         string                `json:"vendor"`
	OUICat         ieparse.OUICategory   `json:"oui_cat"`
	Grade          ieparse.SecurityGrade `json:"grade"`
}

// LinkSample holds one instantaneous connected-link RF & MAC health measurement (10 Hz capable).
type LinkSample struct {
	Timestamp     time.Time `json:"timestamp"`
	Connected     bool      `json:"connected"`
	SSID          string    `json:"ssid,omitempty"`
	BSSID         string    `json:"bssid,omitempty"`
	FreqMHz       int       `json:"freq_mhz,omitzero"`
	Channel       int       `json:"channel,omitzero"`
	RSSI          int       `json:"rssi"`
	TxBitrateMbps float32   `json:"tx_bitrate_mbps"`
	RxBitrateMbps float32   `json:"rx_bitrate_mbps"`
	TxPackets     uint64    `json:"tx_packets"`
	TxRetries     uint64    `json:"tx_retries"`
	TxFailed      uint64    `json:"tx_failed"`
	RetryRate     float32   `json:"retry_rate"`
}

// LANHost describes one neighbor discovered on the local Wi-Fi subnet.
type LANHost struct {
	IP        string    `json:"ip"`
	MAC       string    `json:"mac"`
	Vendor    string    `json:"vendor"`
	Hostname  string    `json:"hostname,omitempty"`
	State     string    `json:"state,omitempty"`
	IsGateway bool      `json:"is_gateway,omitzero"`
	Services  []string  `json:"services,omitempty"`
	RoleTag   string    `json:"role_tag,omitempty"`
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
}

// Transport is the consumer-owned Wi-Fi hardware & simulation boundary (ACL).
type Transport interface {
	AdapterInfo(ctx context.Context) (AdapterInfo, error)
	ScanAPs(ctx context.Context, active bool) ([]APRecord, error)
	LinkMetrics(ctx context.Context) (LinkSample, error)
	LANNeighbors(ctx context.Context) ([]LANHost, error)
	IsSim() bool
}

// FreqToChannel converts an IEEE 802.11 center frequency in MHz to a channel number.
func FreqToChannel(freqMHz int) int {
	switch {
	case freqMHz >= 2412 && freqMHz <= 2472:
		return (freqMHz - 2407) / 5
	case freqMHz == 2484:
		return 14
	case freqMHz >= 5180 && freqMHz <= 5885:
		return (freqMHz - 5000) / 5
	case freqMHz >= 5955 && freqMHz <= 7115:
		return (freqMHz - 5950) / 5
	default:
		return 0
	}
}

// ChannelToFreq converts a 2.4 GHz or 5 GHz Wi-Fi channel number to center frequency in MHz.
func ChannelToFreq(ch int) int {
	switch {
	case ch >= 1 && ch <= 13:
		return 2407 + ch*5
	case ch == 14:
		return 2484
	case ch >= 36 && ch <= 177:
		return 5000 + ch*5
	default:
		return 0
	}
}

// FormatMAC formats a 6-byte hardware address as uppercase colon-separated hex.
func FormatMAC(b []byte) string {
	if len(b) != 6 {
		return ""
	}
	return fmt.Sprintf("%02X:%02X:%02X:%02X:%02X:%02X", b[0], b[1], b[2], b[3], b[4], b[5])
}

// NormalizeMAC canonicalizes a MAC address string to uppercase colon-separated format.
func NormalizeMAC(s string) string {
	return strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(s), "-", ":"))
}

// EnrichAPRecord populates parsed IE metadata, OUI vendor/category, channel, and security grade.
func EnrichAPRecord(ap *APRecord) {
	ap.BSSID = NormalizeMAC(ap.BSSID)
	if len(ap.RawIEs) > 0 {
		ap.IE = ieparse.ParseBeaconIEs(ap.RawIEs, ap.Privacy)
		if ap.SSID == "" && ap.IE.SSID != "" {
			ap.SSID = ap.IE.SSID
		}
	} else if ap.IE.SecurityLabel == "" {
		ap.IE = ieparse.ParseBeaconIEs(nil, ap.Privacy)
		if ap.SSID != "" {
			ap.IE.SSID = ap.SSID
			ap.IE.HiddenSSID = false
		}
	}
	if ap.Channel == 0 && ap.FreqMHz > 0 {
		ap.Channel = FreqToChannel(ap.FreqMHz)
	}
	if ap.Channel == 0 && ap.IE.DSChannel > 0 {
		ap.Channel = int(ap.IE.DSChannel)
	}
	if ap.FreqMHz == 0 && ap.Channel > 0 {
		ap.FreqMHz = ChannelToFreq(ap.Channel)
	}
	if ap.NoiseDBm == 0 {
		ap.NoiseDBm = -95
	}
	oui := ieparse.LookupOUI(ap.BSSID)
	ap.Vendor = oui.Vendor
	ap.OUICat = oui.Category
	ap.Grade = ieparse.EvaluateSecurityGrade(ap.IE, false)
}

// SortAPsByRSSI sorts APs strongest-first, breaking ties deterministically by BSSID.
func SortAPsByRSSI(aps []APRecord) {
	slices.SortFunc(aps, func(a, b APRecord) int {
		if c := cmp.Compare(b.RSSI, a.RSSI); c != 0 {
			return c
		}
		return cmp.Compare(a.BSSID, b.BSSID)
	})
}
