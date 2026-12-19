package wifiengine

import (
	"time"

	"wifi-studio/internal/lanprobe"
	"wifi-studio/internal/wifidrv"
	"wifi-studio/internal/wifiml"
	"wifi-studio/internal/wifistore"
)

const (
	// Proximity zone labels ordered nearest to farthest.
	ZoneTouch = "TOUCH"
	ZoneNear  = "NEAR"
	ZoneRoom  = "ROOM"
	ZoneFar   = "FAR"

	// Crowd pulse occupancy levels.
	CrowdQuiet    = "QUIET"
	CrowdModerate = "MODERATE"
	CrowdBusy     = "BUSY"
	CrowdPacked   = "PACKED"

	// Home overview verdict levels.
	VerdictOK    = "OK"
	VerdictWarn  = "WARN"
	VerdictAlert = "ALERT"

	// WIDS overall status levels.
	WIDSStatusClean = "CLEAN"
	WIDSStatusWarn  = "WARN"
	WIDSStatusAlert = "ALERT"

	// Canonical WiFiMotionNet-1D state labels.
	MotionStateStill        = "Still_Empty"
	MotionStateWalking      = "Human_Walking"
	MotionStateDoor         = "Door_Event"
	MotionStateInterference = "RF_Interference"
	MotionStateLinkDrop     = "Link_Drop"
)

// APSnapshot enriches a raw wifidrv.APRecord with proximity, baseline trust, WIDS, and ML outputs.
type APSnapshot struct {
	wifidrv.APRecord
	HumanLabel      string              `json:"human_label"`
	ProximityZone   string              `json:"proximity_zone"`
	EstDistanceM    float32             `json:"est_distance_m"`
	Trusted         bool                `json:"trusted"`
	IsNew           bool                `json:"is_new"`
	EvilTwinSuspect bool                `json:"evil_twin_suspect"`
	EvilTwinReason  string              `json:"evil_twin_reason,omitempty"`
	APClass         wifiml.APResult     `json:"ap_class"`
	Threat          wifiml.ThreatResult `json:"threat"`
}

// ChannelInfo summarizes 2.4 GHz channel occupancy, bell-curve overlap, and cleanliness score.
type ChannelInfo struct {
	Channel       int     `json:"channel"`
	FreqMHz       int     `json:"freq_mhz"`
	APCount       int     `json:"ap_count"`
	StrongestRSSI int     `json:"strongest_rssi"`
	OverlapScore  float32 `json:"overlap_score"`
	CleanScore    int     `json:"clean_score"`
	AvgUtilPct    int     `json:"avg_util_pct"`
}

// ChannelPlan holds 2.4 GHz channel scores (1..13) and optimal non-overlapping (1/6/11) advice.
type ChannelPlan struct {
	Channels       [13]ChannelInfo `json:"channels"`
	BestChannel    int             `json:"best_channel"`
	BestScore      int             `json:"best_score"`
	CurrentChannel int             `json:"current_channel"`
	CurrentScore   int             `json:"current_score"`
	Summary        string          `json:"summary"`
}

// WIDSAlert records one live wireless intrusion or posture finding.
type WIDSAlert struct {
	Timestamp string `json:"timestamp"`
	Kind      string `json:"kind"`
	Severity  string `json:"severity"`
	SSID      string `json:"ssid,omitempty"`
	BSSID     string `json:"bssid,omitempty"`
	Detail    string `json:"detail"`
	RSSI      int    `json:"rssi,omitzero"`
}

// WIDSReport aggregates Evil-Twin, WPS, Open/WEP, ARP-Spoof, and DNS-Hijack findings.
type WIDSReport struct {
	Alerts        []WIDSAlert            `json:"alerts,omitempty"`
	EvilTwinCount int                    `json:"evil_twin_count"`
	WPSOpenCount  int                    `json:"wps_open_count"`
	OpenAPCount   int                    `json:"open_ap_count"`
	ARPSpoof      lanprobe.ARPSpoofAlert `json:"arp_spoof"`
	DNSHijack     bool                   `json:"dns_hijack"`
	Status        string                 `json:"status"`
}

// SpyCamCandidate represents one Wi-Fi AP or LAN host suspected of being a hidden IP camera.
type SpyCamCandidate struct {
	Source     string `json:"source"`
	Name       string `json:"name"`
	Identifier string `json:"identifier"`
	RSSI       int    `json:"rssi,omitzero"`
	Reason     string `json:"reason"`
	Confidence int    `json:"confidence"`
	IP         string `json:"ip,omitempty"`
	BSSID      string `json:"bssid,omitempty"`
}

// SpyCamReport summarizes the HiddenCameraSweep privacy assessment.
type SpyCamReport struct {
	Candidates []SpyCamCandidate `json:"candidates,omitempty"`
	Verdict    string            `json:"verdict"`
	Safe       bool              `json:"safe"`
}

// CrowdPulseReport aggregates ambient station density, airtime load, and mobile hotspot count.
type CrowdPulseReport struct {
	Level         string `json:"level"`
	Score         int    `json:"score"`
	TotalStations int    `json:"total_stations"`
	AvgUtilPct    int    `json:"avg_util_pct"`
	HotspotCount  int    `json:"hotspot_count"`
	Summary       string `json:"summary"`
}

// MotionSnapshot captures live 10 Hz through-wall MotionTripwire state and recent events.
type MotionSnapshot struct {
	Armed        bool                    `json:"armed"`
	Calibrated   bool                    `json:"calibrated"`
	BaseMeanRSSI float32                 `json:"base_mean_rssi"`
	State        string                  `json:"state"`
	Confidence   float32                 `json:"confidence"`
	MotionScore  float32                 `json:"motion_score"`
	PeakDeltaDB  float32                 `json:"peak_delta_db"`
	Variance     float32                 `json:"variance"`
	History      []float32               `json:"history,omitempty"`
	Events       []wifistore.MotionEvent `json:"events,omitempty"`
}

// FoxhuntSnapshot captures live 1D Kalman RSSI tracking state for a selected AP target.
type FoxhuntSnapshot struct {
	Active      bool               `json:"active"`
	TargetBSSID string             `json:"target_bssid,omitempty"`
	TargetSSID  string             `json:"target_ssid,omitempty"`
	Channel     int                `json:"channel,omitzero"`
	RawRSSI     int                `json:"raw_rssi,omitzero"`
	Kalman      wifiml.KalmanState `json:"kalman"`
	History     []float32          `json:"history,omitempty"`
}

// RoomSample records one manual point measurement in the RoomHeatmap floorplan survey.
type RoomSample struct {
	Room      string  `json:"room"`
	Timestamp string  `json:"timestamp"`
	SSID      string  `json:"ssid,omitempty"`
	Channel   int     `json:"channel,omitzero"`
	RSSI      int     `json:"rssi"`
	TxMbps    float32 `json:"tx_mbps"`
	PingMs    float64 `json:"ping_ms"`
	Quality   string  `json:"quality"`
}

// HeatmapSurvey summarizes recorded multi-room Wi-Fi coverage points.
type HeatmapSurvey struct {
	Rooms     []RoomSample `json:"rooms,omitempty"`
	WorstRoom string       `json:"worst_room,omitempty"`
	BestRoom  string       `json:"best_room,omitempty"`
	AvgRSSI   float32      `json:"avg_rssi,omitzero"`
}

// HomeVerdict powers the Simple-Mode Home Overview card with plain-English status.
type HomeVerdict struct {
	Level       string `json:"level"`
	Headline    string `json:"headline"`
	Subline     string `json:"subline"`
	ChannelText string `json:"channel_text"`
	APCount     int    `json:"ap_count"`
	ThreatCount int    `json:"threat_count"`
	LANCount    int    `json:"lan_count"`
}

// SafetyCheck describes one individual pass/fail criterion in a PublicSafetyCard audit.
type SafetyCheck struct {
	Name     string `json:"name"`
	Pass     bool   `json:"pass"`
	Severity string `json:"severity"`
	Detail   string `json:"detail"`
}

// PublicSafetyCard grades a connected public/hotel/cafe Wi-Fi network from A to F.
type PublicSafetyCard struct {
	Grade   string        `json:"grade"`
	Score   int           `json:"score"`
	Verdict string        `json:"verdict"`
	Checks  []SafetyCheck `json:"checks,omitempty"`
}

// EngineSnapshot is a concurrency-safe, read-only point-in-time view of wifi-studio state.
type EngineSnapshot struct {
	Adapter      wifidrv.AdapterInfo `json:"adapter"`
	Link         wifidrv.LinkSample  `json:"link"`
	LinkHistory  []float32           `json:"link_history,omitempty"`
	RetryHistory []float32           `json:"retry_history,omitempty"`
	APs          []APSnapshot        `json:"aps,omitempty"`
	Hosts        []wifidrv.LANHost   `json:"hosts,omitempty"`
	NewHostCount int                 `json:"new_host_count"`
	Channels     ChannelPlan         `json:"channels"`
	WIDS         WIDSReport          `json:"wids"`
	SpyCam       SpyCamReport        `json:"spycam"`
	Crowd        CrowdPulseReport    `json:"crowd"`
	Motion       MotionSnapshot      `json:"motion"`
	Foxhunt      FoxhuntSnapshot     `json:"foxhunt"`
	Heatmap      HeatmapSurvey       `json:"heatmap"`
	Verdict      HomeVerdict         `json:"verdict"`
	KnownEnv     wifistore.KnownEnv  `json:"known_env"`
	LastScanAt   time.Time           `json:"last_scan_at"`
	SimScene     wifidrv.SimScene    `json:"sim_scene"`
}
