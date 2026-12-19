package ui

import (
	"sync"
	"time"

	"wifi-studio/internal/config"
	"wifi-studio/internal/lanprobe"
	"wifi-studio/internal/wifiengine"
	"wifi-studio/internal/wifistore"
)

// Tab identifies the active screen in wifi-studio.
type Tab int

const (
	TabHome Tab = iota
	TabMissions
	TabSpectrum
	TabRadar
	TabFoxhunt
	TabLink
	TabSaved
	TabSettings
	TabIEForensics
	TabWIDS
	TabLAN
	TabMotion
	TabNetTools
	TabHeatmap
)

// Title returns the header breadcrumb title for each screen.
func (t Tab) Title() string {
	switch t {
	case TabMissions:
		return "< QUICK MISSIONS"
	case TabSpectrum:
		return "< 2.4G SPECTRUM"
	case TabRadar:
		return "< WI-FI RADAR"
	case TabFoxhunt:
		return "< AP FOXHUNT"
	case TabLink:
		return "< LINK & HEALTH"
	case TabSaved:
		return "< SAVED & PCAP"
	case TabSettings:
		return "< SETTINGS"
	case TabIEForensics:
		return "< IE FORENSICS"
	case TabWIDS:
		return "< EVIL-TWIN WIDS"
	case TabLAN:
		return "< LAN & IOT RECON"
	case TabMotion:
		return "< MOTION & CROWD"
	case TabNetTools:
		return "< POCKET NET-TOOLS"
	case TabHeatmap:
		return "< ROOM HEATMAP"
	default:
		return "WIFI STUDIO"
	}
}

// ChromeState holds header overlays, toast notifications, help modal, exit confirm, and disclaimer gate.
type ChromeState struct {
	Tab            Tab
	SimMode        bool
	ToastText      string
	ToastCol       uint16
	ToastTicks     int
	HelpOpen       bool
	HelpPage       int
	ExitConfirm    bool
	DisclaimerOpen bool
	PendingAction  func()
}

// HomeState tracks the Home menu cursor and scroll window.
type HomeState struct {
	Cursor int
	Scroll int
}

// SpectrumMode selects the visualization rendered in TabSpectrum.
type SpectrumMode int

const (
	SpecBellCurves SpectrumMode = iota
	SpecCongestionBars
	SpecWaterfall
)

// Label returns the short mode badge for SpectrumMode.
func (m SpectrumMode) Label() string {
	switch m {
	case SpecCongestionBars:
		return "BARS"
	case SpecWaterfall:
		return "FALL"
	default:
		return "BELL"
	}
}

const waterfallMaxRows = 44

// SpectrumState tracks spectrum mode and scrolling 2.4 GHz channel energy waterfall rows.
type SpectrumState struct {
	Mode          SpectrumMode
	Waterfall     [][13]float32
	LastScanStamp time.Time
}

// RadarFilter selects which APs appear in Wi-Fi Radar.
type RadarFilter int

const (
	FilterAll RadarFilter = iota
	FilterOpenWEP
	FilterWPS
	FilterNew
	FilterThreat
	FilterNear
)

// Label returns the compact filter pill name.
func (f RadarFilter) Label() string {
	switch f {
	case FilterOpenWEP:
		return "OPEN"
	case FilterWPS:
		return "WPS"
	case FilterNew:
		return "NEW"
	case FilterThreat:
		return "THREAT"
	case FilterNear:
		return "NEAR"
	default:
		return "ALL"
	}
}

// RadarState tracks AP list cursor, filter, Smart Action Sheet, and AP Dossier overlay.
type RadarState struct {
	Cursor       int
	Filter       RadarFilter
	ActionSheet  bool
	ActionCursor int
	Inspecting   bool
	SelectedMAC  string
}

// MissionKind identifies one of the 6 Guided Quick Missions.
type MissionKind int

const (
	MissionBestChannel MissionKind = iota
	MissionRoomHeatmap
	MissionPublicSafety
	MissionHiddenCam
	MissionMotionTripwire
	MissionLearnHome
)

// MissionStage tracks the 3-step guided wizard lifecycle.
type MissionStage int

const (
	StageMenu MissionStage = iota
	StageRunning
	StageDone
)

// MissionState stores thread-safe state for the 6 Quick Missions wizards.
type MissionState struct {
	mu             sync.Mutex
	Cursor         int
	Active         MissionKind
	Stage          MissionStage
	StartedAt      time.Time
	ErrText        string
	SafetyCard     *wifiengine.PublicSafetyCard
	SpyCamCursor   int
	LearnAPCount   int
	LearnHostCount int
	RoomIdx        int
	MotionStep     int
}

// FoxhuntState tracks target selection and Geiger audio timing.
type FoxhuntState struct {
	TargetBSSID string
	LastBeepAt  time.Time
}

// LinkState tracks on-demand connectivity, captive portal, and DNS probe telemetry.
type LinkState struct {
	mu      sync.Mutex
	Probing bool
	Ping    *lanprobe.PingResult
	Captive *lanprobe.HTTPProbeResult
	DNS     *lanprobe.DNSCheckResult
}

// SavedState tracks saved .wifijson captures, multi-select marks, inspector, and delete confirm.
type SavedState struct {
	Items         []wifistore.CaptureRecord
	Cursor        int
	Selected      map[string]bool
	Inspecting    bool
	ConfirmDelete bool
}

// SettingsState tracks Settings screen cursor and config persistence path.
type SettingsState struct {
	Settings   config.Settings
	ConfigPath string
	Cursor     int
}

// IEForensicsState tracks target AP BSSID, Raw IE tag scroll, and Audit Findings toggle.
type IEForensicsState struct {
	TargetBSSID string
	Scroll      int
	ShowAudit   bool
}

// WIDSState tracks scrollable live WIDS alerts and dismissed baseline timestamp.
type WIDSState struct {
	Cursor    int
	Dismissed bool
}

// LANState tracks LAN neighbor list cursor and thread-safe Port Audit overlay results.
type LANState struct {
	mu         sync.Mutex
	Cursor     int
	Inspecting bool
	Auditing   bool
	AuditIP    string
	AuditName  string
	Findings   []lanprobe.PortFinding
	PortScroll int
}

// MotionState tracks Motion Tripwire vs Crowd Pulse sub-tab and alert debounce.
type MotionState struct {
	CrowdSubTab  bool
	LastAlertAt  time.Time
	ClearedEvent string
}

// NetToolMode selects one of the 4 Pocket Net-Tools modes.
type NetToolMode int

const (
	NetToolPing NetToolMode = iota
	NetToolHTTPTLS
	NetToolDNS
	NetToolWoL
)

// Label returns the short badge for NetToolMode.
func (m NetToolMode) Label() string {
	switch m {
	case NetToolHTTPTLS:
		return "HTTP"
	case NetToolDNS:
		return "DNS"
	case NetToolWoL:
		return "WOL"
	default:
		return "PING"
	}
}

// NetToolsState stores thread-safe state for the 46-key QWERTY Pocket Net-Tools lab.
type NetToolsState struct {
	mu          sync.Mutex
	Mode        NetToolMode
	EditMode    bool
	TargetBuf   string
	PresetIdx   int
	Running     bool
	PingHistory []float32
	LastPing    *lanprobe.PingResult
	LastHTTP    *lanprobe.HTTPProbeResult
	LastDNS     *lanprobe.DNSCheckResult
	WoLCursor   int
	WoLStatus   string
}

// HeatmapState tracks selected room preset index and bar chart scroll offset.
type HeatmapState struct {
	RoomIdx int
	Scroll  int
}
