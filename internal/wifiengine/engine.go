package wifiengine

import (
	"context"
	"errors"
	"slices"
	"sync"
	"time"

	"wifi-studio/internal/config"
	"wifi-studio/internal/lanprobe"
	"wifi-studio/internal/wifidrv"
	"wifi-studio/internal/wifiml"
	"wifi-studio/internal/wifistore"
)

const (
	maxHistoryPoints  = 60
	motionRingSize    = wifiml.MotionSeqLen
	maxInMemoryEvents = 50
)

type engineDeps struct {
	tr         wifidrv.Transport
	suite      *wifiml.Suite
	captures   *wifistore.CaptureStore
	known      *wifistore.KnownEnvStore
	alerts     *wifistore.JSONLLogStore[wifistore.AlertEvent]
	motionLog  *wifistore.JSONLLogStore[wifistore.MotionEvent]
	exportsDir string
}

type rfState struct {
	adapter       wifidrv.AdapterInfo
	aps           []APSnapshot
	channels      ChannelPlan
	wids          WIDSReport
	spycam        SpyCamReport
	crowd         CrowdPulseReport
	verdict       HomeVerdict
	lastScanAt    time.Time
	simScene      wifidrv.SimScene
	seenAlerts    map[string]time.Time
	openPortsByIP map[string][]lanprobe.PortFinding
	dnsHijack     bool
}

type lanState struct {
	hosts        []wifidrv.LANHost
	newHostCount int
	arpEntries   []lanprobe.ARPEntry
}

type linkMotionState struct {
	link            wifidrv.LinkSample
	linkHistory     []float32
	retryHistory    []float32
	ring            wifiml.MotionWindowRing
	rssiBuf         [motionRingSize]float32
	rssiCount       int
	rssiHead        int
	armed           bool
	state           string
	confidence      float32
	motionScore     float32
	peakDeltaDB     float32
	variance        float32
	history         []float32
	events          []wifistore.MotionEvent
	lastMotionLogAt time.Time
}

type foxhuntState struct {
	active      bool
	targetBSSID string
	targetSSID  string
	channel     int
	rawRSSI     int
	kalman      *wifiml.KalmanRSSI
	history     []float32
}

type heatmapState struct {
	rooms []RoomSample
}

type mlWorkspaces struct {
	apWS      wifiml.APNetWorkspace
	motionWS  wifiml.MotionWorkspace
	threatWS  wifiml.ThreatWorkspace
	rawIEBuf  [wifiml.APRawChannels * wifiml.APRawLen]float32
	tabBuf    [wifiml.APTabDim]float32
	motionBuf [wifiml.MotionChannels * wifiml.MotionSeqLen]float32
}

type lifecycleState struct {
	mu      sync.Mutex
	started bool
	cancel  context.CancelFunc
	wg      sync.WaitGroup
}

// Engine is the concurrency-safe Wi-Fi domain orchestration engine bridging transport, ML, storage, UI, and MCP.
type Engine struct {
	deps       engineDeps
	scanMu     sync.Mutex
	motionMu   sync.Mutex
	mu         sync.RWMutex
	cfg        config.Settings
	rf         rfState
	lan        lanState
	linkMotion linkMotionState
	foxhunt    foxhuntState
	heatmap    heatmapState
	ml         mlWorkspaces
	life       lifecycleState
}

// NewEngine constructs a ready-to-use Wi-Fi Engine with injected transport, ML suite, stores, and settings.
func NewEngine(
	tr wifidrv.Transport,
	suite *wifiml.Suite,
	captures *wifistore.CaptureStore,
	known *wifistore.KnownEnvStore,
	alerts *wifistore.JSONLLogStore[wifistore.AlertEvent],
	motionLog *wifistore.JSONLLogStore[wifistore.MotionEvent],
	exportsDir string,
	cfg config.Settings,
) *Engine {
	cfg.Sanitize()
	var scene wifidrv.SimScene
	if sim, ok := tr.(*wifidrv.SimTransport); ok {
		scene = sim.Scene()
	}
	var initialEvents []wifistore.MotionEvent
	if motionLog != nil {
		initialEvents = motionLog.List(maxInMemoryEvents)
	}
	e := &Engine{
		deps: engineDeps{
			tr: tr, suite: suite, captures: captures, known: known,
			alerts: alerts, motionLog: motionLog, exportsDir: exportsDir,
		},
		cfg: cfg,
		rf: rfState{
			simScene:      scene,
			seenAlerts:    map[string]time.Time{},
			openPortsByIP: map[string][]lanprobe.PortFinding{},
			wids:          WIDSReport{Status: WIDSStatusClean},
			spycam:        SpyCamReport{Verdict: "No hidden camera APs or RTSP camera hosts detected", Safe: true},
			crowd:         CrowdPulseReport{Level: CrowdQuiet, Summary: "QUIET (0/100): 0 clients, 0% airtime, 0 hotspots"},
			verdict:       HomeVerdict{Level: VerdictOK, Headline: "Wi-Fi engine ready", Subline: "Waiting for first scan"},
		},
		linkMotion: linkMotionState{state: MotionStateStill, events: initialEvents},
		foxhunt:    foxhuntState{kalman: wifiml.NewKalmanRSSI()},
	}
	e.rf.channels = AnalyzeChannels(nil, 0)
	return e
}

// Snapshot returns a concurrency-safe deep-copied point-in-time view of all engine telemetry.
func (e *Engine) Snapshot() EngineSnapshot {
	e.mu.RLock()
	defer e.mu.RUnlock()

	aps := make([]APSnapshot, len(e.rf.aps))
	for i, ap := range e.rf.aps {
		ap.RawIEs = slices.Clone(ap.RawIEs)
		ap.Grade.Findings = slices.Clone(ap.Grade.Findings)
		aps[i] = ap
	}
	hosts := make([]wifidrv.LANHost, len(e.lan.hosts))
	for i, h := range e.lan.hosts {
		h.Services = slices.Clone(h.Services)
		hosts[i] = h
	}
	wids := e.rf.wids
	wids.Alerts = slices.Clone(e.rf.wids.Alerts)
	spycam := e.rf.spycam
	spycam.Candidates = slices.Clone(e.rf.spycam.Candidates)

	return EngineSnapshot{
		Adapter:      e.rf.adapter,
		Link:         e.linkMotion.link,
		LinkHistory:  slices.Clone(e.linkMotion.linkHistory),
		RetryHistory: slices.Clone(e.linkMotion.retryHistory),
		APs:          aps,
		Hosts:        hosts,
		NewHostCount: e.lan.newHostCount,
		Channels:     e.rf.channels,
		WIDS:         wids,
		SpyCam:       spycam,
		Crowd:        e.rf.crowd,
		Motion: MotionSnapshot{
			Armed:        e.linkMotion.armed,
			Calibrated:   e.linkMotion.ring.Calibrated,
			BaseMeanRSSI: e.linkMotion.ring.BaseMeanRSSI,
			State:        e.linkMotion.state,
			Confidence:   e.linkMotion.confidence,
			MotionScore:  e.linkMotion.motionScore,
			PeakDeltaDB:  e.linkMotion.peakDeltaDB,
			Variance:     e.linkMotion.variance,
			History:      slices.Clone(e.linkMotion.history),
			Events:       slices.Clone(e.linkMotion.events),
		},
		Foxhunt: FoxhuntSnapshot{
			Active:      e.foxhunt.active,
			TargetBSSID: e.foxhunt.targetBSSID,
			TargetSSID:  e.foxhunt.targetSSID,
			Channel:     e.foxhunt.channel,
			RawRSSI:     e.foxhunt.rawRSSI,
			Kalman:      e.foxhunt.kalman.State(),
			History:     slices.Clone(e.foxhunt.history),
		},
		Heatmap:    BuildHeatmapSurvey(e.heatmap.rooms),
		Verdict:    e.rf.verdict,
		KnownEnv:   e.knownSnapshot(),
		LastScanAt: e.rf.lastScanAt,
		SimScene:   e.rf.simScene,
	}
}

// Settings returns a copy of the active sanitized settings.
func (e *Engine) Settings() config.Settings {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.cfg
}

// UpdateSettings sanitizes and applies updated runtime settings.
func (e *Engine) UpdateSettings(cfg config.Settings) {
	cfg.Sanitize()
	e.mu.Lock()
	e.cfg = cfg
	e.mu.Unlock()
}

// ModelsInfo returns metadata for all loaded INT8 .czml neural models.
func (e *Engine) ModelsInfo() []wifiml.ModelInfo {
	if e.deps.suite == nil {
		return nil
	}
	return e.deps.suite.Infos()
}

// AdapterInfo fetches fresh local Wi-Fi radio metadata from the active transport.
func (e *Engine) AdapterInfo(ctx context.Context) (wifidrv.AdapterInfo, error) {
	if e.deps.tr == nil {
		return wifidrv.AdapterInfo{}, errors.New("wifiengine: transport unavailable")
	}
	info, err := e.deps.tr.AdapterInfo(ctx)
	if err != nil {
		return wifidrv.AdapterInfo{}, err
	}
	e.mu.Lock()
	e.rf.adapter = info
	e.mu.Unlock()
	return info, nil
}

// SetSimScene switches the active SimTransport scenario and immediately refreshes scan, LAN, and link telemetry.
func (e *Engine) SetSimScene(scene wifidrv.SimScene) {
	sim, ok := e.deps.tr.(*wifidrv.SimTransport)
	if !ok {
		return
	}
	sim.SetScene(scene)

	e.mu.Lock()
	e.rf.simScene = scene
	clear(e.rf.seenAlerts)
	clear(e.rf.openPortsByIP)
	e.rf.dnsHijack = false
	e.resetMotionStateLocked()
	e.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	e.linkMotionStep(ctx)
	_, _ = e.ScanNow(ctx, false)
	_, _ = e.RefreshLAN(ctx)
}

// StartFoxhunt activates 1D Kalman tracking for the AP matching bssid.
func (e *Engine) StartFoxhunt(bssid string) {
	norm := wifidrv.NormalizeMAC(bssid)
	if norm == "" {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.foxhunt.kalman.Reset()
	e.foxhunt.active = true
	e.foxhunt.targetBSSID = norm
	e.foxhunt.targetSSID = ""
	e.foxhunt.channel = 0
	e.foxhunt.rawRSSI = 0
	e.foxhunt.history = nil
	for _, ap := range e.rf.aps {
		if ap.BSSID == norm {
			e.foxhunt.targetSSID = ap.SSID
			e.foxhunt.channel = ap.Channel
			e.foxhunt.rawRSSI = ap.RSSI
			e.foxhunt.kalman.Update(float32(ap.RSSI))
			e.foxhunt.history = append(e.foxhunt.history, float32(ap.RSSI))
			break
		}
	}
}

// StopFoxhunt clears and deactivates live Kalman Foxhunt tracking.
func (e *Engine) StopFoxhunt() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.foxhunt.active = false
	e.foxhunt.targetBSSID = ""
	e.foxhunt.targetSSID = ""
	e.foxhunt.channel = 0
	e.foxhunt.rawRSSI = 0
	e.foxhunt.kalman.Reset()
	e.foxhunt.history = nil
}
