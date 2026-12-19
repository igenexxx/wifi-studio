package wifidrv

import (
	"context"
	"math"
	"math/rand"
	"strings"
	"sync"
	"time"
)

// SimScene identifies a deterministic RF + LAN scenario for headless testing and demos.
type SimScene int

const (
	SceneOfficeMix SimScene = iota
	SceneEvilTwinAttack
	SceneHotelSpyCam
	SceneMotionTripwireWalk
	SceneCongestedCh6
	SceneCleanHome
)

// String returns the canonical CLI/UI name for s.
func (s SimScene) String() string {
	switch s {
	case SceneEvilTwinAttack:
		return "evil_twin"
	case SceneHotelSpyCam:
		return "hotel_spycam"
	case SceneMotionTripwireWalk:
		return "motion_walk"
	case SceneCongestedCh6:
		return "congested_ch6"
	case SceneCleanHome:
		return "clean_home"
	default:
		return "office_mix"
	}
}

// AllSimScenes returns all supported simulation scenes in display order.
func AllSimScenes() []SimScene {
	return []SimScene{
		SceneOfficeMix,
		SceneEvilTwinAttack,
		SceneHotelSpyCam,
		SceneMotionTripwireWalk,
		SceneCongestedCh6,
		SceneCleanHome,
	}
}

// ParseSimScene parses a scene name (case-insensitive) into a SimScene.
func ParseSimScene(name string) (SimScene, bool) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "office", "office_mix", "default":
		return SceneOfficeMix, true
	case "evil_twin", "eviltwin", "rogue":
		return SceneEvilTwinAttack, true
	case "hotel", "hotel_spycam", "spycam":
		return SceneHotelSpyCam, true
	case "motion", "motion_walk", "tripwire":
		return SceneMotionTripwireWalk, true
	case "congested", "congested_ch6", "ch6":
		return SceneCongestedCh6, true
	case "home", "clean_home", "clean":
		return SceneCleanHome, true
	default:
		return SceneOfficeMix, false
	}
}

// SimTransport implements Transport with authentic binary 802.11 Beacon IEs and 10 Hz RF physics.
type SimTransport struct {
	mu      sync.Mutex
	scene   SimScene
	tick    uint64
	linkIdx uint64
	rng     *rand.Rand
	txPkts  uint64
	txRetr  uint64
	txFail  uint64
}

// NewSimTransport constructs a deterministic simulation transport for scene.
func NewSimTransport(scene SimScene) *SimTransport {
	return &SimTransport{
		scene:  scene,
		rng:    rand.New(rand.NewSource(20261124)),
		txPkts: 1200,
		txRetr: 36,
		txFail: 2,
	}
}

// IsSim reports true for the simulation transport.
func (s *SimTransport) IsSim() bool { return true }

// Scene returns the active SimScene.
func (s *SimTransport) Scene() SimScene {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.scene
}

// SetScene switches the active simulation scenario cleanly.
func (s *SimTransport) SetScene(scene SimScene) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.scene = scene
	s.linkIdx = 0
}

// AdapterInfo returns simulated CardputerZero CM0 (CYW43430 / brcmfmac) radio info.
func (s *SimTransport) AdapterInfo(_ context.Context) (AdapterInfo, error) {
	s.mu.Lock()
	scene := s.scene
	s.mu.Unlock()

	ssid, bssid, gwIP, gwMAC := sceneConnectionMeta(scene)
	return AdapterInfo{
		Name:           "wlan0",
		Driver:         "brcmfmac",
		MAC:            "2C:CF:67:AA:10:01",
		Band24Only:     true,
		MonitorCapable: false,
		ConnectedSSID:  ssid,
		ConnectedBSSID: bssid,
		IPv4:           "192.168.1.48",
		GatewayIP:      gwIP,
		GatewayMAC:     gwMAC,
		IsSim:          true,
	}, nil
}

// ScanAPs returns APs built from authentic binary 802.11 Beacon IEs for the current scene.
func (s *SimTransport) ScanAPs(ctx context.Context, _ bool) ([]APRecord, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	s.tick++
	specs := sceneAPSpecs(s.scene)
	now := time.Now().UTC()
	out := make([]APRecord, 0, len(specs))
	for _, sp := range specs {
		jitter := s.rng.Intn(5) - 2 // +/- 2 dB natural fading
		rawIEs := buildSimBeaconIEs(sp, uint8(s.tick&0xFF))
		caps := uint16(0x0401)
		if sp.privacy {
			caps |= 0x0010
		}
		ap := APRecord{
			BSSID:          sp.bssid,
			SSID:           sp.ssid,
			FreqMHz:        ChannelToFreq(sp.channel),
			Channel:        sp.channel,
			RSSI:           max(-98, min(-25, sp.baseRSSI+jitter)),
			NoiseDBm:       -94,
			BeaconInterval: 100,
			Capabilities:   caps,
			Privacy:        sp.privacy,
			RawIEs:         rawIEs,
			LastSeen:       now,
		}
		EnrichAPRecord(&ap)
		out = append(out, ap)
	}
	SortAPsByRSSI(out)
	return out, nil
}

// LinkMetrics simulates a physically grounded 10 Hz connected-link RF sample stream.
func (s *SimTransport) LinkMetrics(ctx context.Context) (LinkSample, error) {
	if err := ctx.Err(); err != nil {
		return LinkSample{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	s.linkIdx++
	tSec := float64(s.linkIdx) * 0.1 // 10 Hz step
	ssid, bssid, _, _ := sceneConnectionMeta(s.scene)
	baseRSSI, ch := -54.0, 6
	txMbps, rxMbps := float32(72.2), float32(72.2)
	retryAdd := uint64(1)

	switch s.scene {
	case SceneMotionTripwireWalk:
		// Human walking across 2.4 GHz Fresnel zone: ~1.2 Hz multi-path ripple (+/-6 dB) + body shadow dip.
		walkOsc := 5.5*math.Sin(2*math.Pi*1.2*tSec) + 2.5*math.Cos(2*math.Pi*0.45*tSec)
		baseRSSI = -56.0 + walkOsc
		if walkOsc < -3.0 {
			retryAdd = 8
			txMbps = 43.3
		}
	case SceneCongestedCh6:
		// Heavy co-channel interference: bursty retry ratio and fluctuating modulation rate.
		baseRSSI = -63.0 + 3.0*math.Sin(2*math.Pi*0.7*tSec)
		retryAdd = uint64(12 + s.rng.Intn(8))
		txMbps, rxMbps = 26.0, 39.0
	case SceneCleanHome:
		// Calm stationary apartment: <1 dB thermal ripple, <1% retries.
		baseRSSI = -48.0 + 0.4*math.Sin(2*math.Pi*0.2*tSec)
		ch = 1
		retryAdd = 0
	case SceneEvilTwinAttack:
		baseRSSI = -58.0 + 2.0*math.Sin(2*math.Pi*0.5*tSec)
		retryAdd = 5
	}

	noise := (s.rng.Float64() - 0.5) * 0.8
	pktAdd := uint64(40 + s.rng.Intn(15))
	s.txPkts += pktAdd
	s.txRetr += retryAdd
	if retryAdd > 10 {
		s.txFail++
	}
	return LinkSample{
		Timestamp:     time.Now().UTC(),
		Connected:     true,
		SSID:          ssid,
		BSSID:         bssid,
		FreqMHz:       ChannelToFreq(ch),
		Channel:       ch,
		RSSI:          int(math.Round(baseRSSI + noise)),
		TxBitrateMbps: txMbps,
		RxBitrateMbps: rxMbps,
		TxPackets:     s.txPkts,
		TxRetries:     s.txRetr,
		TxFailed:      s.txFail,
		RetryRate:     float32(retryAdd) / float32(pktAdd),
	}, nil
}

// LANNeighbors returns realistic simulated local subnet hosts for the active scene.
func (s *SimTransport) LANNeighbors(ctx context.Context) ([]LANHost, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	scene := s.scene
	s.mu.Unlock()
	return sceneLANHosts(scene, time.Now().UTC()), nil
}
