package wifiengine

import (
	"context"
	"errors"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"wifi-studio/internal/config"
	"wifi-studio/internal/ieparse"
	"wifi-studio/internal/lanprobe"
	"wifi-studio/internal/pcap"
	"wifi-studio/internal/wifidrv"
	"wifi-studio/internal/wifiml"
	"wifi-studio/internal/wifistore"
)

func newTestEngine(t *testing.T, scene wifidrv.SimScene, withML bool) (*Engine, string) {
	t.Helper()
	dir := t.TempDir()
	var suite *wifiml.Suite
	if withML {
		var err error
		suite, err = wifiml.LoadSuite("")
		if err != nil {
			t.Fatalf("LoadSuite failed: %v", err)
		}
	}
	tr := wifidrv.NewSimTransport(scene)
	captures := wifistore.NewCaptureStore(filepath.Join(dir, "captures"))
	known := wifistore.NewKnownEnvStore(filepath.Join(dir, "known_env.json"))
	alerts := wifistore.NewAlertLogStore(filepath.Join(dir, "alerts.jsonl"), 100)
	motionLog := wifistore.NewMotionLogStore(filepath.Join(dir, "motion_log.jsonl"), 100)
	exportsDir := filepath.Join(dir, "exports")
	cfg := config.DefaultSettings()
	cfg.ScanIntervalMs = 500
	return NewEngine(tr, suite, captures, known, alerts, motionLog, exportsDir, cfg), dir
}

func TestChannelOverlapWeightAndAnalyzeChannels(t *testing.T) {
	weightCases := []struct {
		delta int
		want  float32
	}{
		{0, 1.0}, {1, 0.78}, {-1, 0.78}, {2, 0.50}, {-2, 0.50},
		{3, 0.25}, {4, 0.08}, {-4, 0.08}, {5, 0.0}, {11, 0.0},
	}
	for _, tc := range weightCases {
		got := ChannelOverlapWeight(tc.delta)
		if math.Abs(float64(got-tc.want)) > 1e-6 {
			t.Errorf("ChannelOverlapWeight(%d) = %v, want %v", tc.delta, got, tc.want)
		}
	}

	emptyPlan := AnalyzeChannels(nil, 0)
	if emptyPlan.BestChannel != 1 || emptyPlan.BestScore != 100 {
		t.Fatalf("empty plan = best ch %d score %d, want ch 1 score 100", emptyPlan.BestChannel, emptyPlan.BestScore)
	}
	if !strings.Contains(emptyPlan.Summary, "Ch 1") {
		t.Errorf("unexpected empty summary: %q", emptyPlan.Summary)
	}

	// Congest Ch 6 heavily with HT40 + high BSS load; Ch 11 should win cleanly.
	aps := []APSnapshot{
		{APRecord: wifidrv.APRecord{BSSID: "AA:00:00:00:00:01", Channel: 6, RSSI: -48, IE: ieparse.BeaconIEInfo{HasHT40: true, HasBSSLoad: true, ChannelUtilPct: 88}}},
		{APRecord: wifidrv.APRecord{BSSID: "AA:00:00:00:00:02", Channel: 5, RSSI: -54, IE: ieparse.BeaconIEInfo{HasBSSLoad: true, ChannelUtilPct: 80}}},
		{APRecord: wifidrv.APRecord{BSSID: "AA:00:00:00:00:03", Channel: 7, RSSI: -58, IE: ieparse.BeaconIEInfo{HasHT40: true, HasBSSLoad: true, ChannelUtilPct: 84}}},
		{APRecord: wifidrv.APRecord{BSSID: "AA:00:00:00:00:04", Channel: 1, RSSI: -62, IE: ieparse.BeaconIEInfo{HasBSSLoad: true, ChannelUtilPct: 40}}},
		// Out-of-range channel (5 GHz) must be ignored without panic.
		{APRecord: wifidrv.APRecord{BSSID: "AA:00:00:00:00:05", Channel: 36, RSSI: -40}},
	}
	plan := AnalyzeChannels(aps, 6)
	if plan.BestChannel != 11 {
		t.Errorf("BestChannel = %d, want 11 (ch1=%d, ch6=%d, ch11=%d)",
			plan.BestChannel, plan.Channels[0].CleanScore, plan.Channels[5].CleanScore, plan.Channels[10].CleanScore)
	}
	if plan.CurrentScore >= plan.BestScore {
		t.Errorf("expected Ch 6 (%d) worse than Ch 11 (%d)", plan.CurrentScore, plan.BestScore)
	}
	if !strings.Contains(plan.Summary, "Move Ch 6") {
		t.Errorf("expected channel move advice, got %q", plan.Summary)
	}
}

func TestAnalyzeWIDSAdversarialRules(t *testing.T) {
	adapter := wifidrv.AdapterInfo{GatewayIP: "192.168.1.1", GatewayMAC: "04:D4:C4:11:22:33"}

	t.Run("TrustedIEMismatchAndDowngrade", func(t *testing.T) {
		known := wifistore.KnownEnv{
			TrustedAPs: []wifistore.TrustedAP{
				{BSSID: "04:D4:C4:11:22:33", SSID: "HomeNet", Security: "WPA3", IEFingerprintHex: "aabbccdd11223344"},
			},
			GatewayIP:  "192.168.1.1",
			GatewayMAC: "04:D4:C4:11:22:33",
		}
		aps := []APSnapshot{
			{APRecord: wifidrv.APRecord{BSSID: "04:D4:C4:11:22:33", SSID: "HomeNet", RSSI: -45, IE: ieparse.BeaconIEInfo{IsWPA3: true, SecurityLabel: "WPA3", FingerprintHex: "deadbeef00001111"}}},
			{APRecord: wifidrv.APRecord{BSSID: "DE:AD:BE:EF:00:01", SSID: "HomeNet", RSSI: -40, IE: ieparse.BeaconIEInfo{IsOpen: true, SecurityLabel: "OPEN", FingerprintHex: "1111222233334444"}}},
		}
		rep, reasons := AnalyzeWIDS(aps, known, adapter, nil, false)
		if rep.Status != WIDSStatusAlert || rep.EvilTwinCount != 2 {
			t.Fatalf("got status=%s evil=%d, want ALERT and 2", rep.Status, rep.EvilTwinCount)
		}
		if reasons["04:D4:C4:11:22:33"] == "" || reasons["DE:AD:BE:EF:00:01"] == "" {
			t.Errorf("expected both BSSIDs flagged in evilReasons: %+v", reasons)
		}
	})

	t.Run("LiveDuplicateSSIDAndKarmaBurst", func(t *testing.T) {
		aps := []APSnapshot{
			{APRecord: wifidrv.APRecord{BSSID: "74:83:C2:00:00:01", SSID: "Corp", RSSI: -55, IE: ieparse.BeaconIEInfo{IsWPA2: true, SecurityLabel: "WPA2"}}},
			{APRecord: wifidrv.APRecord{BSSID: "74:83:C2:00:00:02", SSID: "Corp", RSSI: -42, IE: ieparse.BeaconIEInfo{IsOpen: true, SecurityLabel: "OPEN", IECount: 10}}},
			// Karma / Pineapple locally-administered prefix DE:AD:BE with 4 distinct open SSIDs.
			{APRecord: wifidrv.APRecord{BSSID: "DE:AD:BE:00:00:01", SSID: "FreeAirport", RSSI: -41, IE: ieparse.BeaconIEInfo{IsOpen: true, IECount: 4}}},
			{APRecord: wifidrv.APRecord{BSSID: "DE:AD:BE:00:00:02", SSID: "Starbucks", RSSI: -42, IE: ieparse.BeaconIEInfo{IsOpen: true, IECount: 4}}},
			{APRecord: wifidrv.APRecord{BSSID: "DE:AD:BE:00:00:03", SSID: "HotelGuest", RSSI: -43, IE: ieparse.BeaconIEInfo{IsOpen: true, IECount: 4}}},
			{APRecord: wifidrv.APRecord{BSSID: "DE:AD:BE:00:00:04", SSID: "attwifi", RSSI: -44, IE: ieparse.BeaconIEInfo{IsOpen: true, IECount: 4}}},
		}
		rep, reasons := AnalyzeWIDS(aps, wifistore.KnownEnv{}, adapter, nil, false)
		if rep.Status != WIDSStatusAlert {
			t.Fatalf("expected ALERT, got %s", rep.Status)
		}
		if reasons["74:83:C2:00:00:02"] == "" {
			t.Errorf("expected duplicate open clone flagged")
		}
		hasKarma := slices.ContainsFunc(rep.Alerts, func(a WIDSAlert) bool { return a.Kind == "KARMA_BURST" })
		if !hasKarma {
			t.Errorf("expected KARMA_BURST alert in %+v", rep.Alerts)
		}
	})

	t.Run("ARPSpoofDNSHijackMLAnomalyAndWPS", func(t *testing.T) {
		aps := []APSnapshot{
			{
				APRecord: wifidrv.APRecord{BSSID: "50:C7:BF:01:02:03", SSID: "LegacyRouter", RSSI: -50, IE: ieparse.BeaconIEInfo{IsWPA2: true, WPSPresent: true, WPSLocked: false}},
				Threat:   wifiml.ThreatResult{Valid: true, AnomalyZ: 4.1, IsAnomaly: true, FaultReason: "Suspicious beacon"},
			},
		}
		arp := []lanprobe.ARPEntry{
			{IP: "192.168.1.1", MAC: "AA:BB:CC:DD:EE:FF", Interface: "wlan0"},
		}
		rep, _ := AnalyzeWIDS(aps, wifistore.KnownEnv{}, adapter, arp, true)
		if !rep.ARPSpoof.Suspected || !rep.DNSHijack || rep.WPSOpenCount != 1 {
			t.Fatalf("expected ARP spoof + DNS hijack + WPS open, got %+v", rep)
		}
		kinds := map[string]bool{}
		for _, a := range rep.Alerts {
			kinds[a.Kind] = true
		}
		for _, want := range []string{"ARP_SPOOF", "DNS_HIJACK", "ML_ANOMALY", "WPS_OPEN"} {
			if !kinds[want] {
				t.Errorf("missing expected alert kind %s", want)
			}
		}
	})
}

func TestSweepHiddenCamerasAndCrowdPulse(t *testing.T) {
	aps := []APSnapshot{
		{APRecord: wifidrv.APRecord{BSSID: "44:19:B6:01:02:03", SSID: "IPC_Hall", RSSI: -48, Vendor: "Hikvision", OUICat: ieparse.OUICatIPCamera}},
		{APRecord: wifidrv.APRecord{BSSID: "24:0A:C4:AA:BB:CC", SSID: "", RSSI: -52, Vendor: "Espressif", OUICat: ieparse.OUICatIoTESP, IE: ieparse.BeaconIEInfo{HiddenSSID: true}}},
		// Distant hidden IoT AP should not trigger nearby hidden camera warning.
		{APRecord: wifidrv.APRecord{BSSID: "24:0A:C4:11:11:11", SSID: "", RSSI: -82, Vendor: "Espressif", OUICat: ieparse.OUICatIoTESP, IE: ieparse.BeaconIEInfo{HiddenSSID: true}}},
		{APRecord: wifidrv.APRecord{BSSID: "F0:18:98:11:22:33", SSID: "Zhenya's iPhone", RSSI: -55, OUICat: ieparse.OUICatApplePhone, IE: ieparse.BeaconIEInfo{HasBSSLoad: true, StationCount: 25, ChannelUtilPct: 82}}},
		{APRecord: wifidrv.APRecord{BSSID: "04:D4:C4:11:22:33", SSID: "Office", RSSI: -50, IE: ieparse.BeaconIEInfo{HasBSSLoad: true, StationCount: 30, ChannelUtilPct: 78}}},
	}
	hosts := []wifidrv.LANHost{
		{IP: "192.168.1.42", MAC: "44:19:B6:01:02:03", Vendor: "Hikvision", Hostname: "cam-lobby.local", RoleTag: "[CAM]"},
	}
	openPorts := map[string][]lanprobe.PortFinding{
		"192.168.1.42": {{Port: 554, Service: "RTSP", Open: true, Risk: "HIGH"}},
		"192.168.1.99": {{Port: 8554, Service: "RTSP-Alt", Open: true, Risk: "HIGH"}},
	}

	cam := SweepHiddenCameras(aps, hosts, openPorts)
	if cam.Safe || len(cam.Candidates) < 4 {
		t.Fatalf("expected >=4 camera suspects, got safe=%v count=%d", cam.Safe, len(cam.Candidates))
	}
	if cam.Candidates[0].Confidence < cam.Candidates[len(cam.Candidates)-1].Confidence {
		t.Errorf("candidates not sorted by confidence descending")
	}

	cleanCam := SweepHiddenCameras(nil, nil, nil)
	if !cleanCam.Safe || len(cleanCam.Candidates) != 0 {
		t.Errorf("expected clean spycam report, got %+v", cleanCam)
	}

	crowd := EstimateCrowdPulse(aps)
	if crowd.Level != CrowdPacked || crowd.TotalStations != 55 || crowd.HotspotCount < 1 {
		t.Errorf("unexpected crowd pulse: %+v", crowd)
	}
	quiet := EstimateCrowdPulse(nil)
	if quiet.Level != CrowdQuiet || quiet.Score != 0 {
		t.Errorf("expected QUIET/0 for empty scan, got %+v", quiet)
	}
}

func TestActionsProximityAndVerdict(t *testing.T) {
	proxCases := []struct {
		rssi int
		zone string
	}{
		{-30, ZoneTouch}, {-45, ZoneTouch}, {-46, ZoneNear},
		{-60, ZoneNear}, {-61, ZoneRoom}, {-75, ZoneRoom}, {-76, ZoneFar}, {-110, ZoneFar},
	}
	for _, tc := range proxCases {
		zone, dist := ClassifyProximity(tc.rssi)
		if zone != tc.zone || dist < 0.1 || dist > 100.0 {
			t.Errorf("ClassifyProximity(%d) = (%s, %v), want zone %s", tc.rssi, zone, dist, tc.zone)
		}
	}

	rogue := APSnapshot{
		APRecord:        wifidrv.APRecord{BSSID: "DE:AD:BE:EF:66:01", SSID: "CorpWiFi", Grade: ieparse.SecurityGrade{Grade: "F", Score: 5}},
		EvilTwinSuspect: true,
		EvilTwinReason:  "Duplicate SSID",
	}
	if lbl := HumanizeAP(rogue); !strings.HasPrefix(lbl, "ROGUE ") {
		t.Errorf("expected ROGUE prefix, got %q", lbl)
	}
	acts := RecommendAPActions(rogue, "DE:AD:BE:EF:66:01")
	if len(acts) != 6 || acts[0].ID != "wids_inspect" {
		t.Fatalf("expected 6 actions starting with wids_inspect, got %+v", acts)
	}

	normal := APSnapshot{
		APRecord: wifidrv.APRecord{BSSID: "04:D4:C4:11:22:33", SSID: "VeryLongHomeNetworkName1234", Vendor: "ASUS", Grade: ieparse.SecurityGrade{Grade: "A", Score: 98}},
		Trusted:  true,
	}
	if lbl := HumanizeAP(normal); !strings.Contains(lbl, "(ASUS)") {
		t.Errorf("expected vendor tag in label, got %q", lbl)
	}
	normActs := RecommendAPActions(normal, "")
	if len(normActs) != 5 || normActs[0].ID != "foxhunt" {
		t.Fatalf("expected 5 normal actions starting with foxhunt, got %+v", normActs)
	}

	// Verdict levels: OK, WARN (congested), WARN (weak link), ALERT.
	okV := ComputeHomeVerdict(nil, ChannelPlan{CurrentChannel: 1, CurrentScore: 90, BestChannel: 1, BestScore: 90}, WIDSReport{Status: WIDSStatusClean}, nil, wifidrv.LinkSample{Connected: true, RSSI: -50})
	if okV.Level != VerdictOK {
		t.Errorf("expected OK verdict, got %+v", okV)
	}
	congV := ComputeHomeVerdict(nil, ChannelPlan{CurrentChannel: 6, CurrentScore: 20, BestChannel: 11, BestScore: 95}, WIDSReport{Status: WIDSStatusClean}, nil, wifidrv.LinkSample{Connected: true, RSSI: -55})
	if congV.Level != VerdictWarn {
		t.Errorf("expected WARN verdict for congestion, got %+v", congV)
	}
	linkV := ComputeHomeVerdict(nil, ChannelPlan{CurrentChannel: 1, CurrentScore: 90}, WIDSReport{Status: WIDSStatusClean}, nil, wifidrv.LinkSample{Connected: true, RSSI: -82, RetryRate: 0.30})
	if linkV.Level != VerdictWarn {
		t.Errorf("expected WARN verdict for weak link, got %+v", linkV)
	}
	alertV := ComputeHomeVerdict(nil, ChannelPlan{}, WIDSReport{Status: WIDSStatusAlert, EvilTwinCount: 1}, nil, wifidrv.LinkSample{})
	if alertV.Level != VerdictAlert {
		t.Errorf("expected ALERT verdict, got %+v", alertV)
	}
}

func TestAllSixSimScenesWithAndWithoutML(t *testing.T) {
	for _, withML := range []bool{false, true} {
		name := "NilSuiteFallback"
		if withML {
			name = "EmbeddedCZMLSuite"
		}
		t.Run(name, func(t *testing.T) {
			eng, _ := newTestEngine(t, wifidrv.SceneOfficeMix, withML)
			if withML && len(eng.ModelsInfo()) != 3 {
				t.Fatalf("expected 3 loaded models, got %d", len(eng.ModelsInfo()))
			}
			if !withML && len(eng.ModelsInfo()) != 0 {
				t.Fatalf("expected 0 models for nil suite, got %d", len(eng.ModelsInfo()))
			}

			for _, sc := range wifidrv.AllSimScenes() {
				eng.SetSimScene(sc)
				snap := eng.Snapshot()
				if len(snap.APs) == 0 {
					t.Fatalf("scene %s produced 0 APs", sc)
				}
				if snap.SimScene != sc {
					t.Errorf("SimScene = %v, want %v", snap.SimScene, sc)
				}
				for _, ap := range snap.APs {
					if !ap.APClass.Valid || ap.APClass.Label == "" {
						t.Errorf("scene %s AP %s missing valid APClass", sc, ap.BSSID)
					}
					if ap.ProximityZone == "" || ap.HumanLabel == "" {
						t.Errorf("scene %s AP %s missing proximity/human label", sc, ap.BSSID)
					}
				}

				switch sc {
				case wifidrv.SceneEvilTwinAttack:
					if snap.WIDS.EvilTwinCount < 1 || snap.WIDS.Status != WIDSStatusAlert {
						t.Errorf("evil_twin scene missed alert: %+v", snap.WIDS)
					}
					if snap.Verdict.Level != VerdictAlert {
						t.Errorf("evil_twin verdict = %s, want ALERT", snap.Verdict.Level)
					}
					card := eng.RunPublicSafetyCheck(context.Background())
					if card.Grade == "A" || card.Score >= 70 {
						t.Errorf("evil_twin public safety card too lenient: %+v", card)
					}
				case wifidrv.SceneHotelSpyCam:
					if snap.SpyCam.Safe || len(snap.SpyCam.Candidates) < 2 {
						t.Errorf("hotel_spycam missed candidates: %+v", snap.SpyCam)
					}
					ports := eng.AuditHostPorts(context.Background(), "172.16.0.42", nil)
					hasRTSP := slices.ContainsFunc(ports, func(f lanprobe.PortFinding) bool { return f.Port == 554 && f.Open })
					if !hasRTSP {
						t.Errorf("expected open RTSP 554 on sim camera host, got %+v", ports)
					}
					if !slices.ContainsFunc(eng.Snapshot().SpyCam.Candidates, func(c SpyCamCandidate) bool { return c.Source == "LAN_RTSP" }) {
						t.Errorf("expected LAN_RTSP candidate after port audit")
					}
				case wifidrv.SceneCongestedCh6:
					if snap.Channels.BestChannel != 11 && snap.Channels.BestChannel != 1 {
						t.Errorf("congested_ch6 recommended Ch %d", snap.Channels.BestChannel)
					}
					if snap.Channels.Channels[5].CleanScore >= 40 {
						t.Errorf("expected Ch 6 heavily congested, got score %d", snap.Channels.Channels[5].CleanScore)
					}
				case wifidrv.SceneCleanHome:
					if snap.WIDS.Status != WIDSStatusClean || !snap.SpyCam.Safe || snap.Verdict.Level != VerdictOK {
						t.Errorf("clean_home unexpected warnings: wids=%s spycam=%v verdict=%s",
							snap.WIDS.Status, snap.SpyCam.Safe, snap.Verdict.Level)
					}
					card := eng.RunPublicSafetyCheck(context.Background())
					if card.Grade != "A" {
						t.Errorf("clean_home safety grade = %s (%d), want A", card.Grade, card.Score)
					}
				}
			}
		})
	}
}

func TestMotionTripwireAndFoxhuntAndBaseline(t *testing.T) {
	ctx := context.Background()
	eng, _ := newTestEngine(t, wifidrv.SceneMotionTripwireWalk, false)
	eng.SetMotionArmed(true)
	for range 25 {
		eng.linkMotionStep(ctx)
	}
	eng.CalibrateMotion()
	snap := eng.Snapshot()
	if !snap.Motion.Armed || !snap.Motion.Calibrated {
		t.Fatalf("expected motion armed & calibrated: %+v", snap.Motion)
	}
	if snap.Motion.Variance <= 0 || snap.Motion.PeakDeltaDB <= 0 {
		t.Errorf("expected non-zero multipath motion variance/delta, got var=%v delta=%v", snap.Motion.Variance, snap.Motion.PeakDeltaDB)
	}
	if len(eng.ListMotionEvents(10)) == 0 {
		t.Errorf("expected logged motion events in motion_log.jsonl")
	}

	// Foxhunt lifecycle
	aps, err := eng.ScanNow(ctx, false)
	if err != nil || len(aps) == 0 {
		t.Fatalf("ScanNow failed: %v", err)
	}
	target := aps[0].BSSID
	eng.StartFoxhunt(target)
	_, _ = eng.ScanNow(ctx, false)
	_, _ = eng.ScanNow(ctx, false)
	fh := eng.Snapshot().Foxhunt
	if !fh.Active || fh.TargetBSSID != target || fh.Kalman.Samples < 3 || len(fh.History) < 3 {
		t.Errorf("unexpected foxhunt state: %+v", fh)
	}
	eng.StopFoxhunt()
	if eng.Snapshot().Foxhunt.Active {
		t.Errorf("expected foxhunt stopped")
	}

	// Baseline learn, trust single AP, WoL host, clear baseline
	env, err := eng.LearnHomeBaseline(ctx)
	if err != nil || len(env.TrustedAPs) == 0 || len(env.TrustedHosts) == 0 {
		t.Fatalf("LearnHomeBaseline failed: err=%v env=%+v", err, env)
	}
	if err := eng.TrustSingleAP(target); err != nil {
		t.Errorf("TrustSingleAP failed: %v", err)
	}
	if err := eng.TrustSingleAP("FF:FF:FF:FF:FF:FF"); err == nil {
		t.Errorf("expected error for unknown AP BSSID")
	}
	if err := eng.SaveWoLHost(wifistore.WoLHost{Name: "Desktop", MAC: "AA:BB:CC:11:22:33"}); err != nil {
		t.Errorf("SaveWoLHost failed: %v", err)
	}
	if err := eng.ClearBaseline(); err != nil {
		t.Errorf("ClearBaseline failed: %v", err)
	}
	if len(eng.Snapshot().KnownEnv.TrustedAPs) != 0 {
		t.Errorf("expected cleared KnownEnv baseline")
	}
}

func TestHeatmapStorageExportsAndNetTools(t *testing.T) {
	ctx := context.Background()
	eng, dir := newTestEngine(t, wifidrv.SceneOfficeMix, true)
	_, _ = eng.ScanNow(ctx, false)
	_, _ = eng.RefreshLAN(ctx)

	// RoomHeatmap walkthrough
	r1 := eng.RecordRoomSample(ctx, "Living Room")
	r2 := eng.RecordRoomSample(ctx, "")
	if r1.Room != "Living Room" || r2.Room != "Room 2" || r1.Quality == "" {
		t.Errorf("unexpected room samples: %+v %+v", r1, r2)
	}
	survey := eng.Snapshot().Heatmap
	if len(survey.Rooms) != 2 || survey.BestRoom == "" || survey.WorstRoom == "" {
		t.Errorf("unexpected survey: %+v", survey)
	}
	eng.ResetHeatmap()
	if len(eng.Snapshot().Heatmap.Rooms) != 0 {
		t.Errorf("expected heatmap reset")
	}
	if QualityForRSSI(-50) != "EXCELLENT" || QualityForRSSI(-60) != "GOOD" || QualityForRSSI(-70) != "FAIR" || QualityForRSSI(-85) != "WEAK" {
		t.Errorf("QualityForRSSI thresholds mismatch")
	}

	// Capture CRUD
	saved, err := eng.SaveCapture("office_test", "notes")
	if err != nil {
		t.Fatalf("SaveCapture failed: %v", err)
	}
	list, err := eng.ListCaptures()
	if err != nil || len(list) != 1 {
		t.Fatalf("ListCaptures = %d err=%v", len(list), err)
	}
	loaded, err := eng.LoadCapture(saved.Name)
	if err != nil || len(loaded.APs) == 0 {
		t.Fatalf("LoadCapture failed: %v", err)
	}
	if err := eng.DeleteCapture(saved.Name); err != nil {
		t.Fatalf("DeleteCapture failed: %v", err)
	}

	// PCAP export + path-traversal sandbox check
	pcapPath, count, err := eng.ExportBeaconsPCAP("lab_dump", "")
	if err != nil || count == 0 {
		t.Fatalf("ExportBeaconsPCAP failed: path=%s count=%d err=%v", pcapPath, count, err)
	}
	if filepath.Dir(pcapPath) != filepath.Join(dir, "exports") {
		t.Errorf("pcap written outside sandbox: %s", pcapPath)
	}
	if st, err := os.Stat(pcapPath); err != nil || st.Size() < 24 {
		t.Errorf("invalid pcap file: %v", err)
	}
	if _, _, err := eng.ExportBeaconsPCAP("../evil.pcap", ""); !errors.Is(err, pcap.ErrInvalidPath) {
		t.Errorf("expected ErrInvalidPath for traversal, got %v", err)
	}
	if _, _, err := eng.ExportBeaconsPCAP("filtered", "00:00:00:00:00:01"); err == nil {
		t.Errorf("expected error for unmatched BSSID filter")
	}

	// Net tools & settings
	if res := eng.ProbeHTTPTLS(ctx, "https://example.com"); res.StatusCode != 200 {
		t.Errorf("ProbeHTTPTLS sim unexpected: %+v", res)
	}
	if res := eng.ProbeHTTPTLS(ctx, ""); res.Error == "" {
		t.Errorf("expected error for empty URL")
	}
	if res := eng.CheckCaptivePortal(ctx); res.CaptivePortal || res.StatusCode != 204 {
		t.Errorf("CheckCaptivePortal sim unexpected: %+v", res)
	}
	if res := eng.CheckDNS(ctx, "example.com"); res.HijackSuspect || len(res.SystemIPs) == 0 {
		t.Errorf("CheckDNS sim unexpected: %+v", res)
	}
	if res := eng.TCPPing(ctx, "192.168.1.1", 80); !res.Reachable {
		t.Errorf("TCPPing sim unexpected: %+v", res)
	}
	if err := eng.SendWakeOnLAN("AA:BB:CC:DD:EE:FF", ""); err != nil {
		t.Errorf("SendWakeOnLAN valid MAC failed: %v", err)
	}
	if err := eng.SendWakeOnLAN("bad-mac", ""); err == nil {
		t.Errorf("expected invalid MAC error")
	}
	if len(eng.ListAlerts(20)) == 0 {
		t.Errorf("expected alerts recorded for SceneOfficeMix")
	}

	cfg := eng.Settings()
	cfg.ScanIntervalMs = 100 // below MinScanIntervalMs -> sanitized to 500
	eng.UpdateSettings(cfg)
	if eng.Settings().ScanIntervalMs != config.MinScanIntervalMs {
		t.Errorf("expected sanitized ScanIntervalMs=%d, got %d", config.MinScanIntervalMs, eng.Settings().ScanIntervalMs)
	}
}

func TestEngineStartStopRaceAndNoGoroutineLeak(t *testing.T) {
	baseGoroutines := runtime.NumGoroutine()
	eng, _ := newTestEngine(t, wifidrv.SceneEvilTwinAttack, true)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	eng.Start(ctx)
	eng.Start(ctx) // idempotent

	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for range 15 {
				_ = eng.Snapshot()
				time.Sleep(5 * time.Millisecond)
			}
		})
	}
	time.Sleep(250 * time.Millisecond)
	wg.Wait()

	eng.Stop()
	eng.Stop() // idempotent

	// Allow runtime scheduler brief settle before checking goroutine baseline.
	time.Sleep(30 * time.Millisecond)
	after := runtime.NumGoroutine()
	if after > baseGoroutines+2 {
		t.Errorf("potential goroutine leak: before=%d after=%d", baseGoroutines, after)
	}
}

func TestNilDepsSafety(t *testing.T) {
	eng := NewEngine(nil, nil, nil, nil, nil, nil, "", config.DefaultSettings())
	ctx := context.Background()
	if _, err := eng.AdapterInfo(ctx); err == nil {
		t.Error("expected AdapterInfo error with nil transport")
	}
	if _, err := eng.ScanNow(ctx, false); err == nil {
		t.Error("expected ScanNow error with nil transport")
	}
	if _, err := eng.RefreshLAN(ctx); err == nil {
		t.Error("expected RefreshLAN error with nil transport")
	}
	if _, err := eng.SaveCapture("x", ""); err == nil {
		t.Error("expected SaveCapture error with nil store")
	}
	if _, _, err := eng.ExportBeaconsPCAP("x", ""); err == nil {
		t.Error("expected ExportBeaconsPCAP error with empty exportsDir")
	}
	if _, err := eng.LearnHomeBaseline(ctx); err == nil {
		t.Error("expected LearnHomeBaseline error with nil known store")
	}
	if err := eng.ClearBaseline(); err == nil {
		t.Error("expected ClearBaseline error with nil known store")
	}
	if err := eng.TrustSingleAP("AA:BB:CC:DD:EE:FF"); err == nil {
		t.Error("expected TrustSingleAP error with nil known store")
	}
	if err := eng.SaveWoLHost(wifistore.WoLHost{Name: "PC", MAC: "AA:BB:CC:DD:EE:FF"}); err == nil {
		t.Error("expected SaveWoLHost error with nil known store")
	}
	if list, err := eng.ListCaptures(); err != nil || len(list) != 0 {
		t.Errorf("expected nil captures with nil store, got %d %v", len(list), err)
	}
	if _, err := eng.LoadCapture("x"); err == nil {
		t.Error("expected LoadCapture error with nil store")
	}
	if err := eng.DeleteCapture("x"); err == nil {
		t.Error("expected DeleteCapture error with nil store")
	}
	if alerts := eng.ListAlerts(5); len(alerts) != 0 {
		t.Errorf("expected empty alerts with nil store")
	}
	if evs := eng.ListMotionEvents(5); len(evs) != 0 {
		t.Errorf("expected empty motion events initially")
	}
	_ = eng.Snapshot()
}

type stubTransport struct {
	adapter wifidrv.AdapterInfo
	aps     []wifidrv.APRecord
	link    wifidrv.LinkSample
	hosts   []wifidrv.LANHost
	sim     bool
}

func (s *stubTransport) AdapterInfo(context.Context) (wifidrv.AdapterInfo, error) { return s.adapter, nil }
func (s *stubTransport) ScanAPs(context.Context, bool) ([]wifidrv.APRecord, error) {
	return slices.Clone(s.aps), nil
}
func (s *stubTransport) LinkMetrics(context.Context) (wifidrv.LinkSample, error) { return s.link, nil }
func (s *stubTransport) LANNeighbors(context.Context) ([]wifidrv.LANHost, error) {
	return slices.Clone(s.hosts), nil
}
func (s *stubTransport) IsSim() bool { return s.sim }

func TestNeuralMotionAndFallbackBranches(t *testing.T) {
	ctx := context.Background()

	// Exercise loaded WiFiMotionNet-1D inference across 25 ticks.
	engML, _ := newTestEngine(t, wifidrv.SceneMotionTripwireWalk, true)
	if info, err := engML.AdapterInfo(ctx); err != nil || info.Name != "wlan0" {
		t.Fatalf("AdapterInfo failed: %+v %v", info, err)
	}
	engML.SetMotionArmed(true)
	for range 25 {
		engML.linkMotionStep(ctx)
	}
	if engML.Snapshot().Motion.State == "" {
		t.Errorf("expected non-empty neural motion state")
	}

	// Exercise disconnected link -> MotionStateLinkDrop and in-memory motion event listing.
	stub := &stubTransport{sim: true, link: wifidrv.LinkSample{Connected: false}}
	engDrop := NewEngine(stub, nil, nil, nil, nil, nil, "", config.DefaultSettings())
	engDrop.SetMotionArmed(true)
	engDrop.linkMotionStep(ctx)
	if got := engDrop.Snapshot().Motion.State; got != MotionStateLinkDrop {
		t.Errorf("disconnected motion state = %s, want %s", got, MotionStateLinkDrop)
	}
	// Exercise fallbackMotionClassify door & RF interference branches.
	if st, _, _ := fallbackMotionClassify(1.0, 0.5, 0.35, 1.0); st != MotionStateInterference {
		t.Errorf("expected RF_Interference, got %s", st)
	}
	if st, _, _ := fallbackMotionClassify(2.0, 7.0, 0.02, 1.0); st != MotionStateDoor {
		t.Errorf("expected Door_Event, got %s", st)
	}
	if motionEventKind(MotionStateDoor) != "DOOR_STEP" || motionEventKind(MotionStateInterference) != "RF_INTERFERENCE" || motionEventKind(MotionStateWalking) != "HUMAN_WALK" {
		t.Errorf("motionEventKind mismatch")
	}

	// Exercise fallbackClassifyAP across all OUI categories + Drone + Rogue.
	cats := []ieparse.OUICategory{
		ieparse.OUICatConsumerRouter, ieparse.OUICatEnterprise, ieparse.OUICatMesh,
		ieparse.OUICatISP, ieparse.OUICatApplePhone, ieparse.OUICatAndroidPhone,
		ieparse.OUICatIPCamera, ieparse.OUICatIoTESP, ieparse.OUICatPrinter, ieparse.OUICatCarDrone,
	}
	for _, cat := range cats {
		res := fallbackClassifyAP(wifidrv.APRecord{OUICat: cat, BSSID: "00:11:22:33:44:55"})
		if !res.Valid || res.Label == "Unknown_AP" {
			t.Errorf("fallbackClassifyAP(%v) = %+v", cat, res)
		}
	}
	if res := fallbackClassifyAP(wifidrv.APRecord{BSSID: "60:60:1F:01:02:03", Vendor: "DJI", SSID: "Mavic_Drone"}); res.Label != "Drone_FPV" {
		t.Errorf("expected Drone_FPV, got %+v", res)
	}
	if res := fallbackClassifyAP(wifidrv.APRecord{BSSID: "DE:AD:BE:00:00:01", IE: ieparse.BeaconIEInfo{IsOpen: true}}); res.Label != "Rogue_Hostapd" {
		t.Errorf("expected Rogue_Hostapd, got %+v", res)
	}
}

func TestSafetyChecksTrustedCloneAndExportBranches(t *testing.T) {
	ctx := context.Background()

	// Untrusted BSSID cloning a trusted SSID with mismatched IE fingerprint (same security).
	known := wifistore.KnownEnv{
		TrustedAPs: []wifistore.TrustedAP{
			{BSSID: "04:D4:C4:11:22:33", SSID: "OfficeNet", Security: "WPA2", IEFingerprintHex: "1122334455667788"},
		},
	}
	aps := []APSnapshot{
		{APRecord: wifidrv.APRecord{BSSID: "04:D4:C4:11:22:33", SSID: "OfficeNet", RSSI: -50, IE: ieparse.BeaconIEInfo{IsWPA2: true, SecurityLabel: "WPA2", FingerprintHex: "1122334455667788"}}},
		{APRecord: wifidrv.APRecord{BSSID: "AA:BB:CC:11:22:33", SSID: "OfficeNet", RSSI: -44, IE: ieparse.BeaconIEInfo{IsWPA2: true, SecurityLabel: "WPA2", FingerprintHex: "9988776655443322"}}},
	}
	rep, reasons := AnalyzeWIDS(aps, known, wifidrv.AdapterInfo{}, nil, false)
	if rep.EvilTwinCount != 1 || reasons["AA:BB:CC:11:22:33"] == "" {
		t.Errorf("expected untrusted fingerprint-mismatch clone flagged, got %+v %+v", rep, reasons)
	}

	// SafetyCheck helpers & grade ladder A..F.
	if c := checkAPEncryption(APSnapshot{}, false); c.Pass {
		t.Error("expected fail for missing AP")
	}
	if c := checkAPEncryption(APSnapshot{APRecord: wifidrv.APRecord{Grade: ieparse.SecurityGrade{Grade: "D"}}}, true); c.Pass || c.Severity != severityHigh {
		t.Errorf("unexpected grade D check: %+v", c)
	}
	if c := checkPMFAndWPS(APSnapshot{APRecord: wifidrv.APRecord{IE: ieparse.BeaconIEInfo{WPSPresent: true, WPSLocked: false}}}, true); c.Pass {
		t.Error("expected fail for unlocked WPS")
	}
	if c := checkCaptivePortalSafety(lanprobe.HTTPProbeResult{CaptivePortal: true, StatusCode: 302}); c.Pass {
		t.Error("expected fail for captive portal")
	}
	if c := checkARPSafety(lanprobe.ARPSpoofAlert{Suspected: true, Detail: "spoof"}); c.Pass {
		t.Error("expected fail for ARP spoof")
	}
	if c := checkDNSSafety(lanprobe.DNSCheckResult{HijackSuspect: true}); c.Pass {
		t.Error("expected fail for DNS hijack")
	}
	for _, sc := range []struct {
		score int
		grade string
	}{{95, "A"}, {80, "B"}, {65, "C"}, {45, "D"}, {10, "F"}} {
		if g, _ := gradePublicSafety(sc.score); g != sc.grade {
			t.Errorf("gradePublicSafety(%d) = %s, want %s", sc.score, g, sc.grade)
		}
	}

	// Sim port audits for router, printer, IoT, device + BSSID-filtered PCAP + default name.
	eng, _ := newTestEngine(t, wifidrv.SceneOfficeMix, false)
	_, _ = eng.ScanNow(ctx, false)
	hosts, _ := eng.RefreshLAN(ctx)
	for _, h := range hosts {
		findings := eng.AuditHostPorts(ctx, h.IP, []int{22, 53, 80, 554, 1883, 9100})
		if len(findings) != 6 {
			t.Errorf("expected 6 port findings for %s, got %d", h.IP, len(findings))
		}
	}
	bssid := eng.Snapshot().APs[0].BSSID
	if _, n, err := eng.ExportBeaconsPCAP("", bssid); err != nil || n != 1 {
		t.Errorf("default-named filtered PCAP export failed: n=%d err=%v", n, err)
	}

	// Cover HumanizeAP hidden/ML-tag/security-tag branches and verdict headlines.
	hiddenML := APSnapshot{APRecord: wifidrv.APRecord{Vendor: "Unknown"}, APClass: wifiml.APResult{Valid: true, Label: "IoT_SoftAP"}}
	if got := HumanizeAP(hiddenML); !strings.Contains(got, "<Hidden>") || !strings.Contains(got, "IoT SoftAP") {
		t.Errorf("HumanizeAP(hiddenML) = %q", got)
	}
	secOnly := APSnapshot{APRecord: wifidrv.APRecord{SSID: "Cafe", Vendor: "Unknown", IE: ieparse.BeaconIEInfo{SecurityLabel: "WPA2"}}}
	if got := HumanizeAP(secOnly); got != "Cafe (WPA2)" {
		t.Errorf("HumanizeAP(secOnly) = %q", got)
	}
	if h := alertHeadline(WIDSReport{ARPSpoof: lanprobe.ARPSpoofAlert{Suspected: true}}); !strings.Contains(h, "ARP") {
		t.Errorf("alertHeadline ARP = %q", h)
	}
	if h := alertHeadline(WIDSReport{DNSHijack: true}); !strings.Contains(h, "DNS") {
		t.Errorf("alertHeadline DNS = %q", h)
	}
	if h := warnHeadline(WIDSReport{OpenAPCount: 2}); !strings.Contains(h, "unencrypted") {
		t.Errorf("warnHeadline OpenAP = %q", h)
	}
	if h := warnHeadline(WIDSReport{Alerts: []WIDSAlert{{Kind: "OTHER"}}}); !strings.Contains(h, "warning") {
		t.Errorf("warnHeadline generic = %q", h)
	}

	// Cover in-memory ListMotionEvents(limit) when motionLog is nil and CalibrateMotion on cached RSSI.
	memEng := NewEngine(&stubTransport{sim: true, link: wifidrv.LinkSample{Connected: true, RSSI: -52}}, nil, nil, nil, nil, nil, "", config.DefaultSettings())
	memEng.linkMotion.link.RSSI = -52
	memEng.CalibrateMotion()
	memEng.linkMotion.events = []wifistore.MotionEvent{{Kind: "HUMAN_WALK"}, {Kind: "DOOR_STEP"}}
	if got := memEng.ListMotionEvents(1); len(got) != 1 {
		t.Errorf("ListMotionEvents(1) len = %d, want 1", len(got))
	}
	if got := memEng.ListMotionEvents(0); len(got) != 2 {
		t.Errorf("ListMotionEvents(0) len = %d, want 2", len(got))
	}
}
