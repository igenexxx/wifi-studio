package wifiml

import (
	"crypto/sha256"
	"encoding/binary"
	json "encoding/json/v2"
	"errors"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// --- Synthetic .czml v1 builder for deterministic unit, adversarial, and benchmark tests ---

type synthLayerSpec struct {
	op, act        uint8
	ic, oc         uint16
	k, s, d, pad   uint8
	scales, biases []float32
	weights        []int8
}

func makeLayerSpec(op, act uint8, ic, oc uint16, k, s, d, pad uint8, seed int) synthLayerSpec {
	var wCnt int
	switch op {
	case opConv1D:
		wCnt = int(oc) * int(ic) * int(k)
	case opDepthwiseConv1D:
		wCnt = int(oc) * int(k)
	default:
		wCnt = int(oc) * int(ic)
	}
	scales := make([]float32, oc)
	biases := make([]float32, oc)
	weights := make([]int8, wCnt)
	for i := range oc {
		scales[i] = 0.004 + float32((int(i)+seed)%7)*0.0005
		biases[i] = float32(((int(i)+seed)%5)-2) * 0.05
	}
	for i := range wCnt {
		weights[i] = int8(((i*31 + seed*17) % 19) - 9)
	}
	return synthLayerSpec{
		op: op, act: act, ic: ic, oc: oc, k: k, s: s, d: d, pad: pad,
		scales: scales, biases: biases, weights: weights,
	}
}

func buildSynthCZML(
	domain, mver, flags uint16,
	tempFine, tempCoarse float32,
	labels []string,
	layers []synthLayerSpec,
) []byte {
	var body []byte
	for _, lbl := range labels {
		body = append(body, byte(len(lbl)))
		body = append(body, lbl...)
	}
	var hdr [czmlLayerHdr]byte
	var f4 [4]byte
	for _, ly := range layers {
		hdr[0] = ly.op
		hdr[1] = ly.act
		binary.LittleEndian.PutUint16(hdr[2:4], ly.ic)
		binary.LittleEndian.PutUint16(hdr[4:6], ly.oc)
		hdr[6] = ly.k
		hdr[7] = ly.s
		hdr[8] = ly.d
		hdr[9] = ly.pad
		binary.LittleEndian.PutUint32(hdr[10:14], math.Float32bits(1.0))
		binary.LittleEndian.PutUint32(hdr[14:18], math.Float32bits(0.0))
		body = append(body, hdr[:]...)
		for _, sc := range ly.scales {
			binary.LittleEndian.PutUint32(f4[:], math.Float32bits(sc))
			body = append(body, f4[:]...)
		}
		for _, bi := range ly.biases {
			binary.LittleEndian.PutUint32(f4[:], math.Float32bits(bi))
			body = append(body, f4[:]...)
		}
		for _, w := range ly.weights {
			body = append(body, byte(w))
		}
	}
	sum := sha256.Sum256(body)
	var fileHdr [czmlHeaderSize]byte
	copy(fileHdr[0:4], czmlMagic)
	binary.LittleEndian.PutUint16(fileHdr[4:6], czmlVersion)
	binary.LittleEndian.PutUint16(fileHdr[6:8], domain)
	binary.LittleEndian.PutUint16(fileHdr[8:10], mver)
	binary.LittleEndian.PutUint16(fileHdr[10:12], flags)
	binary.LittleEndian.PutUint32(fileHdr[12:16], uint32(len(body)))
	copy(fileHdr[16:48], sum[:])
	binary.LittleEndian.PutUint32(fileHdr[48:52], math.Float32bits(tempFine))
	binary.LittleEndian.PutUint32(fileHdr[52:56], math.Float32bits(tempCoarse))
	binary.LittleEndian.PutUint32(fileHdr[56:60], 0)
	binary.LittleEndian.PutUint16(fileHdr[60:62], uint16(len(labels)))
	binary.LittleEndian.PutUint16(fileHdr[62:64], uint16(len(layers)))
	return append(fileHdr[:], body...)
}

func buildSynthWiFiAPBytes() []byte {
	labels := []string{
		"Consumer_Router", "Enterprise_AP", "Mesh_Node", "ISP_Gateway",
		"iOS_Hotspot", "Android_Hotspot", "IP_Camera_NVR", "IoT_SoftAP",
		"Printer_Direct", "Car_WiFi", "Drone_FPV", "Rogue_Hostapd",
		"Travel_Router", "Unknown_AP",
	}
	layers := []synthLayerSpec{
		makeLayerSpec(opConv1D, actReLU6, APRawChannels, 20, 3, 1, 1, 1, 1),
		makeLayerSpec(opDepthwiseConv1D, actReLU6, 20, 20, 3, 2, 1, 1, 2),
		makeLayerSpec(opPointwiseConv1D, actReLU6, 20, 24, 1, 1, 1, 0, 3),
		makeLayerSpec(opLinear, actReLU6, APTabDim, 32, 1, 1, 1, 0, 4),
		makeLayerSpec(opLinear, actReLU6, 80, 48, 1, 1, 1, 0, 5),
		makeLayerSpec(opLinear, actNone, 48, APEmbedDim, 1, 1, 1, 0, 6),
		makeLayerSpec(opLinear, actNone, 48, APNumClasses, 1, 1, 1, 0, 7),
	}
	return buildSynthCZML(DomainWiFiAPNet, 100, 4, 0.85, 1.0, labels, layers)
}

func buildSynthWiFiMotionBytes() []byte {
	labels := []string{
		"Still_Empty", "Human_Walking", "Door_Event", "RF_Interference", "Link_Drop",
	}
	layers := []synthLayerSpec{
		makeLayerSpec(opConv1D, actReLU6, MotionChannels, 24, 3, 1, 1, 1, 10),
		makeLayerSpec(opDepthwiseConv1D, actReLU6, 24, 24, 3, 1, 1, 1, 11),
		makeLayerSpec(opPointwiseConv1D, actReLU6, 24, 32, 1, 1, 1, 0, 12),
		makeLayerSpec(opDepthwiseConv1D, actReLU6, 32, 32, 3, 1, 2, 2, 13),
		makeLayerSpec(opPointwiseConv1D, actReLU6, 32, 32, 1, 1, 1, 0, 14),
		makeLayerSpec(opLinear, actReLU6, 64, 24, 1, 1, 1, 0, 15),
		makeLayerSpec(opLinear, actNone, 24, MotionNumClasses, 1, 1, 1, 0, 16),
	}
	return buildSynthCZML(DomainWiFiMotionNet, 100, 0, 0.9, 1.0, labels, layers)
}

func buildSynthWiFiThreatAEBytes(mu, sigma float32) []byte {
	labels := []string{
		"Security downgrade / open or legacy cipher",
		"Unlocked WPS PIN vulnerability",
		"Suspicious hostapd/ESP32 IE or spoofed MAC",
		"RF band/capability or BSS load anomaly",
	}
	layers := []synthLayerSpec{
		makeLayerSpec(opLinear, actReLU6, APTabDim, 48, 1, 1, 1, 0, 20),
		makeLayerSpec(opLinear, actReLU6, 48, 24, 1, 1, 1, 0, 21),
		makeLayerSpec(opLinear, actReLU6, 24, 12, 1, 1, 1, 0, 22),
		makeLayerSpec(opLinear, actReLU6, 12, 24, 1, 1, 1, 0, 23),
		makeLayerSpec(opLinear, actReLU6, 24, 48, 1, 1, 1, 0, 24),
		makeLayerSpec(opLinear, actNone, 48, APTabDim, 1, 1, 1, 0, 25),
	}
	return buildSynthCZML(DomainWiFiThreatAE, 100, 0, mu, sigma, labels, layers)
}

// --- Adversarial .czml Loader & Geometry Validation Tests ---

func TestLoadCZMLAdversarialErrors(t *testing.T) {
	valid := buildSynthWiFiThreatAEBytes(0.01, 0.005)

	badMagic := append([]byte(nil), valid...)
	badMagic[0] = 'X'

	badVer := append([]byte(nil), valid...)
	binary.LittleEndian.PutUint16(badVer[4:6], 99)

	badReserved := append([]byte(nil), valid...)
	binary.LittleEndian.PutUint32(badReserved[56:60], 1)

	badBodyLen := append([]byte(nil), valid...)
	binary.LittleEndian.PutUint32(badBodyLen[12:16], 10)

	badSHA := append([]byte(nil), valid...)
	badSHA[len(badSHA)-1] ^= 0xFF

	// Trailing byte appended with recomputed header length & SHA-256 must fail strict parser.
	trailingBody := append(append([]byte(nil), valid[czmlHeaderSize:]...), 0xAA)
	trailingSum := sha256.Sum256(trailingBody)
	withTrailing := append([]byte(nil), valid[:czmlHeaderSize]...)
	binary.LittleEndian.PutUint32(withTrailing[12:16], uint32(len(trailingBody)))
	copy(withTrailing[16:48], trailingSum[:])
	withTrailing = append(withTrailing, trailingBody...)

	// Truncated label body with valid SHA-256.
	truncLblBody := []byte{10, 'A', 'B'}
	truncLblSum := sha256.Sum256(truncLblBody)
	var truncLblHdr [czmlHeaderSize]byte
	copy(truncLblHdr[0:4], czmlMagic)
	binary.LittleEndian.PutUint16(truncLblHdr[4:6], czmlVersion)
	binary.LittleEndian.PutUint16(truncLblHdr[6:8], 99)
	binary.LittleEndian.PutUint32(truncLblHdr[12:16], uint32(len(truncLblBody)))
	copy(truncLblHdr[16:48], truncLblSum[:])
	binary.LittleEndian.PutUint16(truncLblHdr[60:62], 1)
	truncLbl := append(truncLblHdr[:], truncLblBody...)

	cases := []struct {
		name    string
		blob    []byte
		domain  uint16
		wantErr error
	}{
		{"empty input", nil, 0, ErrInvalidCZML},
		{"truncated header", make([]byte, 16), 0, ErrInvalidCZML},
		{"oversized >2MiB", make([]byte, czmlMaxBytes+1), 0, ErrModelTooHuge},
		{"bad magic", badMagic, 0, ErrInvalidCZML},
		{"unsupported version", badVer, 0, ErrInvalidCZML},
		{"non-zero reserved", badReserved, 0, ErrInvalidCZML},
		{"body length mismatch", badBodyLen, DomainWiFiThreatAE, ErrInvalidCZML},
		{"domain mismatch", valid, DomainWiFiAPNet, ErrDomain},
		{"bad sha256", badSHA, DomainWiFiThreatAE, ErrChecksum},
		{"trailing bytes", withTrailing, DomainWiFiThreatAE, ErrInvalidCZML},
		{"truncated label", truncLbl, 0, ErrInvalidCZML},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := LoadCZMLBytes(tc.blob, tc.domain)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("got err=%v want %v", err, tc.wantErr)
			}
		})
	}
}

func TestValidateDomainTopologiesAndOps(t *testing.T) {
	// Wrong layer count / dims / conv params for each domain.
	badCases := []struct {
		name   string
		domain uint16
		labels []string
		layers []synthLayerSpec
	}{
		{
			name:   "APNet wrong layer count",
			domain: DomainWiFiAPNet,
			labels: make([]string, APNumClasses),
			layers: []synthLayerSpec{makeLayerSpec(opLinear, actNone, 4, 4, 1, 1, 1, 0, 1)},
		},
		{
			name:   "APNet wrong conv stride",
			domain: DomainWiFiAPNet,
			labels: make([]string, APNumClasses),
			layers: []synthLayerSpec{
				makeLayerSpec(opConv1D, actReLU6, APRawChannels, 20, 3, 1, 1, 1, 1),
				makeLayerSpec(opDepthwiseConv1D, actReLU6, 20, 20, 3, 1, 1, 1, 2), // stride 1 != 2
				makeLayerSpec(opPointwiseConv1D, actReLU6, 20, 24, 1, 1, 1, 0, 3),
				makeLayerSpec(opLinear, actReLU6, APTabDim, 32, 1, 1, 1, 0, 4),
				makeLayerSpec(opLinear, actReLU6, 80, 48, 1, 1, 1, 0, 5),
				makeLayerSpec(opLinear, actNone, 48, APEmbedDim, 1, 1, 1, 0, 6),
				makeLayerSpec(opLinear, actNone, 48, APNumClasses, 1, 1, 1, 0, 7),
			},
		},
		{
			name:   "MotionNet wrong dilation",
			domain: DomainWiFiMotionNet,
			labels: make([]string, MotionNumClasses),
			layers: []synthLayerSpec{
				makeLayerSpec(opConv1D, actReLU6, MotionChannels, 24, 3, 1, 1, 1, 1),
				makeLayerSpec(opDepthwiseConv1D, actReLU6, 24, 24, 3, 1, 1, 1, 2),
				makeLayerSpec(opPointwiseConv1D, actReLU6, 24, 32, 1, 1, 1, 0, 3),
				makeLayerSpec(opDepthwiseConv1D, actReLU6, 32, 32, 3, 1, 1, 1, 4), // d=1,p=1 != d=2,p=2
				makeLayerSpec(opPointwiseConv1D, actReLU6, 32, 32, 1, 1, 1, 0, 5),
				makeLayerSpec(opLinear, actReLU6, 64, 24, 1, 1, 1, 0, 6),
				makeLayerSpec(opLinear, actNone, 24, MotionNumClasses, 1, 1, 1, 0, 7),
			},
		},
		{
			name:   "ThreatAE wrong label count",
			domain: DomainWiFiThreatAE,
			labels: []string{"OnlyOne"},
			layers: []synthLayerSpec{
				makeLayerSpec(opLinear, actReLU6, APTabDim, 48, 1, 1, 1, 0, 1),
				makeLayerSpec(opLinear, actReLU6, 48, 24, 1, 1, 1, 0, 2),
				makeLayerSpec(opLinear, actReLU6, 24, 12, 1, 1, 1, 0, 3),
				makeLayerSpec(opLinear, actReLU6, 12, 24, 1, 1, 1, 0, 4),
				makeLayerSpec(opLinear, actReLU6, 24, 48, 1, 1, 1, 0, 5),
				makeLayerSpec(opLinear, actNone, 48, APTabDim, 1, 1, 1, 0, 6),
			},
		},
		{
			name:   "ThreatAE wrong dims",
			domain: DomainWiFiThreatAE,
			labels: []string{"A", "B", "C", "D"},
			layers: []synthLayerSpec{
				makeLayerSpec(opLinear, actReLU6, APTabDim, 48, 1, 1, 1, 0, 1),
				makeLayerSpec(opLinear, actReLU6, 48, 24, 1, 1, 1, 0, 2),
				makeLayerSpec(opLinear, actReLU6, 24, 16, 1, 1, 1, 0, 3), // 16 != 12
				makeLayerSpec(opLinear, actReLU6, 16, 24, 1, 1, 1, 0, 4),
				makeLayerSpec(opLinear, actReLU6, 24, 48, 1, 1, 1, 0, 5),
				makeLayerSpec(opLinear, actNone, 48, APTabDim, 1, 1, 1, 0, 6),
			},
		},
		{
			name:   "unsupported op",
			domain: 99,
			layers: []synthLayerSpec{{op: 99, ic: 2, oc: 2, k: 1, scales: []float32{1, 1}, biases: []float32{0, 0}, weights: make([]int8, 4)}},
		},
		{
			name:   "conv1d k=0",
			domain: 99,
			layers: []synthLayerSpec{{op: opConv1D, ic: 2, oc: 2, k: 0, scales: []float32{1, 1}, biases: []float32{0, 0}}},
		},
		{
			name:   "dwconv ic!=oc",
			domain: 99,
			layers: []synthLayerSpec{{op: opDepthwiseConv1D, ic: 2, oc: 3, k: 3, scales: []float32{1, 1, 1}, biases: []float32{0, 0, 0}, weights: make([]int8, 9)}},
		},
		{
			name:   "invalid activation",
			domain: 99,
			layers: []synthLayerSpec{{op: opLinear, act: 9, ic: 2, oc: 2, k: 1, scales: []float32{1, 1}, biases: []float32{0, 0}, weights: make([]int8, 4)}},
		},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			blob := buildSynthCZML(tc.domain, 100, 0, 1.0, 1.0, tc.labels, tc.layers)
			if _, err := LoadCZMLBytes(blob, tc.domain); !errors.Is(err, ErrInvalidCZML) {
				t.Fatalf("got err=%v want ErrInvalidCZML", err)
			}
		})
	}
}

func TestLoadSuiteOverrideFallbackAndTempSanitization(t *testing.T) {
	// 1. Default LoadSuite succeeds whether embedded models exist yet or not.
	s, err := LoadSuite("")
	if err != nil {
		t.Fatalf("LoadSuite embedded failed: %v", err)
	}
	_ = s.Infos()

	// 2. Override dir with all 3 synthetic models loads cleanly with override: source prefix.
	dir := t.TempDir()
	files := map[string][]byte{
		"wifi_ap_v1.czml":        buildSynthWiFiAPBytes(),
		"wifi_motion_v1.czml":    buildSynthWiFiMotionBytes(),
		"wifi_threat_ae_v1.czml": buildSynthWiFiThreatAEBytes(0.0, 0.004),
	}
	for name, blob := range files {
		if err := os.WriteFile(filepath.Join(dir, name), blob, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	s2, err := LoadSuite(dir)
	if err != nil {
		t.Fatalf("LoadSuite override failed: %v", err)
	}
	if s2.APNet == nil || s2.MotionNet == nil || s2.ThreatAE == nil {
		t.Fatalf("expected all 3 models loaded, got %+v", s2)
	}
	// ThreatAE allows TempFine == 0 (mu >= 0).
	if s2.ThreatAE.TempFine != 0 {
		t.Fatalf("expected ThreatAE TempFine=0 preserved, got %v", s2.ThreatAE.TempFine)
	}
	infos := s2.Infos()
	wantNames := []string{"WiFiAPNet-1D", "WiFiMotionNet-1D", "WiFiThreatAE"}
	if len(infos) != 3 {
		t.Fatalf("expected 3 ModelInfos, got %d", len(infos))
	}
	for i, wn := range wantNames {
		if infos[i].Name != wn || !strings.HasPrefix(infos[i].Source, "override:") {
			t.Fatalf("infos[%d]=%+v want name=%q override source", i, infos[i], wn)
		}
	}

	// 3. Corrupt override MUST return ErrChecksum (never fall back silently).
	corrupt := append([]byte(nil), files["wifi_motion_v1.czml"]...)
	corrupt[len(corrupt)-1] ^= 0xAA
	if err := os.WriteFile(filepath.Join(dir, "wifi_motion_v1.czml"), corrupt, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSuite(dir); !errors.Is(err, ErrChecksum) {
		t.Fatalf("expected ErrChecksum for corrupt override, got %v", err)
	}

	// 4. Sanitize temp: unknown classifier domain normalizes <=0 / NaN to 1.0, ThreatAE clamps <0 / NaN to 0.
	unk := buildSynthCZML(99, 1, 0, -2.0, float32(math.NaN()), []string{"A"}, []synthLayerSpec{
		makeLayerSpec(opLinear, actNone, 4, 2, 1, 1, 1, 0, 1),
	})
	mUnk, err := LoadCZMLBytes(unk, 0)
	if err != nil {
		t.Fatal(err)
	}
	if mUnk.Info().Name != "CZML-99" || mUnk.TempFine != 1.0 || mUnk.TempCoarse != 1.0 {
		t.Fatalf("unexpected unknown domain metadata: %+v", mUnk)
	}
	aeNeg := buildSynthWiFiThreatAEBytes(-0.5, float32(math.Inf(1)))
	mAE, err := LoadCZMLBytes(aeNeg, DomainWiFiThreatAE)
	if err != nil {
		t.Fatal(err)
	}
	if mAE.TempFine != 0 || mAE.TempCoarse != 0 {
		t.Fatalf("expected ThreatAE invalid temps clamped to 0, got fine=%v coarse=%v", mAE.TempFine, mAE.TempCoarse)
	}

	// 5. Nil receiver safety.
	var nilModel *CZMLModel
	var nilSuite *Suite
	if nilModel.Info().Name != "" || nilSuite.Infos() != nil {
		t.Fatal("expected zero info for nil model/suite")
	}
}

// --- Kernel Math Verification (including strided/dilated conv1DOutLen) ---

func TestConv1DKernelsAndOutLenFormula(t *testing.T) {
	// Verify conv1DOutLen matches PyTorch / czml_io.py line 540 across odd/even & dilated combos.
	lenCases := []struct {
		seq, k, s, d, p, want int
	}{
		{32, 3, 1, 1, 1, 32},
		{32, 3, 2, 1, 1, 16},
		{15, 3, 2, 1, 1, 8}, // differs from seq/stride!
		{32, 3, 1, 2, 2, 32},
		{2, 5, 1, 1, 0, 0}, // kernel wider than input -> 0
	}
	for _, tc := range lenCases {
		if got := conv1DOutLen(tc.seq, tc.k, tc.s, tc.d, tc.p); got != tc.want {
			t.Fatalf("conv1DOutLen(%d,%d,%d,%d,%d)=%d want %d", tc.seq, tc.k, tc.s, tc.d, tc.p, got, tc.want)
		}
	}

	// Exact Conv1D, strided DWConv1D, PWConv1D (Tanh), and poolAvgMax1D math check.
	src := []float32{
		1, 2, 3, 4, // ch0
		-1, 0, 1, 2, // ch1
	}
	var qBuf [16]int8
	dwStride2 := Layer{
		OpType: opDepthwiseConv1D, Activation: actReLU6, InChannels: 2, OutChannels: 2,
		KernelSize: 3, Stride: 2, Dilation: 1, Pad: 1,
		WeightScales: []float32{1, 1}, Biases: []float32{0, 0},
		Weights: []int8{1, 1, 1, 1, 1, 1},
	}
	dwOut := make([]float32, 4) // [2, 2]
	runDepthwiseConv1D(dwOut, src, qBuf[:], 4, &dwStride2)
	// ch0: t=0 -> 0+1+2=3; t=1 (inT=1,2,3) -> 2+3+4=9 -> ReLU6=6
	// ch1: t=0 -> 0-1+0=-1 -> ReLU6=0; t=1 -> 0+1+2=3
	wantDW := []float32{3, 6, 0, 3}
	assertFloatSliceClose(t, "dw_stride2", 0, dwOut, wantDW, 0.1)

	pwTanh := Layer{
		OpType: opPointwiseConv1D, Activation: actTanh, InChannels: 2, OutChannels: 1,
		KernelSize: 1, Stride: 1, Dilation: 1, Pad: 0,
		WeightScales: []float32{1}, Biases: []float32{0},
		Weights: []int8{1, -1},
	}
	pwOut := make([]float32, 4)
	runPointwiseConv1D(pwOut, src, qBuf[:], 4, &pwTanh)
	wantTanh := float32(math.Tanh(2.0))
	assertFloatSliceClose(t, "pw_tanh", 0, pwOut, []float32{wantTanh, wantTanh, wantTanh, wantTanh}, 0.02)

	var poolOut [4]float32
	poolAvgMax1D(poolOut[:], src, 2, 4)
	assertFloatSliceClose(t, "pool", 0, poolOut[:], []float32{2.5, 0.5, 4.0, 2.0}, 1e-6)
	poolAvgMax1D(poolOut[:], src, 2, 0)
	assertFloatSliceClose(t, "pool_empty", 0, poolOut[:], []float32{0, 0, 0, 0}, 1e-6)
}

// --- Feature Extraction, Ring Buffer, Inference, and Kalman Unit Tests ---

func TestExtractAPFeatures(t *testing.T) {
	// Verify Go 1.27 promoted field literals on APFeatureInput work cleanly across all sub-structs.
	in := APFeatureInput{
		RSSI:             -65,
		Channel:          6,
		BeaconIntervalTU: 0, // default 100 -> 100/500 = 0.2
		OUICategory:      5,
		LocallyAdminMAC:  true,
		HasHT:            true,
		HasHT40:          true,
		HasVHT:           false,
		HasHE:            true,
		IsOpen:           false,
		IsWEP:            false,
		IsWPA1:           false,
		IsWPA2:           true,
		IsWPA3:           true,
		IsEnterprise:     false,
		PMFCapable:       true,
		PMFRequired:      true,
		WPSPresent:       true,
		WPSUnlocked:      false,
		HasBSSLoad:       true,
		StationCount:     16,
		ChannelUtilPct:   45,
		Has80211k:        true,
		Has80211v:        false,
		Has80211r:        true,
		HasCountryIE:     true,
		HiddenSSID:       false,
		SSIDLen:          16,
		TotalIEBytes:     256,
		IECount:          2,
		VendorIECount:    3,
		RawTags: [APRawLen]RawTagSlot{
			{ID: 0, Len: 16, FirstByte: 'M', IsVendor: false},
			{ID: 221, Len: 24, FirstByte: 0x00, IsVendor: true},
			{ID: 99, Len: 99, FirstByte: 0xFF, IsVendor: true}, // index 2 >= IECount(2): must stay 0!
		},
	}
	var raw [APRawChannels * APRawLen]float32
	var tab [APTabDim]float32
	ExtractAPFeatures(&in, &raw, &tab)

	// Verify raw IE slots [4][32] row-major.
	assertNear(t, "raw ch0 slot1", raw[0*APRawLen+1], 221.0/255.0, 1e-6)
	assertNear(t, "raw ch1 slot0", raw[1*APRawLen+0], 16.0/255.0, 1e-6)
	assertNear(t, "raw ch2 slot0", raw[2*APRawLen+0], float32('M')/255.0, 1e-6)
	assertNear(t, "raw ch3 slot0", raw[3*APRawLen+0], 0.0, 1e-6)
	assertNear(t, "raw ch3 slot1", raw[3*APRawLen+1], 1.0, 1e-6)
	assertNear(t, "raw ch0 slot2 masked", raw[0*APRawLen+2], 0.0, 1e-6)
	assertNear(t, "raw ch3 slot2 masked", raw[3*APRawLen+2], 0.0, 1e-6)

	// Verify tabular slots 0..31 against SSOT specification.
	wantTab := [APTabDim]float32{
		0.5,        // [0] (-65+100)/70
		6.0 / 14.0, // [1] ch/14
		1.0,        // [2] ch in {1,6,11}
		1, 1, 0, 1, // [3..6] HT, HT40, VHT, HE
		0, 0, 0, 1, 1, 0, // [7..12] Open..Enterprise
		1, 1, 1, 0, // [13..16] PMF..WPSUnlocked
		1, 0.25, 0.45, // [17..19] BSSLoad, 16/64, 45/100
		1, 0, 1, 1, 0, // [20..24] 11k, 11v, 11r, Country, Hidden
		0.5, 0.5, 2.0 / 32.0, 0.25, // [25..28] SSID, IEBytes, IECount, VendorIE
		1.0, 0.5, 0.2, // [29..31] LocallyAdminMAC, OUI 5/10, default beacon 100/500
	}
	assertFloatSliceClose(t, "tab", 0, tab[:], wantTab[:], 1e-6)

	// Boundary clamping & non-1/6/11 channel + nil input safety.
	inEdge := APFeatureInput{RSSI: -130, Channel: 3, BeaconIntervalTU: 1000, IECount: 50, StationCount: 200}
	ExtractAPFeatures(&inEdge, &raw, &tab)
	assertNear(t, "rssi clamp0", tab[0], 0, 1e-6)
	assertNear(t, "ch3 not 1/6/11", tab[2], 0, 1e-6)
	assertNear(t, "sta clamp1", tab[18], 1, 1e-6)
	assertNear(t, "ie clamp1", tab[27], 1, 1e-6)
	assertNear(t, "beacon clamp1", tab[31], 1, 1e-6)
	ExtractAPFeatures(nil, &raw, &tab)
	assertNear(t, "nil clears tab", tab[18], 0, 1e-6)
}

func TestMotionWindowRing(t *testing.T) {
	var ring MotionWindowRing
	if ring.Ready() || ring.Len() != 0 {
		t.Fatalf("new ring must not be ready: len=%d", ring.Len())
	}
	// Push 7 ticks -> still not ready (< 8).
	for range 7 {
		ring.Push(MotionTick{RSSI: -60, RetryRate: 0.05, TxMbps: 75, RxMbps: 30})
	}
	if ring.Ready() {
		t.Fatal("ring with 7 ticks should not be Ready()")
	}
	ring.Push(MotionTick{RSSI: -60, RetryRate: 0.05, TxMbps: 75, RxMbps: 30})
	if !ring.Ready() || ring.Len() != 8 {
		t.Fatalf("ring with 8 ticks must be Ready(), len=%d", ring.Len())
	}

	ring.CalibrateFromCurrent()
	if !ring.Calibrated || math.Abs(float64(ring.BaseMeanRSSI-(-60))) > 1e-5 {
		t.Fatalf("unexpected calibration: calibrated=%v base=%v", ring.Calibrated, ring.BaseMeanRSSI)
	}

	// Push 32 more ticks (wraps past ring capacity) with known step at the end.
	for i := range 30 {
		ring.Push(MotionTick{RSSI: -60, RetryRate: 0.1, TxMbps: 75, RxMbps: 150})
		_ = i
	}
	ring.Push(MotionTick{RSSI: -54, RetryRate: 0.2, TxMbps: 150, RxMbps: 0})   // t=30: +6 dB jump
	ring.Push(MotionTick{RSSI: -45, RetryRate: 0.5, TxMbps: 300, RxMbps: -10}) // t=31: +9 dB jump (clamped), +15 dB residual
	if ring.Len() != MotionSeqLen {
		t.Fatalf("wrapped len=%d want %d", ring.Len(), MotionSeqLen)
	}

	var x [MotionChannels * MotionSeqLen]float32
	ring.ExtractTensor(&x)
	// t=31: residual = (-45 - -60)/10 = 1.5 -> /3 = 0.5
	assertNear(t, "ch0 residual t=31", x[0*MotionSeqLen+31], 0.5, 1e-6)
	// t=30: delta = (-54 - -60)/6 = 1.0; t=31: delta = (-45 - -54)/6 = 1.5 -> clamped 1.0
	assertNear(t, "ch1 delta t=30", x[1*MotionSeqLen+30], 1.0, 1e-6)
	assertNear(t, "ch1 delta t=31", x[1*MotionSeqLen+31], 1.0, 1e-6)
	// t=31 4-tick window: [-60, -60, -54, -45], mean=-54.75, var=((5.25^2)*2 + 0.75^2 + 9.75^2)/4 = 37.6875, std=6.139 -> /5 clamped 1.0
	assertNear(t, "ch2 std t=31 clamped", x[2*MotionSeqLen+31], 1.0, 1e-6)
	// ch3 retryRate=0.5, ch4 txMbps=300/150->1.0, ch5 rxMbps=-10/150->0.0
	assertNear(t, "ch3 retry t=31", x[3*MotionSeqLen+31], 0.5, 1e-6)
	assertNear(t, "ch4 tx t=31", x[4*MotionSeqLen+31], 1.0, 1e-6)
	assertNear(t, "ch5 rx t=31", x[5*MotionSeqLen+31], 0.0, 1e-6)

	// SetBaseline + Reset.
	ring.SetBaseline(-70)
	if !ring.Calibrated || ring.BaseMeanRSSI != -70 {
		t.Fatalf("SetBaseline failed: %+v", ring)
	}
	ring.Reset()
	if ring.Ready() || ring.Calibrated || ring.Len() != 0 {
		t.Fatalf("Reset did not clear ring: %+v", ring)
	}
	ring.ExtractTensor(&x)
	assertNear(t, "cleared tensor", x[0*MotionSeqLen+31], 0, 1e-6)
}

func TestKalmanRSSI(t *testing.T) {
	k := NewKalmanRSSI()
	if st := k.State(); st.Trend != TrendSteady || st.Samples != 0 {
		t.Fatalf("uninitialized state=%+v", st)
	}

	// NaN/Inf ignored safely.
	if st := k.Update(float32(math.NaN())); st.Samples != 0 || st.Trend != TrendSteady {
		t.Fatalf("NaN before init corrupted state: %+v", st)
	}

	// Single sample at -45 dBm -> exact 1.0 m log-distance path loss!
	st1 := k.Update(-45)
	assertNear(t, "est at -45", st1.Estimate, -45, 1e-4)
	assertNear(t, "dist at -45 == 1m", st1.EstDistanceM, 1.0, 1e-4)
	if st1.ProximityPct < 80 || st1.ProximityPct > 85 {
		t.Fatalf("unexpected proximity at -45 dBm: %d", st1.ProximityPct)
	}

	// Reset and walk closer (-88 -> -46 dBm).
	k.Reset()
	var st KalmanState
	for i := range 15 {
		st = k.Update(float32(-88 + i*3))
	}
	if st.Trend != TrendCloser {
		t.Fatalf("expected CLOSER trend, got %q (est=%.2f)", st.Trend, st.Estimate)
	}
	if st.ProximityPct < 60 || st.EstDistanceM > 4.0 {
		t.Fatalf("unexpected closer telemetry: %+v", st)
	}

	// Walk farther (-46 -> -91 dBm).
	for i := range 15 {
		st = k.Update(float32(-46 - i*3))
	}
	if st.Trend != TrendFarther {
		t.Fatalf("expected FARTHER trend, got %q (est=%.2f)", st.Trend, st.Estimate)
	}

	// Stand still at -72 dBm -> settles to STEADY and ~10.0 m (10^((-45 - -72)/(10*2.7)) = 10^1 = 10m).
	k.Reset()
	for range 12 {
		st = k.Update(-72)
	}
	if st.Trend != TrendSteady {
		t.Fatalf("expected STEADY when stationary, got %q", st.Trend)
	}
	assertNear(t, "dist at -72 == 10m", st.EstDistanceM, 10.0, 1e-3)

	// Zero-value KalmanRSSI works safely without NewKalmanRSSI().
	var zeroK KalmanRSSI
	zst := zeroK.Update(-60)
	if zst.Samples != 1 || math.IsNaN(float64(zst.Estimate)) {
		t.Fatalf("zero-value KalmanRSSI failed: %+v", zst)
	}
}

func TestSyntheticInferenceAll3ModelsAndCosine(t *testing.T) {
	apM, err := LoadCZMLBytes(buildSynthWiFiAPBytes(), DomainWiFiAPNet)
	if err != nil {
		t.Fatal(err)
	}
	motM, err := LoadCZMLBytes(buildSynthWiFiMotionBytes(), DomainWiFiMotionNet)
	if err != nil {
		t.Fatal(err)
	}
	thrM, err := LoadCZMLBytes(buildSynthWiFiThreatAEBytes(0.001, 0.0005), DomainWiFiThreatAE)
	if err != nil {
		t.Fatal(err)
	}

	var raw [APRawChannels * APRawLen]float32
	var tab [APTabDim]float32
	in := APFeatureInput{RSSI: -52, Channel: 11, HasHT: true, IsWPA2: true, IECount: 1, RawTags: [APRawLen]RawTagSlot{{ID: 48, Len: 20, FirstByte: 1}}}
	ExtractAPFeatures(&in, &raw, &tab)

	var apWS APNetWorkspace
	apRes := InferAP(apM, &apWS, &raw, &tab)
	if !apRes.Valid || apRes.Label == "" || apRes.Confidence <= 0 || apRes.Confidence > 1.0001 {
		t.Fatalf("unexpected APResult: %+v", apRes)
	}
	assertNear(t, "self cosine == 1", CosineSimilarity16(apRes.Embedding, apRes.Embedding), 1.0, 1e-4)
	assertNear(t, "zero cosine == 0", CosineSimilarity16([APEmbedDim]float32{}, apRes.Embedding), 0.0, 1e-6)
	// Nil rawIE fallback succeeds without panic.
	if !InferAP(apM, &apWS, nil, &tab).Valid {
		t.Fatal("InferAP with nil rawIE should still succeed")
	}

	var motX [MotionChannels * MotionSeqLen]float32
	motX[0] = 0.5
	var motWS MotionWorkspace
	motRes := InferMotion(motM, &motWS, &motX)
	if !motRes.Valid || motRes.Label == "" || motRes.MotionScore < 0 || motRes.MotionScore > 1 {
		t.Fatalf("unexpected MotionResult: %+v", motRes)
	}

	var thrWS ThreatWorkspace
	thrRes := InferThreat(thrM, &thrWS, &tab)
	if !thrRes.Valid || thrRes.MSE <= 0 || !thrRes.IsAnomaly || thrRes.FaultReason == "" {
		t.Fatalf("unexpected ThreatResult: %+v", thrRes)
	}

	// Nil guards return Valid=false cleanly.
	if InferAP(nil, nil, nil, nil).Valid || InferMotion(nil, nil, nil).Valid || InferThreat(nil, nil, nil).Valid {
		t.Fatal("nil inputs must return Valid=false")
	}

	// Verify all 4 ThreatAE fault attribution groups via zero-output autoencoder (recon == 0).
	zeroLayers := []synthLayerSpec{
		{op: opLinear, act: actReLU6, ic: APTabDim, oc: 48, k: 1, s: 1, d: 1, scales: make([]float32, 48), biases: make([]float32, 48), weights: make([]int8, 48*APTabDim)},
		{op: opLinear, act: actReLU6, ic: 48, oc: 24, k: 1, s: 1, d: 1, scales: make([]float32, 24), biases: make([]float32, 24), weights: make([]int8, 24*48)},
		{op: opLinear, act: actReLU6, ic: 24, oc: 12, k: 1, s: 1, d: 1, scales: make([]float32, 12), biases: make([]float32, 12), weights: make([]int8, 12*24)},
		{op: opLinear, act: actReLU6, ic: 12, oc: 24, k: 1, s: 1, d: 1, scales: make([]float32, 24), biases: make([]float32, 24), weights: make([]int8, 24*12)},
		{op: opLinear, act: actReLU6, ic: 24, oc: 48, k: 1, s: 1, d: 1, scales: make([]float32, 48), biases: make([]float32, 48), weights: make([]int8, 48*24)},
		{op: opLinear, act: actNone, ic: 48, oc: APTabDim, k: 1, s: 1, d: 1, scales: make([]float32, APTabDim), biases: make([]float32, APTabDim), weights: make([]int8, APTabDim*48)},
	}
	zeroAE, err := LoadCZMLBytes(buildSynthCZML(DomainWiFiThreatAE, 100, 0, 0.001, 0.0005, []string{"G0", "G1", "G2", "G3"}, zeroLayers), DomainWiFiThreatAE)
	if err != nil {
		t.Fatal(err)
	}
	groupSpikes := []struct {
		featIdx   int
		wantGroup int
		wantLabel string
	}{
		{7, 0, "G0"},
		{16, 1, "G1"},
		{29, 2, "G2"},
		{18, 3, "G3"},
	}
	for _, tc := range groupSpikes {
		var spikeTab [APTabDim]float32
		spikeTab[tc.featIdx] = 1.0
		r := InferThreat(zeroAE, &thrWS, &spikeTab)
		if !r.Valid || r.FaultIdx != tc.wantGroup || r.FaultReason != tc.wantLabel {
			t.Fatalf("spike[%d] got group=%d (%q) want %d (%q)", tc.featIdx, r.FaultIdx, r.FaultReason, tc.wantGroup, tc.wantLabel)
		}
	}
}

func TestEdgeCasesSoftmaxMotionFallbackAndFuzz(t *testing.T) {
	if idx, conf := softmaxArgmaxTemp(nil, 1.0); idx != 0 || conf != 0 {
		t.Fatalf("empty softmaxArgmaxTemp got %d, %v", idx, conf)
	}
	if _, conf := softmaxArgmaxTemp([]float32{1, 3}, -1); conf <= 0.5 {
		t.Fatalf("negative temp fallback failed: %v", conf)
	}
	var p [5]float32
	if idx, conf := softmaxProbsTemp(nil, p[:], 1.0); idx != 0 || conf != 0 {
		t.Fatalf("empty softmaxProbsTemp got %d, %v", idx, conf)
	}
	// Custom labels fallback in computeMotionScore sums probs[1]+probs[2].
	probs := [MotionNumClasses]float32{0.1, 0.25, 0.35, 0.2, 0.1}
	assertNear(t, "custom label motion fallback", computeMotionScore([]string{"A", "B", "C", "D", "E"}, &probs), 0.60, 1e-6)
	// Uncalibrated ring uses live window mean in ExtractTensor.
	var uncalRing MotionWindowRing
	uncalRing.CalibrateFromCurrent() // no-op when empty
	if uncalRing.Calibrated {
		t.Fatal("empty ring must not mark Calibrated")
	}
	uncalRing.Push(MotionTick{RSSI: -70})
	uncalRing.Push(MotionTick{RSSI: -70})
	var x [MotionChannels * MotionSeqLen]float32
	uncalRing.ExtractTensor(&x)
	assertNear(t, "uncalibrated constant RSSI residual == 0", x[0*MotionSeqLen+31], 0, 1e-6)
}

func FuzzLoadCZMLBytes(f *testing.F) {
	f.Add(buildSynthWiFiAPBytes())
	f.Add(buildSynthWiFiMotionBytes())
	f.Add(buildSynthWiFiThreatAEBytes(0.01, 0.005))
	f.Add([]byte("CZML"))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = LoadCZMLBytes(data, 0)
	})
}

// --- Bit-Exact Colab Parity Tests (skip cleanly only while testdata/*_parity.json absent) ---

func readParityFixture(t *testing.T, names ...string) ([]byte, string) {
	t.Helper()
	for _, name := range names {
		p := filepath.Join("testdata", name)
		raw, err := os.ReadFile(p)
		if err == nil {
			return raw, p
		}
		if !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("read %s: %v", p, err)
		}
	}
	t.Skipf("parity fixture %v not generated yet", names)
	return nil, ""
}

func TestParityWiFiAPNet(t *testing.T) {
	rawJSON, _ := readParityFixture(t, "ap_parity.json", "wifi_ap_v1_parity.json")
	suite, err := LoadSuite("")
	if err != nil || suite.APNet == nil {
		t.Fatalf("embedded models/wifi_ap_v1.czml missing or invalid: err=%v", err)
	}
	type apSample struct {
		RawIE      []float32 `json:"raw_ie"`
		Raw        []float32 `json:"raw"`
		Tab        []float32 `json:"tab"`
		Logits     []float32 `json:"logits"`
		Embedding  []float32 `json:"embedding"`
		ClassIdx   int       `json:"class_idx"`
		Confidence float32   `json:"confidence"`
	}
	var fx struct {
		SHA256  string     `json:"sha256"`
		Cases   []apSample `json:"cases"`
		Samples []apSample `json:"samples"`
	}
	if err := json.Unmarshal(rawJSON, &fx); err != nil {
		t.Fatal(err)
	}
	if fx.SHA256 != suite.APNet.SHA256Hex {
		t.Fatalf("WiFiAPNet sha256 mismatch: model=%s fixture=%s", suite.APNet.SHA256Hex, fx.SHA256)
	}
	samples := fx.Cases
	if len(samples) == 0 {
		samples = fx.Samples
	}
	if len(samples) == 0 {
		t.Fatal("parity fixture contains zero samples")
	}
	var ws APNetWorkspace
	for idx, s := range samples {
		var rawIE [APRawChannels * APRawLen]float32
		var tab [APTabDim]float32
		if len(s.RawIE) > 0 {
			copy(rawIE[:], s.RawIE)
		} else {
			copy(rawIE[:], s.Raw)
		}
		copy(tab[:], s.Tab)
		got := InferAP(suite.APNet, &ws, &rawIE, &tab)
		if !got.Valid {
			t.Fatalf("sample %d returned Valid=false", idx)
		}
		assertFloatSliceClose(t, "wifi_ap logits", idx, got.Logits[:len(s.Logits)], s.Logits, 1e-4)
		assertFloatSliceClose(t, "wifi_ap emb", idx, got.Embedding[:len(s.Embedding)], s.Embedding, 1e-4)
		if got.ClassIdx != s.ClassIdx {
			t.Fatalf("sample %d class_idx=%d want %d", idx, got.ClassIdx, s.ClassIdx)
		}
		assertNear(t, "wifi_ap conf", got.Confidence, s.Confidence, 1e-4)
	}
}

func TestParityWiFiMotionNet(t *testing.T) {
	rawJSON, _ := readParityFixture(t, "motion_parity.json", "wifi_motion_v1_parity.json")
	suite, err := LoadSuite("")
	if err != nil || suite.MotionNet == nil {
		t.Fatalf("embedded models/wifi_motion_v1.czml missing or invalid: err=%v", err)
	}
	type motionSample struct {
		X           []float32 `json:"x"`
		Input       []float32 `json:"input"`
		Logits      []float32 `json:"logits"`
		ClassIdx    int       `json:"class_idx"`
		Confidence  float32   `json:"confidence"`
		MotionScore *float32  `json:"motion_score"`
	}
	var fx struct {
		SHA256  string         `json:"sha256"`
		Cases   []motionSample `json:"cases"`
		Samples []motionSample `json:"samples"`
	}
	if err := json.Unmarshal(rawJSON, &fx); err != nil {
		t.Fatal(err)
	}
	if fx.SHA256 != suite.MotionNet.SHA256Hex {
		t.Fatalf("WiFiMotionNet sha256 mismatch: model=%s fixture=%s", suite.MotionNet.SHA256Hex, fx.SHA256)
	}
	samples := fx.Cases
	if len(samples) == 0 {
		samples = fx.Samples
	}
	if len(samples) == 0 {
		t.Fatal("parity fixture contains zero samples")
	}
	var ws MotionWorkspace
	for idx, s := range samples {
		var x [MotionChannels * MotionSeqLen]float32
		if len(s.X) > 0 {
			copy(x[:], s.X)
		} else {
			copy(x[:], s.Input)
		}
		got := InferMotion(suite.MotionNet, &ws, &x)
		if !got.Valid {
			t.Fatalf("sample %d returned Valid=false", idx)
		}
		assertFloatSliceClose(t, "wifi_motion logits", idx, got.Logits[:len(s.Logits)], s.Logits, 1e-4)
		if got.ClassIdx != s.ClassIdx {
			t.Fatalf("sample %d class_idx=%d want %d", idx, got.ClassIdx, s.ClassIdx)
		}
		assertNear(t, "wifi_motion conf", got.Confidence, s.Confidence, 1e-4)
		if s.MotionScore != nil {
			assertNear(t, "wifi_motion score", got.MotionScore, *s.MotionScore, 1e-4)
		}
	}
}

func TestParityWiFiThreatAE(t *testing.T) {
	rawJSON, _ := readParityFixture(t, "threat_parity.json", "wifi_threat_ae_v1_parity.json")
	suite, err := LoadSuite("")
	if err != nil || suite.ThreatAE == nil {
		t.Fatalf("embedded models/wifi_threat_ae_v1.czml missing or invalid: err=%v", err)
	}
	type threatSample struct {
		X         []float32 `json:"x"`
		Input     []float32 `json:"input"`
		Recon     []float32 `json:"recon"`
		MSE       float32   `json:"mse"`
		AnomalyZ  float32   `json:"anomaly_z"`
		IsAnomaly bool      `json:"is_anomaly"`
		FaultIdx  *int      `json:"fault_idx"`
	}
	var fx struct {
		SHA256  string         `json:"sha256"`
		Cases   []threatSample `json:"cases"`
		Samples []threatSample `json:"samples"`
	}
	if err := json.Unmarshal(rawJSON, &fx); err != nil {
		t.Fatal(err)
	}
	if fx.SHA256 != suite.ThreatAE.SHA256Hex {
		t.Fatalf("WiFiThreatAE sha256 mismatch: model=%s fixture=%s", suite.ThreatAE.SHA256Hex, fx.SHA256)
	}
	samples := fx.Cases
	if len(samples) == 0 {
		samples = fx.Samples
	}
	if len(samples) == 0 {
		t.Fatal("parity fixture contains zero samples")
	}
	var ws ThreatWorkspace
	for idx, s := range samples {
		var tab [APTabDim]float32
		if len(s.X) > 0 {
			copy(tab[:], s.X)
		} else {
			copy(tab[:], s.Input)
		}
		got := InferThreat(suite.ThreatAE, &ws, &tab)
		if !got.Valid {
			t.Fatalf("sample %d returned Valid=false", idx)
		}
		assertFloatSliceClose(t, "wifi_threat recon", idx, got.Recon[:len(s.Recon)], s.Recon, 1e-4)
		assertNear(t, "wifi_threat mse", got.MSE, s.MSE, 1e-4)
		assertNear(t, "wifi_threat anomaly_z", got.AnomalyZ, s.AnomalyZ, 1e-4)
		if got.IsAnomaly != s.IsAnomaly {
			t.Fatalf("sample %d is_anomaly=%v want %v", idx, got.IsAnomaly, s.IsAnomaly)
		}
		if s.FaultIdx != nil && got.FaultIdx != *s.FaultIdx {
			t.Fatalf("sample %d fault_idx=%d want %d", idx, got.FaultIdx, *s.FaultIdx)
		}
	}
}

// --- Zero-Allocation Assertions & Benchmarks ---

func TestAllHotPathsZeroAlloc(t *testing.T) {
	apM, err := LoadCZMLBytes(buildSynthWiFiAPBytes(), DomainWiFiAPNet)
	if err != nil {
		t.Fatal(err)
	}
	motM, err := LoadCZMLBytes(buildSynthWiFiMotionBytes(), DomainWiFiMotionNet)
	if err != nil {
		t.Fatal(err)
	}
	thrM, err := LoadCZMLBytes(buildSynthWiFiThreatAEBytes(0.01, 0.005), DomainWiFiThreatAE)
	if err != nil {
		t.Fatal(err)
	}

	in := APFeatureInput{
		RSSI: -58, Channel: 6, HasHT: true, IsWPA2: true, IECount: 2,
		RawTags: [APRawLen]RawTagSlot{{ID: 0, Len: 8, FirstByte: 'W'}, {ID: 221, Len: 12, IsVendor: true}},
	}
	var raw [APRawChannels * APRawLen]float32
	var tab [APTabDim]float32
	var apWS APNetWorkspace
	var ring MotionWindowRing
	for i := range 16 {
		ring.Push(MotionTick{RSSI: float32(-62 + i%4), RetryRate: 0.05, TxMbps: 72, RxMbps: 65})
	}
	ring.CalibrateFromCurrent()
	var motX [MotionChannels * MotionSeqLen]float32
	var motWS MotionWorkspace
	var thrWS ThreatWorkspace
	kal := NewKalmanRSSI()
	tick := MotionTick{RSSI: -61, RetryRate: 0.04, TxMbps: 72, RxMbps: 65}

	checks := []struct {
		name string
		fn   func()
	}{
		{"ExtractAPFeatures", func() { ExtractAPFeatures(&in, &raw, &tab) }},
		{"InferAP", func() { _ = InferAP(apM, &apWS, &raw, &tab) }},
		{"MotionWindowRing.Push+ExtractTensor", func() { ring.Push(tick); ring.ExtractTensor(&motX) }},
		{"InferMotion", func() { _ = InferMotion(motM, &motWS, &motX) }},
		{"InferThreat", func() { _ = InferThreat(thrM, &thrWS, &tab) }},
		{"KalmanRSSI.Update", func() { _ = kal.Update(-61) }},
	}
	for _, c := range checks {
		t.Run(c.name, func(t *testing.T) {
			if allocs := testing.AllocsPerRun(50, c.fn); allocs != 0 {
				t.Fatalf("%s allocated %.1f allocs/run, want 0", c.name, allocs)
			}
		})
	}
}

func BenchmarkAll3WiFiModelsZeroAlloc(b *testing.B) {
	apM, err := LoadCZMLBytes(buildSynthWiFiAPBytes(), DomainWiFiAPNet)
	if err != nil {
		b.Fatal(err)
	}
	motM, err := LoadCZMLBytes(buildSynthWiFiMotionBytes(), DomainWiFiMotionNet)
	if err != nil {
		b.Fatal(err)
	}
	thrM, err := LoadCZMLBytes(buildSynthWiFiThreatAEBytes(0.01, 0.005), DomainWiFiThreatAE)
	if err != nil {
		b.Fatal(err)
	}

	in := APFeatureInput{
		RSSI: -58, Channel: 6, HasHT: true, IsWPA2: true, IECount: 2,
		RawTags: [APRawLen]RawTagSlot{{ID: 0, Len: 8, FirstByte: 'W'}, {ID: 221, Len: 12, IsVendor: true}},
	}
	var (
		raw   [APRawChannels * APRawLen]float32
		tab   [APTabDim]float32
		apWS  APNetWorkspace
		ring  MotionWindowRing
		motX  [MotionChannels * MotionSeqLen]float32
		motWS MotionWorkspace
		thrWS ThreatWorkspace
	)
	for i := range MotionSeqLen {
		ring.Push(MotionTick{RSSI: float32(-62 + i%3), RetryRate: 0.05, TxMbps: 72, RxMbps: 65})
	}
	ring.CalibrateFromCurrent()
	kal := NewKalmanRSSI()
	tick := MotionTick{RSSI: -61, RetryRate: 0.05, TxMbps: 72, RxMbps: 65}

	b.ReportAllocs()
	for b.Loop() {
		ExtractAPFeatures(&in, &raw, &tab)
		_ = InferAP(apM, &apWS, &raw, &tab)
		ring.Push(tick)
		ring.ExtractTensor(&motX)
		_ = InferMotion(motM, &motWS, &motX)
		_ = InferThreat(thrM, &thrWS, &tab)
		_ = kal.Update(-61)
	}
}

func assertFloatSliceClose(t *testing.T, label string, sampleIdx int, got, want []float32, tol float64) {
	t.Helper()
	for i, w := range want {
		if diff := math.Abs(float64(got[i] - w)); diff > tol {
			t.Fatalf("%s sample %d idx %d diff=%.6f got=%.6f want=%.6f", label, sampleIdx, i, diff, got[i], w)
		}
	}
}

func assertNear(t *testing.T, label string, got, want float32, tol float64) {
	t.Helper()
	if diff := math.Abs(float64(got - want)); diff > tol {
		t.Fatalf("%s diff=%.6f got=%.6f want=%.6f", label, diff, got, want)
	}
}
