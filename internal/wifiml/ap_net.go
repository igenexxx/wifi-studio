package wifiml

import (
	"fmt"
	"math"
)

const (
	// APNumClasses is the canonical WiFiAPNet-1D output taxonomy size (Domain 14).
	APNumClasses = 14
	// APEmbedDim is the L2-normalized IE fingerprint embedding dimension.
	APEmbedDim = 16
	// APTabDim is the normalized tabular AP feature vector length.
	APTabDim = 32
	// APRawChannels is the per-IE-slot channel count [ID, Len, FirstByte, IsVendor].
	APRawChannels = 4
	// APRawLen is the fixed raw IE tag sequence length.
	APRawLen = 32

	apDefaultBeaconTU = 100
	apConv1OutLen     = APRawLen / 2 // 16 after stride-2 DWConv1D
)

// RawTagSlot captures one parsed 802.11 Information Element slot for WiFiAPNet-1D.
type RawTagSlot struct {
	ID        uint8
	Len       uint8
	FirstByte uint8
	IsVendor  bool
}

// APRadioInput holds RF, channel, beacon timing, and OUI metadata for an AP.
type APRadioInput struct {
	RSSI             int
	Channel          int
	BeaconIntervalTU uint16
	OUICategory      uint8
	LocallyAdminMAC  bool
}

// APPHYInput holds 802.11 PHY capability flags (HT/VHT/HE).
type APPHYInput struct {
	HasHT   bool
	HasHT40 bool
	HasVHT  bool
	HasHE   bool
}

// APSecurityInput holds RSN/WPA/PMF/WPS security posture flags.
type APSecurityInput struct {
	IsOpen       bool
	IsWEP        bool
	IsWPA1       bool
	IsWPA2       bool
	IsWPA3       bool
	IsEnterprise bool
	PMFCapable   bool
	PMFRequired  bool
	WPSPresent   bool
	WPSUnlocked  bool
}

// APLoadRoamingInput holds BSS Load and 802.11k/v/r/d roaming metadata.
type APLoadRoamingInput struct {
	HasBSSLoad     bool
	StationCount   uint16
	ChannelUtilPct uint8
	Has80211k      bool
	Has80211v      bool
	Has80211r      bool
	HasCountryIE   bool
}

// APIEInput holds SSID and Information Element framing stats plus up to 32 raw IE slots.
type APIEInput struct {
	HiddenSSID    bool
	SSIDLen       int
	TotalIEBytes  uint16
	IECount       uint8
	VendorIECount uint8
	RawTags       [APRawLen]RawTagSlot
}

// APFeatureInput aggregates all beacon/probe attributes for WiFiAPNet-1D and WiFiThreatAE.
// Embedded domain sub-structs allow Go 1.27 promoted field literals directly on APFeatureInput.
type APFeatureInput struct {
	APRadioInput
	APPHYInput
	APSecurityInput
	APLoadRoamingInput
	APIEInput
}

// APNetWorkspace holds pre-allocated scratch buffers for 0-alloc WiFiAPNet-1D inference.
type APNetWorkspace struct {
	qBuf   [20 * APRawLen]int8
	h0     [20 * APRawLen]float32
	h1     [20 * apConv1OutLen]float32
	h2     [24 * apConv1OutLen]float32
	fused  [80]float32
	neck   [48]float32
	logits [APNumClasses]float32
	emb    [APEmbedDim]float32
}

// APResult holds one zero-allocation WiFiAPNet-1D classification and 16D IE embedding.
type APResult struct {
	ClassIdx   int                   `json:"class_idx"`
	Label      string                `json:"label"`
	Confidence float32               `json:"confidence"`
	Embedding  [APEmbedDim]float32   `json:"-"`
	Logits     [APNumClasses]float32 `json:"-"`
	Valid      bool                  `json:"valid"`
}

// ExtractAPFeatures fills rawOut ([4][32] row-major) and tabOut ([32]) with 0 allocations,
// matching ml-lab/wifi_ml/ feature normalization SSOT bit-for-bit.
func ExtractAPFeatures(
	in *APFeatureInput,
	rawOut *[APRawChannels * APRawLen]float32,
	tabOut *[APTabDim]float32,
) {
	if rawOut != nil {
		clear(rawOut[:])
	}
	if tabOut != nil {
		clear(tabOut[:])
	}
	if in == nil {
		return
	}
	if rawOut != nil {
		fillRawIETensor(in, rawOut)
	}
	if tabOut != nil {
		fillTabularAPFeatures(in, tabOut)
	}
}

func fillRawIETensor(in *APFeatureInput, rawOut *[APRawChannels * APRawLen]float32) {
	n := min(int(in.IECount), APRawLen)
	for i := range n {
		tag := in.RawTags[i]
		rawOut[0*APRawLen+i] = float32(tag.ID) / 255.0
		rawOut[1*APRawLen+i] = float32(tag.Len) / 255.0
		rawOut[2*APRawLen+i] = float32(tag.FirstByte) / 255.0
		rawOut[3*APRawLen+i] = boolF32(tag.IsVendor)
	}
}

func fillTabularAPFeatures(in *APFeatureInput, tabOut *[APTabDim]float32) {
	beacon := in.BeaconIntervalTU
	if beacon == 0 {
		beacon = apDefaultBeaconTU
	}
	tabOut[0] = clamp01(float32(in.RSSI+100) / 70.0)
	tabOut[1] = clamp01(float32(in.Channel) / 14.0)
	tabOut[2] = boolF32(in.Channel == 1 || in.Channel == 6 || in.Channel == 11)
	tabOut[3] = boolF32(in.HasHT)
	tabOut[4] = boolF32(in.HasHT40)
	tabOut[5] = boolF32(in.HasVHT)
	tabOut[6] = boolF32(in.HasHE)
	tabOut[7] = boolF32(in.IsOpen)
	tabOut[8] = boolF32(in.IsWEP)
	tabOut[9] = boolF32(in.IsWPA1)
	tabOut[10] = boolF32(in.IsWPA2)
	tabOut[11] = boolF32(in.IsWPA3)
	tabOut[12] = boolF32(in.IsEnterprise)
	tabOut[13] = boolF32(in.PMFCapable)
	tabOut[14] = boolF32(in.PMFRequired)
	tabOut[15] = boolF32(in.WPSPresent)
	tabOut[16] = boolF32(in.WPSUnlocked)
	tabOut[17] = boolF32(in.HasBSSLoad)
	tabOut[18] = clamp01(float32(in.StationCount) / 64.0)
	tabOut[19] = clamp01(float32(in.ChannelUtilPct) / 100.0)
	tabOut[20] = boolF32(in.Has80211k)
	tabOut[21] = boolF32(in.Has80211v)
	tabOut[22] = boolF32(in.Has80211r)
	tabOut[23] = boolF32(in.HasCountryIE)
	tabOut[24] = boolF32(in.HiddenSSID)
	tabOut[25] = clamp01(float32(in.SSIDLen) / 32.0)
	tabOut[26] = clamp01(float32(in.TotalIEBytes) / 512.0)
	tabOut[27] = clamp01(float32(in.IECount) / 32.0)
	tabOut[28] = clamp01(float32(in.VendorIECount) / 12.0)
	tabOut[29] = boolF32(in.LocallyAdminMAC)
	tabOut[30] = clamp01(float32(in.OUICategory) / 10.0)
	tabOut[31] = clamp01(float32(beacon) / 500.0)
}

// ValidateWiFiAPNet verifies the canonical 7-layer Domain 14 WiFiAPNet-1D topology.
func ValidateWiFiAPNet(m *CZMLModel) error {
	if m == nil || len(m.Layers) != 7 || len(m.Labels) != APNumClasses {
		return fmt.Errorf("%w: expected 7 WiFiAPNet layers and %d labels", ErrInvalidCZML, APNumClasses)
	}
	want := [7]struct {
		op         uint8
		ic, oc     uint16
		k, s, d, p uint8
		checkConv  bool
	}{
		{opConv1D, APRawChannels, 20, 3, 1, 1, 1, true},
		{opDepthwiseConv1D, 20, 20, 3, 2, 1, 1, true},
		{opPointwiseConv1D, 20, 24, 1, 1, 1, 0, false},
		{opLinear, APTabDim, 32, 1, 1, 1, 0, false},
		{opLinear, 80, 48, 1, 1, 1, 0, false},
		{opLinear, 48, APEmbedDim, 1, 1, 1, 0, false},
		{opLinear, 48, APNumClasses, 1, 1, 1, 0, false},
	}
	for i, w := range want {
		ly := m.Layers[i]
		if ly.OpType != w.op || ly.InChannels != w.ic || ly.OutChannels != w.oc {
			return fmt.Errorf("%w: unexpected WiFiAPNet layer %d dims", ErrInvalidCZML, i)
		}
		if w.checkConv && (ly.KernelSize != w.k || ly.Stride != w.s || ly.Dilation != w.d || ly.Pad != w.p) {
			return fmt.Errorf("%w: unexpected WiFiAPNet layer %d conv params", ErrInvalidCZML, i)
		}
	}
	return nil
}

// InferAP runs zero-allocation INT8 WiFiAPNet-1D inference (Domain 14).
func InferAP(
	m *CZMLModel,
	ws *APNetWorkspace,
	rawIE *[APRawChannels * APRawLen]float32,
	tab *[APTabDim]float32,
) APResult {
	var res APResult
	if m == nil || ws == nil || tab == nil || len(m.Layers) != 7 || len(m.Labels) != APNumClasses {
		return res
	}
	ls := m.Layers
	var rawSrc []float32
	if rawIE != nil {
		rawSrc = rawIE[:]
	} else {
		rawSrc = ws.h2[:APRawChannels*APRawLen]
		clear(rawSrc)
	}

	runConv1D(ws.h0[:], rawSrc, ws.qBuf[:], APRawLen, &ls[0])
	runDepthwiseConv1D(ws.h1[:], ws.h0[:], ws.qBuf[:], APRawLen, &ls[1])
	runPointwiseConv1D(ws.h2[:], ws.h1[:], ws.qBuf[:], apConv1OutLen, &ls[2])
	poolAvgMax1D(ws.fused[:48], ws.h2[:], 24, apConv1OutLen)
	runLinear(ws.fused[48:80], tab[:], ws.qBuf[:], &ls[3])
	runLinear(ws.neck[:], ws.fused[:], ws.qBuf[:], &ls[4])
	runLinear(ws.emb[:], ws.neck[:], ws.qBuf[:], &ls[5])
	normalizeEmbed16(&ws.emb)
	runLinear(ws.logits[:], ws.neck[:], ws.qBuf[:], &ls[6])

	clsIdx, conf := softmaxArgmaxTemp(ws.logits[:], m.TempFine)
	res.ClassIdx = clsIdx
	res.Label = m.Labels[clsIdx]
	res.Confidence = conf
	res.Embedding = ws.emb
	res.Logits = ws.logits
	res.Valid = true
	return res
}

// CosineSimilarity16 computes cosine similarity in [-1, 1] between two 16D IE embeddings (0 allocs).
func CosineSimilarity16(a, b [APEmbedDim]float32) float32 {
	var dot, normA, normB float64
	for i := range APEmbedDim {
		fa, fb := float64(a[i]), float64(b[i])
		dot += fa * fb
		normA += fa * fa
		normB += fb * fb
	}
	denom := math.Sqrt(normA * normB)
	if denom <= 1e-12 {
		return 0
	}
	return clampRange(float32(dot/denom), -1.0, 1.0)
}

func normalizeEmbed16(v *[APEmbedDim]float32) {
	var sum float64
	for _, x := range v {
		sum += float64(x) * float64(x)
	}
	if n := math.Sqrt(sum); n > 1e-8 {
		inv := float32(1.0 / n)
		for i := range APEmbedDim {
			v[i] *= inv
		}
	}
}
