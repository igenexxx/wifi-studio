package wifiml

import (
	"fmt"
	"math"
)

const (
	// MotionNumClasses is the canonical WiFiMotionNet-1D class count (Domain 15).
	MotionNumClasses = 5
	// MotionChannels is the per-tick RF motion telemetry channel count.
	MotionChannels = 6
	// MotionSeqLen is the rolling temporal window length for WiFiMotionNet-1D.
	MotionSeqLen = 32

	motionMinReadyTicks = 8
	motionStdWindow     = 4
)

// MotionTick holds one Wi-Fi link telemetry sample for WiFiMotionNet-1D.
type MotionTick struct {
	RSSI      float32
	RetryRate float32
	TxMbps    float32
	RxMbps    float32
}

// MotionWindowRing is a zero-allocation fixed circular buffer of 32 Wi-Fi motion ticks.
type MotionWindowRing struct {
	buf          [MotionSeqLen]MotionTick
	count        int
	head         int
	BaseMeanRSSI float32
	Calibrated   bool
}

// Reset clears the ring buffer and baseline calibration without allocating.
func (r *MotionWindowRing) Reset() {
	clear(r.buf[:])
	r.count = 0
	r.head = 0
	r.BaseMeanRSSI = 0
	r.Calibrated = false
}

// Len returns the number of stored ticks (0..MotionSeqLen).
func (r *MotionWindowRing) Len() int { return r.count }

// Ready reports whether at least 8 ticks have been accumulated for inference.
func (r *MotionWindowRing) Ready() bool { return r.count >= motionMinReadyTicks }

// SetBaseline sets the reference empty-room RSSI baseline explicitly.
func (r *MotionWindowRing) SetBaseline(meanRSSI float32) {
	r.BaseMeanRSSI = meanRSSI
	r.Calibrated = true
}

// CalibrateFromCurrent sets BaseMeanRSSI to the mean RSSI of ticks currently in the ring.
func (r *MotionWindowRing) CalibrateFromCurrent() {
	if r.count == 0 {
		return
	}
	r.BaseMeanRSSI = r.windowMeanRSSI()
	r.Calibrated = true
}

// Push appends one telemetry tick, overwriting the oldest entry when full (0 allocs).
func (r *MotionWindowRing) Push(t MotionTick) {
	r.buf[r.head] = t
	r.head = (r.head + 1) % MotionSeqLen
	if r.count < MotionSeqLen {
		r.count++
	}
}

// ExtractTensor writes right-aligned chronological [6][32] motion features into out (0 allocs).
func (r *MotionWindowRing) ExtractTensor(out *[MotionChannels * MotionSeqLen]float32) {
	if out == nil {
		return
	}
	clear(out[:])
	if r.count == 0 {
		return
	}
	baseMean := r.BaseMeanRSSI
	if !r.Calibrated {
		baseMean = r.windowMeanRSSI()
	}
	start := (r.head - r.count + MotionSeqLen) % MotionSeqLen
	offset := MotionSeqLen - r.count
	for i := range r.count {
		tk := r.buf[(start+i)%MotionSeqLen]
		t := offset + i

		// ch0: residual (rssi - baseMean) / 10 clamped [-3, 3] / 3
		res := clampRange((tk.RSSI-baseMean)/10.0, -3.0, 3.0) / 3.0
		out[0*MotionSeqLen+t] = res

		// ch1: deltaRSSI / 6 clamped [-1, 1]
		var delta float32
		if i > 0 {
			prev := r.buf[(start+i-1)%MotionSeqLen]
			delta = tk.RSSI - prev.RSSI
		}
		out[1*MotionSeqLen+t] = clampRange(delta/6.0, -1.0, 1.0)

		// ch2: 4-tick rolling RSSI std / 5 clamped [0, 1]
		out[2*MotionSeqLen+t] = clamp01(r.rollingStd4(start, i) / 5.0)

		// ch3..ch5: retryRate, txMbps/150, rxMbps/150
		out[3*MotionSeqLen+t] = clamp01(tk.RetryRate)
		out[4*MotionSeqLen+t] = clamp01(tk.TxMbps / 150.0)
		out[5*MotionSeqLen+t] = clamp01(tk.RxMbps / 150.0)
	}
}

func (r *MotionWindowRing) windowMeanRSSI() float32 {
	start := (r.head - r.count + MotionSeqLen) % MotionSeqLen
	var sum float64
	for i := range r.count {
		sum += float64(r.buf[(start+i)%MotionSeqLen].RSSI)
	}
	return float32(sum / float64(r.count))
}

func (r *MotionWindowRing) rollingStd4(start, idx int) float32 {
	winStart := max(0, idx-(motionStdWindow-1))
	n := idx - winStart + 1
	if n < 2 {
		return 0
	}
	var sum float64
	for j := winStart; j <= idx; j++ {
		sum += float64(r.buf[(start+j)%MotionSeqLen].RSSI)
	}
	mean := sum / float64(n)
	var sq float64
	for j := winStart; j <= idx; j++ {
		d := float64(r.buf[(start+j)%MotionSeqLen].RSSI) - mean
		sq += d * d
	}
	return float32(math.Sqrt(sq / float64(n)))
}

// MotionWorkspace holds pre-allocated scratch memory for 0-alloc WiFiMotionNet-1D inference.
type MotionWorkspace struct {
	qBuf   [32 * MotionSeqLen]int8
	bufA   [32 * MotionSeqLen]float32
	bufB   [32 * MotionSeqLen]float32
	pooled [64]float32
	neck   [24]float32
	logits [MotionNumClasses]float32
}

// MotionResult holds one zero-allocation WiFiMotionNet-1D motion/presence prediction.
type MotionResult struct {
	ClassIdx    int                       `json:"class_idx"`
	Label       string                    `json:"label"`
	Confidence  float32                   `json:"confidence"`
	MotionScore float32                   `json:"motion_score"`
	Logits      [MotionNumClasses]float32 `json:"-"`
	Valid       bool                      `json:"valid"`
}

// ValidateWiFiMotionNet verifies the canonical 7-layer Domain 15 WiFiMotionNet-1D topology.
func ValidateWiFiMotionNet(m *CZMLModel) error {
	if m == nil || len(m.Layers) != 7 || len(m.Labels) != MotionNumClasses {
		return fmt.Errorf("%w: expected 7 WiFiMotionNet layers and %d labels", ErrInvalidCZML, MotionNumClasses)
	}
	want := [7]struct {
		op         uint8
		ic, oc     uint16
		k, s, d, p uint8
		checkConv  bool
	}{
		{opConv1D, MotionChannels, 24, 3, 1, 1, 1, true},
		{opDepthwiseConv1D, 24, 24, 3, 1, 1, 1, true},
		{opPointwiseConv1D, 24, 32, 1, 1, 1, 0, false},
		{opDepthwiseConv1D, 32, 32, 3, 1, 2, 2, true},
		{opPointwiseConv1D, 32, 32, 1, 1, 1, 0, false},
		{opLinear, 64, 24, 1, 1, 1, 0, false},
		{opLinear, 24, MotionNumClasses, 1, 1, 1, 0, false},
	}
	for i, w := range want {
		ly := m.Layers[i]
		if ly.OpType != w.op || ly.InChannels != w.ic || ly.OutChannels != w.oc {
			return fmt.Errorf("%w: unexpected WiFiMotionNet layer %d dims", ErrInvalidCZML, i)
		}
		if w.checkConv && (ly.KernelSize != w.k || ly.Stride != w.s || ly.Dilation != w.d || ly.Pad != w.p) {
			return fmt.Errorf("%w: unexpected WiFiMotionNet layer %d conv params", ErrInvalidCZML, i)
		}
	}
	return nil
}

// InferMotion executes zero-allocation INT8 WiFiMotionNet-1D inference (Domain 15).
func InferMotion(
	m *CZMLModel,
	ws *MotionWorkspace,
	x *[MotionChannels * MotionSeqLen]float32,
) MotionResult {
	var res MotionResult
	if m == nil || ws == nil || x == nil || len(m.Layers) != 7 || len(m.Labels) != MotionNumClasses {
		return res
	}
	ls := m.Layers
	runConv1D(ws.bufA[:24*MotionSeqLen], x[:], ws.qBuf[:], MotionSeqLen, &ls[0])
	runDepthwiseConv1D(ws.bufB[:24*MotionSeqLen], ws.bufA[:24*MotionSeqLen], ws.qBuf[:], MotionSeqLen, &ls[1])
	runPointwiseConv1D(ws.bufA[:32*MotionSeqLen], ws.bufB[:24*MotionSeqLen], ws.qBuf[:], MotionSeqLen, &ls[2])
	runDepthwiseConv1D(ws.bufB[:32*MotionSeqLen], ws.bufA[:32*MotionSeqLen], ws.qBuf[:], MotionSeqLen, &ls[3])
	runPointwiseConv1D(ws.bufA[:32*MotionSeqLen], ws.bufB[:32*MotionSeqLen], ws.qBuf[:], MotionSeqLen, &ls[4])
	poolAvgMax1D(ws.pooled[:], ws.bufA[:32*MotionSeqLen], 32, MotionSeqLen)
	runLinear(ws.neck[:], ws.pooled[:], ws.qBuf[:], &ls[5])
	runLinear(ws.logits[:], ws.neck[:], ws.qBuf[:], &ls[6])

	var probs [MotionNumClasses]float32
	clsIdx, conf := softmaxProbsTemp(ws.logits[:], probs[:], m.TempFine)
	res.ClassIdx = clsIdx
	res.Label = m.Labels[clsIdx]
	res.Confidence = conf
	res.MotionScore = computeMotionScore(m.Labels, &probs)
	res.Logits = ws.logits
	res.Valid = true
	return res
}

func computeMotionScore(labels []string, probs *[MotionNumClasses]float32) float32 {
	var score float32
	matched := false
	for i, lbl := range labels {
		if lbl == "Human_Walking" || lbl == "Door_Event" {
			score += probs[i]
			matched = true
		}
	}
	if !matched {
		score = probs[1] + probs[2]
	}
	return clamp01(score)
}
