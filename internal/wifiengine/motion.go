package wifiengine

import (
	"context"
	"fmt"
	"math"
	"time"

	"wifi-studio/internal/wifidrv"
	"wifi-studio/internal/wifiml"
	"wifi-studio/internal/wifistore"
)

const (
	linkPollInterval    = 100 * time.Millisecond // 10 Hz MotionTripwire sampling
	motionEventDebounce = 3 * time.Second
)

// SetMotionArmed arms or disarms through-wall MotionTripwire event logging.
func (e *Engine) SetMotionArmed(armed bool) {
	e.mu.Lock()
	e.linkMotion.armed = armed
	e.mu.Unlock()
}

// CalibrateMotion freezes the current mean connected-link RSSI as the empty-room baseline.
func (e *Engine) CalibrateMotion() {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.linkMotion.ring.Len() > 0 {
		e.linkMotion.ring.CalibrateFromCurrent()
	} else if e.linkMotion.link.RSSI < 0 {
		e.linkMotion.ring.SetBaseline(float32(e.linkMotion.link.RSSI))
	}
}

func (e *Engine) resetMotionStateLocked() {
	e.linkMotion.link = wifidrv.LinkSample{}
	e.linkMotion.ring.Reset()
	clear(e.linkMotion.rssiBuf[:])
	e.linkMotion.rssiCount = 0
	e.linkMotion.rssiHead = 0
	e.linkMotion.linkHistory = nil
	e.linkMotion.retryHistory = nil
	e.linkMotion.history = nil
	e.linkMotion.state = MotionStateStill
	e.linkMotion.confidence = 0
	e.linkMotion.motionScore = 0
	e.linkMotion.variance = 0
	e.linkMotion.peakDeltaDB = 0
}

func (e *Engine) linkMotionLoop(ctx context.Context) {
	e.linkMotionStep(ctx)
	ticker := time.NewTicker(linkPollInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			e.linkMotionStep(ctx)
		}
	}
}

func (e *Engine) linkMotionStep(ctx context.Context) {
	if e.deps.tr == nil {
		return
	}
	e.motionMu.Lock()
	defer e.motionMu.Unlock()

	sample, err := e.deps.tr.LinkMetrics(ctx)
	if err != nil {
		return
	}
	sensitivity := e.Settings().MotionSensitivity

	e.mu.Lock()
	e.linkMotion.link = sample
	e.linkMotion.linkHistory = appendCapped(e.linkMotion.linkHistory, float32(sample.RSSI), maxHistoryPoints)
	e.linkMotion.retryHistory = appendCapped(e.linkMotion.retryHistory, sample.RetryRate, maxHistoryPoints)
	e.linkMotion.ring.Push(wifiml.MotionTick{
		RSSI:      float32(sample.RSSI),
		RetryRate: sample.RetryRate,
		TxMbps:    sample.TxBitrateMbps,
		RxMbps:    sample.RxBitrateMbps,
	})
	e.pushRSSISampleLocked(float32(sample.RSSI))
	variance, peakDelta := e.motionWindowStatsLocked()
	ready := e.linkMotion.ring.Ready()
	if ready {
		e.linkMotion.ring.ExtractTensor(&e.ml.motionBuf)
	}
	armed := e.linkMotion.armed
	lastLogAt := e.linkMotion.lastMotionLogAt
	e.mu.Unlock()

	state, conf, score := e.classifyMotion(sample, ready, variance, peakDelta, sensitivity)

	var eventToPersist *wifistore.MotionEvent
	now := time.Now().UTC()
	e.mu.Lock()
	e.linkMotion.state = state
	e.linkMotion.confidence = conf
	e.linkMotion.motionScore = score
	e.linkMotion.variance = variance
	e.linkMotion.peakDeltaDB = peakDelta
	e.linkMotion.history = appendCapped(e.linkMotion.history, score, maxHistoryPoints)
	e.rf.verdict = ComputeHomeVerdict(e.rf.aps, e.rf.channels, e.rf.wids, e.lan.hosts, sample)

	if armed && isAlertMotionState(state) && now.Sub(lastLogAt) >= motionEventDebounce {
		ev := wifistore.MotionEvent{
			Timestamp:   now.Format(time.RFC3339),
			Kind:        motionEventKind(state),
			Confidence:  conf,
			Variance:    variance,
			PeakDeltaDB: peakDelta,
			Detail:      fmt.Sprintf("%s detected (var=%.2f, dRSSI=%.1f dB)", state, variance, peakDelta),
		}
		e.linkMotion.lastMotionLogAt = now
		e.linkMotion.events = prependCapped(e.linkMotion.events, ev, maxInMemoryEvents)
		eventToPersist = &ev
	}
	e.mu.Unlock()

	if eventToPersist != nil && e.deps.motionLog != nil {
		_ = e.deps.motionLog.Append(*eventToPersist)
	}
}

func (e *Engine) classifyMotion(
	sample wifidrv.LinkSample,
	ready bool,
	variance, peakDelta, sensitivity float32,
) (state string, conf, score float32) {
	if !sample.Connected {
		return MotionStateLinkDrop, 0.95, 0
	}
	if ready && e.deps.suite != nil && e.deps.suite.MotionNet != nil {
		res := wifiml.InferMotion(e.deps.suite.MotionNet, &e.ml.motionWS, &e.ml.motionBuf)
		if res.Valid {
			scaledScore := min(float32(1.0), res.MotionScore*sensitivity)
			if res.Label == MotionStateStill && variance*sensitivity >= 2.5 && scaledScore >= 0.55 {
				return MotionStateWalking, max(res.Confidence, scaledScore), scaledScore
			}
			return res.Label, res.Confidence, scaledScore
		}
	}
	return fallbackMotionClassify(variance, peakDelta, sample.RetryRate, sensitivity)
}

func (e *Engine) pushRSSISampleLocked(rssi float32) {
	e.linkMotion.rssiBuf[e.linkMotion.rssiHead] = rssi
	e.linkMotion.rssiHead = (e.linkMotion.rssiHead + 1) % motionRingSize
	if e.linkMotion.rssiCount < motionRingSize {
		e.linkMotion.rssiCount++
	}
}

func (e *Engine) motionWindowStatsLocked() (variance, peakDelta float32) {
	n := e.linkMotion.rssiCount
	if n < 2 {
		return 0, 0
	}
	start := (e.linkMotion.rssiHead - n + motionRingSize) % motionRingSize
	var sum float64
	for i := range n {
		sum += float64(e.linkMotion.rssiBuf[(start+i)%motionRingSize])
	}
	mean := sum / float64(n)
	base := mean
	if e.linkMotion.ring.Calibrated {
		base = float64(e.linkMotion.ring.BaseMeanRSSI)
	}
	var sq, maxDelta float64
	for i := range n {
		v := float64(e.linkMotion.rssiBuf[(start+i)%motionRingSize])
		d := v - mean
		sq += d * d
		if ad := math.Abs(v - base); ad > maxDelta {
			maxDelta = ad
		}
	}
	return float32(sq / float64(n)), float32(maxDelta)
}

func isAlertMotionState(state string) bool {
	return state == MotionStateWalking || state == MotionStateDoor || state == MotionStateInterference
}

func motionEventKind(state string) string {
	switch state {
	case MotionStateDoor:
		return "DOOR_STEP"
	case MotionStateInterference:
		return "RF_INTERFERENCE"
	default:
		return "HUMAN_WALK"
	}
}

func fallbackMotionClassify(variance, peakDelta, retryRate, sensitivity float32) (string, float32, float32) {
	effVar := variance * sensitivity
	effDelta := peakDelta * sensitivity
	score := min(float32(1.0), effVar/8.0+effDelta/12.0)
	switch {
	case retryRate >= 0.25 && effVar < 2.5:
		return MotionStateInterference, 0.80, max(score, 0.35)
	case effDelta >= 6.0 && effVar < 5.0:
		return MotionStateDoor, 0.78, max(score, 0.70)
	case effVar >= 2.2 || effDelta >= 3.5:
		return MotionStateWalking, min(float32(0.95), 0.65+score*0.3), max(score, 0.65)
	default:
		return MotionStateStill, max(float32(0.60), 1.0-score), score
	}
}
