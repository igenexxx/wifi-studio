package wifiml

import "math"

const (
	// Foxhunt motion trend labels.
	TrendCloser  = "CLOSER"
	TrendFarther = "FARTHER"
	TrendSteady  = "STEADY"

	kalmanDefaultQ      = 0.8
	kalmanDefaultR      = 6.0
	kalmanDefaultP      = 9.0
	kalmanTrendEpsDBm   = 0.45
	kalmanVelAlpha      = 0.5
	kalmanMinRSSIDBm    = -110.0
	kalmanMaxRSSIDBm    = -15.0
	kalmanRefRSSI1mDBm  = -45.0
	kalmanPathLossExpN  = 2.7
	kalmanMinDistanceM  = 0.1
	kalmanMaxDistanceM  = 100.0
	kalmanProxFloorDBm  = -95.0
	kalmanProxSpanDBm   = 60.0
	kalmanTrendMinSteps = 3
)

// KalmanState holds one zero-allocation Wi-Fi Foxhunt RSSI & proximity snapshot.
type KalmanState struct {
	Estimate     float32 `json:"estimate"`
	Trend        string  `json:"trend"`
	ProximityPct int     `json:"proximity_pct"`
	EstDistanceM float32 `json:"est_distance_m"`
	Samples      int     `json:"samples"`
}

// KalmanRSSI implements a zero-allocation 1D scalar Kalman filter + Log-Distance Path Loss tracker.
type KalmanRSSI struct {
	x       float64
	p       float64
	q       float64
	r       float64
	vel     float64
	samples int
}

// NewKalmanRSSI constructs a tuned 2.4/5 GHz Wi-Fi RSSI Kalman filter (0 allocs on Update).
func NewKalmanRSSI() *KalmanRSSI {
	return &KalmanRSSI{
		p: kalmanDefaultP,
		q: kalmanDefaultQ,
		r: kalmanDefaultR,
	}
}

// Reset clears filter state for a new Wi-Fi Foxhunt target.
func (k *KalmanRSSI) Reset() {
	k.x = 0
	k.p = kalmanDefaultP
	k.vel = 0
	k.samples = 0
}

// Update ingests one raw Wi-Fi RSSI sample in dBm and returns updated KalmanState (0 allocs).
func (k *KalmanRSSI) Update(rssi float32) KalmanState {
	k.ensureParams()
	rf := float64(rssi)
	if math.IsNaN(rf) || math.IsInf(rf, 0) {
		if k.samples == 0 {
			return KalmanState{Trend: TrendSteady}
		}
		return k.state()
	}

	z := clampFloat64(rf, kalmanMinRSSIDBm, kalmanMaxRSSIDBm)
	if k.samples == 0 {
		k.x = z
		k.p = kalmanDefaultP
		k.vel = 0
	} else {
		prev := k.x
		k.p += k.q
		kg := k.p / (k.p + k.r)
		k.x += kg * (z - k.x)
		k.p *= (1.0 - kg)
		k.vel = (1.0-kalmanVelAlpha)*k.vel + kalmanVelAlpha*(k.x-prev)
	}
	k.samples++
	return k.state()
}

// State returns the current KalmanState without advancing the filter.
func (k *KalmanRSSI) State() KalmanState {
	if k.samples == 0 {
		return KalmanState{Trend: TrendSteady}
	}
	return k.state()
}

func (k *KalmanRSSI) ensureParams() {
	if k.q <= 0 {
		k.q = kalmanDefaultQ
	}
	if k.r <= 0 {
		k.r = kalmanDefaultR
	}
}

func (k *KalmanRSSI) state() KalmanState {
	trend := TrendSteady
	if k.samples >= kalmanTrendMinSteps {
		if k.vel >= kalmanTrendEpsDBm {
			trend = TrendCloser
		} else if k.vel <= -kalmanTrendEpsDBm {
			trend = TrendFarther
		}
	}
	prox := int(math.Round((k.x - kalmanProxFloorDBm) / kalmanProxSpanDBm * 100.0))
	prox = max(0, min(100, prox))
	estDist := math.Pow(10.0, (kalmanRefRSSI1mDBm-k.x)/(10.0*kalmanPathLossExpN))
	estDist = clampFloat64(estDist, kalmanMinDistanceM, kalmanMaxDistanceM)

	return KalmanState{
		Estimate:     float32(k.x),
		Trend:        trend,
		ProximityPct: prox,
		EstDistanceM: float32(estDist),
		Samples:      k.samples,
	}
}

func clampFloat64(v, lo, hi float64) float64 {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}
