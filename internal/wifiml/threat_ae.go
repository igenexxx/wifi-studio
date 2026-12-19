package wifiml

import "fmt"

const (
	// ThreatAnomalyZThreshold is the calibrated reconstruction-error Z-score threshold.
	ThreatAnomalyZThreshold float32 = 3.2
	// ThreatFaultGroups is the number of fault attribution feature groups in WiFiThreatAE.
	ThreatFaultGroups = 4
)

// SSOT mapping of each of the 32 AP tabular features to its fault attribution group (0..3):
//   - Group 0: [7..14]           (8 features: RSN/WPA/PMF security posture)
//   - Group 1: [15..16]          (2 features: WPS exposure)
//   - Group 2: [24..31]          (8 features: SSID/IE framing/OUI/beacon timing)
//   - Group 3: [0..6, 17..23]    (14 features: RF/PHY/BSS Load/802.11k/v/r/d)
var (
	threatFeatureGroup = [APTabDim]uint8{
		3, 3, 3, 3, 3, 3, 3, // 0..6
		0, 0, 0, 0, 0, 0, 0, 0, // 7..14
		1, 1, // 15..16
		3, 3, 3, 3, 3, 3, 3, // 17..23
		2, 2, 2, 2, 2, 2, 2, 2, // 24..31
	}
	threatGroupCounts = [ThreatFaultGroups]float64{8, 2, 8, 14}
)

// ThreatWorkspace holds pre-allocated scratch buffers for 0-alloc WiFiThreatAE inference.
type ThreatWorkspace struct {
	qBuf  [48]int8
	b48a  [48]float32
	b24a  [24]float32
	b12   [12]float32
	b24b  [24]float32
	b48b  [48]float32
	recon [APTabDim]float32
}

// ThreatResult holds zero-allocation autoencoder anomaly scoring and fault group attribution.
type ThreatResult struct {
	MSE         float32           `json:"mse"`
	AnomalyZ    float32           `json:"anomaly_z"`
	IsAnomaly   bool              `json:"is_anomaly"`
	FaultIdx    int               `json:"fault_idx"`
	FaultReason string            `json:"fault_reason,omitempty"`
	Recon       [APTabDim]float32 `json:"-"`
	Valid       bool              `json:"valid"`
}

// ValidateWiFiThreatAE verifies the canonical 6-layer symmetric autoencoder (32->48->24->12->24->48->32).
func ValidateWiFiThreatAE(m *CZMLModel) error {
	if m == nil || len(m.Layers) != 6 || len(m.Labels) != ThreatFaultGroups {
		return fmt.Errorf("%w: expected 6 WiFiThreatAE layers and %d labels", ErrInvalidCZML, ThreatFaultGroups)
	}
	dims := [6][2]uint16{
		{APTabDim, 48}, {48, 24}, {24, 12},
		{12, 24}, {24, 48}, {48, APTabDim},
	}
	for i, d := range dims {
		ly := m.Layers[i]
		if ly.OpType != opLinear || ly.InChannels != d[0] || ly.OutChannels != d[1] {
			return fmt.Errorf("%w: unexpected WiFiThreatAE layer %d dims", ErrInvalidCZML, i)
		}
	}
	return nil
}

// InferThreat executes zero-allocation INT8 WiFiThreatAE inference and group fault attribution (Domain 16).
func InferThreat(m *CZMLModel, ws *ThreatWorkspace, tab *[APTabDim]float32) ThreatResult {
	var res ThreatResult
	if m == nil || ws == nil || tab == nil || len(m.Layers) != 6 || len(m.Labels) != ThreatFaultGroups {
		return res
	}
	ls := m.Layers
	runLinear(ws.b48a[:], tab[:], ws.qBuf[:], &ls[0])
	runLinear(ws.b24a[:], ws.b48a[:], ws.qBuf[:], &ls[1])
	runLinear(ws.b12[:], ws.b24a[:], ws.qBuf[:], &ls[2])
	runLinear(ws.b24b[:], ws.b12[:], ws.qBuf[:], &ls[3])
	runLinear(ws.b48b[:], ws.b24b[:], ws.qBuf[:], &ls[4])
	runLinear(ws.recon[:], ws.b48b[:], ws.qBuf[:], &ls[5])

	var totalSq float64
	var groupSq [ThreatFaultGroups]float64
	for i := range APTabDim {
		d := float64(tab[i] - ws.recon[i])
		sq := d * d
		totalSq += sq
		groupSq[threatFeatureGroup[i]] += sq
	}

	mse64 := totalSq / float64(APTabDim)
	mu := float64(m.TempFine)
	sigma := max(float64(m.TempCoarse), 1e-4)
	z64 := (mse64 - mu) / sigma

	faultIdx := bestThreatFaultGroup(&groupSq)
	res.MSE = float32(mse64)
	res.AnomalyZ = float32(z64)
	res.IsAnomaly = res.AnomalyZ >= ThreatAnomalyZThreshold
	res.FaultIdx = faultIdx
	res.FaultReason = m.Labels[faultIdx]
	res.Recon = ws.recon
	res.Valid = true
	return res
}

func bestThreatFaultGroup(groupSq *[ThreatFaultGroups]float64) int {
	bestIdx := 0
	bestMean := -1.0
	for g := range ThreatFaultGroups {
		meanSq := groupSq[g] / threatGroupCounts[g]
		if meanSq > bestMean {
			bestMean = meanSq
			bestIdx = g
		}
	}
	return bestIdx
}
