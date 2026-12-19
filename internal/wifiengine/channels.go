package wifiengine

import (
	"fmt"
	"math"

	"wifi-studio/internal/wifidrv"
)

const (
	numChannels24GHz       = 13
	channelSignalFloorDBm  = -95.0
	channelSignalSpanDBm   = 55.0
	channelMinSigWeight    = 0.15
	channelHT40WidthFactor = 1.25
	channelOverlapPenalty  = 18.0
	channelUtilPenalty     = 0.35
)

var nonOverlappingChannels24 = [3]int{1, 6, 11}

// ChannelOverlapWeight models 2.4 GHz 22 MHz DSSS/OFDM spectral overlap by channel spacing.
func ChannelOverlapWeight(delta int) float32 {
	if delta < 0 {
		delta = -delta
	}
	switch delta {
	case 0:
		return 1.0
	case 1:
		return 0.78
	case 2:
		return 0.50
	case 3:
		return 0.25
	case 4:
		return 0.08
	default:
		return 0.0
	}
}

// AnalyzeChannels computes ChannelBellScore (0..100) for channels 1..13 and selects optimal 1/6/11.
func AnalyzeChannels(aps []APSnapshot, currentCh int) ChannelPlan {
	var plan ChannelPlan
	var utilSum [numChannels24GHz]int
	var utilCnt [numChannels24GHz]int

	for i := range numChannels24GHz {
		ch := i + 1
		plan.Channels[i] = ChannelInfo{
			Channel: ch,
			FreqMHz: wifidrv.ChannelToFreq(ch),
		}
	}

	for _, ap := range aps {
		if ap.Channel < 1 || ap.Channel > numChannels24GHz {
			continue
		}
		idx := ap.Channel - 1
		info := &plan.Channels[idx]
		if info.APCount == 0 || ap.RSSI > info.StrongestRSSI {
			info.StrongestRSSI = ap.RSSI
		}
		info.APCount++
		if ap.IE.HasBSSLoad {
			utilSum[idx] += int(ap.IE.ChannelUtilPct)
			utilCnt[idx]++
		}
		applyAPOverlap(&plan.Channels, ap)
	}

	for i := range numChannels24GHz {
		info := &plan.Channels[i]
		if utilCnt[i] > 0 {
			info.AvgUtilPct = utilSum[i] / utilCnt[i]
		}
		info.CleanScore = computeChannelCleanScore(info.OverlapScore, info.AvgUtilPct)
	}

	bestCh := selectBestNonOverlapping(&plan.Channels)
	plan.BestChannel = bestCh
	plan.BestScore = plan.Channels[bestCh-1].CleanScore
	plan.CurrentChannel = currentCh
	if currentCh >= 1 && currentCh <= numChannels24GHz {
		plan.CurrentScore = plan.Channels[currentCh-1].CleanScore
	}
	plan.Summary = formatChannelSummary(plan)
	return plan
}

func applyAPOverlap(channels *[numChannels24GHz]ChannelInfo, ap APSnapshot) {
	sig := float32((float64(ap.RSSI) - channelSignalFloorDBm) / channelSignalSpanDBm)
	sig = max(float32(channelMinSigWeight), min(float32(1.0), sig))
	widthMult := float32(1.0)
	if ap.IE.HasHT40 {
		widthMult = channelHT40WidthFactor
	}
	loadMult := float32(1.0)
	if ap.IE.HasBSSLoad {
		loadMult += float32(ap.IE.ChannelUtilPct) / 100.0
	}
	impact := sig * widthMult * loadMult
	for i := range numChannels24GHz {
		w := ChannelOverlapWeight((i + 1) - ap.Channel)
		if w > 0 {
			channels[i].OverlapScore += w * impact
		}
	}
}

func computeChannelCleanScore(overlap float32, avgUtilPct int) int {
	raw := 100.0 - float64(overlap)*channelOverlapPenalty - float64(avgUtilPct)*channelUtilPenalty
	score := int(math.Round(raw))
	return max(0, min(100, score))
}

func selectBestNonOverlapping(channels *[numChannels24GHz]ChannelInfo) int {
	bestCh := nonOverlappingChannels24[0]
	best := channels[bestCh-1]
	for _, ch := range nonOverlappingChannels24[1:] {
		cand := channels[ch-1]
		if isCleanerChannel(cand, best) {
			bestCh = ch
			best = cand
		}
	}
	return bestCh
}

func isCleanerChannel(cand, cur ChannelInfo) bool {
	if cand.CleanScore != cur.CleanScore {
		return cand.CleanScore > cur.CleanScore
	}
	if cand.OverlapScore != cur.OverlapScore {
		return cand.OverlapScore < cur.OverlapScore
	}
	return cand.APCount < cur.APCount
}

func formatChannelSummary(plan ChannelPlan) string {
	if plan.CurrentChannel < 1 || plan.CurrentChannel > numChannels24GHz {
		return fmt.Sprintf("Cleanest 2.4GHz channel: Ch %d (%d/100)", plan.BestChannel, plan.BestScore)
	}
	if plan.BestChannel == plan.CurrentChannel {
		return fmt.Sprintf("Ch %d is optimal (%d/100)", plan.CurrentChannel, plan.CurrentScore)
	}
	if plan.BestScore-plan.CurrentScore >= 15 {
		return fmt.Sprintf("Move Ch %d (%d) -> Ch %d (%d/100)", plan.CurrentChannel, plan.CurrentScore, plan.BestChannel, plan.BestScore)
	}
	return fmt.Sprintf("Ch %d OK (%d/100); best Ch %d (%d)", plan.CurrentChannel, plan.CurrentScore, plan.BestChannel, plan.BestScore)
}
