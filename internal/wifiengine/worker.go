package wifiengine

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"time"

	"wifi-studio/internal/ieparse"
	"wifi-studio/internal/wifidrv"
	"wifi-studio/internal/wifistore"
)

const (
	alertDedupWindow     = 30 * time.Second
	lanRefreshEveryScans = 3
)

// Start launches the background AP scan loop and 10 Hz link/motion polling loop.
func (e *Engine) Start(ctx context.Context) {
	e.life.mu.Lock()
	defer e.life.mu.Unlock()
	if e.life.started {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	runCtx, cancel := context.WithCancel(ctx)
	e.life.cancel = cancel
	e.life.started = true

	e.life.wg.Go(func() { e.scanLoop(runCtx) })
	e.life.wg.Go(func() { e.linkMotionLoop(runCtx) })
}

// Stop cleanly cancels background workers and waits for all goroutines to exit.
func (e *Engine) Stop() {
	e.life.mu.Lock()
	if !e.life.started {
		e.life.mu.Unlock()
		return
	}
	cancel := e.life.cancel
	e.life.cancel = nil
	e.life.started = false
	e.life.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	e.life.wg.Wait()
}

func (e *Engine) scanLoop(ctx context.Context) {
	_, _ = e.ScanNow(ctx, false)
	_, _ = e.RefreshLAN(ctx)

	scanCount := 1
	timer := time.NewTimer(e.scanInterval())
	defer timer.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			_, _ = e.ScanNow(ctx, false)
			scanCount++
			if scanCount%lanRefreshEveryScans == 0 {
				_, _ = e.RefreshLAN(ctx)
			}
			timer.Reset(e.scanInterval())
		}
	}
}

func (e *Engine) scanInterval() time.Duration {
	ms := e.Settings().ScanIntervalMs
	if ms <= 0 {
		ms = 2000
	}
	return time.Duration(ms) * time.Millisecond
}

// ScanNow triggers a live scan, runs ML inference & WIDS/Channel/SpyCam/Crowd analytics, and updates state.
func (e *Engine) ScanNow(ctx context.Context, active bool) ([]APSnapshot, error) {
	if e.deps.tr == nil {
		return nil, errors.New("wifiengine: transport unavailable")
	}
	e.scanMu.Lock()
	defer e.scanMu.Unlock()

	adapter, _ := e.deps.tr.AdapterInfo(ctx)
	rawAPs, err := e.deps.tr.ScanAPs(ctx, active)
	if err != nil {
		return nil, err
	}

	snaps := make([]APSnapshot, len(rawAPs))
	for i := range rawAPs {
		ap := rawAPs[i]
		wifidrv.EnrichAPRecord(&ap)
		snaps[i] = e.buildAPSnapshotLocked(ap)
	}

	known := e.knownSnapshot()
	e.mu.Lock()
	if adapter.Name != "" {
		e.rf.adapter = adapter
	}
	e.rf.aps = snaps
	e.rf.lastScanAt = time.Now().UTC()
	e.updateFoxhuntLocked(snaps)
	newAlerts := e.applyDerivedStateLocked(known)
	out := slices.Clone(e.rf.aps)
	e.mu.Unlock()

	e.persistAlerts(newAlerts)
	return out, nil
}

func (e *Engine) recomputeDerivedState() {
	known := e.knownSnapshot()
	e.mu.Lock()
	newAlerts := e.applyDerivedStateLocked(known)
	e.mu.Unlock()
	e.persistAlerts(newAlerts)
}

func (e *Engine) applyDerivedStateLocked(known wifistore.KnownEnv) []wifistore.AlertEvent {
	hasAPBaseline := len(known.TrustedAPs) > 0
	trustedBSSIDs := make(map[string]struct{}, len(known.TrustedAPs))
	for _, t := range known.TrustedAPs {
		trustedBSSIDs[wifidrv.NormalizeMAC(t.BSSID)] = struct{}{}
	}
	for i := range e.rf.aps {
		_, trusted := trustedBSSIDs[e.rf.aps[i].BSSID]
		e.rf.aps[i].Trusted = trusted
		e.rf.aps[i].IsNew = hasAPBaseline && !trusted
		e.rf.aps[i].EvilTwinSuspect = false
		e.rf.aps[i].EvilTwinReason = ""
	}

	wids, evilReasons := AnalyzeWIDS(e.rf.aps, known, e.rf.adapter, e.lan.arpEntries, e.rf.dnsHijack)
	for i := range e.rf.aps {
		if reason, evil := evilReasons[e.rf.aps[i].BSSID]; evil {
			e.rf.aps[i].EvilTwinSuspect = true
			e.rf.aps[i].EvilTwinReason = reason
			e.rf.aps[i].Grade = ieparse.EvaluateSecurityGrade(e.rf.aps[i].IE, true)
		} else {
			e.rf.aps[i].Grade = ieparse.EvaluateSecurityGrade(e.rf.aps[i].IE, false)
		}
		e.rf.aps[i].HumanLabel = HumanizeAP(e.rf.aps[i])
	}

	currentCh := e.resolveCurrentChannelLocked()
	e.rf.wids = wids
	e.rf.channels = AnalyzeChannels(e.rf.aps, currentCh)
	e.rf.spycam = SweepHiddenCameras(e.rf.aps, e.lan.hosts, e.rf.openPortsByIP)
	e.rf.crowd = EstimateCrowdPulse(e.rf.aps)
	e.lan.newHostCount = countNewHosts(e.lan.hosts, known)
	e.rf.verdict = ComputeHomeVerdict(e.rf.aps, e.rf.channels, e.rf.wids, e.lan.hosts, e.linkMotion.link)

	return e.collectNewAlertEventsLocked(wids.Alerts)
}

func (e *Engine) resolveCurrentChannelLocked() int {
	if e.linkMotion.link.Channel > 0 {
		return e.linkMotion.link.Channel
	}
	if e.rf.adapter.ConnectedBSSID == "" {
		return 0
	}
	normConn := wifidrv.NormalizeMAC(e.rf.adapter.ConnectedBSSID)
	for _, ap := range e.rf.aps {
		if ap.BSSID == normConn {
			return ap.Channel
		}
	}
	return 0
}

func (e *Engine) updateFoxhuntLocked(aps []APSnapshot) {
	if !e.foxhunt.active || e.foxhunt.targetBSSID == "" {
		return
	}
	for _, ap := range aps {
		if ap.BSSID == e.foxhunt.targetBSSID {
			e.foxhunt.targetSSID = ap.SSID
			e.foxhunt.channel = ap.Channel
			e.foxhunt.rawRSSI = ap.RSSI
			e.foxhunt.kalman.Update(float32(ap.RSSI))
			e.foxhunt.history = appendCapped(e.foxhunt.history, float32(ap.RSSI), maxHistoryPoints)
			return
		}
	}
}

func (e *Engine) collectNewAlertEventsLocked(alerts []WIDSAlert) []wifistore.AlertEvent {
	now := time.Now().UTC()
	var out []wifistore.AlertEvent
	for _, a := range alerts {
		key := a.Kind + "|" + a.BSSID + "|" + a.SSID
		if last, seen := e.rf.seenAlerts[key]; seen && now.Sub(last) < alertDedupWindow {
			continue
		}
		e.rf.seenAlerts[key] = now
		out = append(out, wifistore.AlertEvent{
			Timestamp: cmp.Or(a.Timestamp, now.Format(time.RFC3339)),
			Kind:      a.Kind,
			BSSID:     a.BSSID,
			SSID:      a.SSID,
			Severity:  a.Severity,
			Detail:    a.Detail,
			RSSI:      a.RSSI,
		})
	}
	return out
}

func (e *Engine) persistAlerts(events []wifistore.AlertEvent) {
	if e.deps.alerts == nil {
		return
	}
	for _, ev := range events {
		_ = e.deps.alerts.Append(ev)
	}
}

func (e *Engine) knownSnapshot() wifistore.KnownEnv {
	if e.deps.known == nil {
		return wifistore.KnownEnv{}
	}
	return e.deps.known.Snapshot()
}

func appendCapped[T any](dst []T, v T, capN int) []T {
	dst = append(dst, v)
	if len(dst) > capN {
		dst = dst[len(dst)-capN:]
	}
	return dst
}

func prependCapped[T any](dst []T, v T, capN int) []T {
	dst = append([]T{v}, dst...)
	if len(dst) > capN {
		dst = dst[:capN]
	}
	return dst
}
