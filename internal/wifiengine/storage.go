package wifiengine

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"wifi-studio/internal/pcap"
	"wifi-studio/internal/wifidrv"
	"wifi-studio/internal/wifistore"
)

const pcapExportExt = ".pcap"

// LearnHomeBaseline records all currently visible APs, LAN hosts, and gateway MAC as trusted KnownEnv.
func (e *Engine) LearnHomeBaseline(ctx context.Context) (wifistore.KnownEnv, error) {
	if e.deps.known == nil {
		return wifistore.KnownEnv{}, errors.New("wifiengine: known environment store unavailable")
	}
	e.mu.RLock()
	needScan := len(e.rf.aps) == 0
	needLAN := len(e.lan.hosts) == 0
	e.mu.RUnlock()

	if needScan {
		if _, err := e.ScanNow(ctx, false); err != nil {
			return wifistore.KnownEnv{}, err
		}
	}
	if needLAN {
		_, _ = e.RefreshLAN(ctx)
	}

	e.mu.RLock()
	rawAPs := make([]wifidrv.APRecord, len(e.rf.aps))
	for i, ap := range e.rf.aps {
		rawAPs[i] = ap.APRecord
	}
	hosts := slices.Clone(e.lan.hosts)
	gwIP := e.rf.adapter.GatewayIP
	gwMAC := e.rf.adapter.GatewayMAC
	e.mu.RUnlock()

	if err := e.deps.known.Learn(rawAPs, hosts, gwIP, gwMAC); err != nil {
		return wifistore.KnownEnv{}, err
	}
	e.recomputeDerivedState()
	return e.deps.known.Snapshot(), nil
}

// ClearBaseline wipes the persisted KnownEnv baseline and refreshes WIDS/trust indicators.
func (e *Engine) ClearBaseline() error {
	if e.deps.known == nil {
		return errors.New("wifiengine: known environment store unavailable")
	}
	if err := e.deps.known.Clear(); err != nil {
		return err
	}
	e.recomputeDerivedState()
	return nil
}

// TrustSingleAP saves one currently visible AP's BSSID and IE fingerprint into KnownEnv.
func (e *Engine) TrustSingleAP(bssid string) error {
	if e.deps.known == nil {
		return errors.New("wifiengine: known environment store unavailable")
	}
	norm := wifidrv.NormalizeMAC(bssid)
	if norm == "" {
		return errors.New("wifiengine: empty BSSID")
	}
	e.mu.RLock()
	var found wifidrv.APRecord
	ok := false
	for _, ap := range e.rf.aps {
		if ap.BSSID == norm {
			found = ap.APRecord
			ok = true
			break
		}
	}
	e.mu.RUnlock()
	if !ok {
		return fmt.Errorf("wifiengine: AP %s not found in current scan", norm)
	}
	if err := e.deps.known.Learn([]wifidrv.APRecord{found}, nil, "", ""); err != nil {
		return err
	}
	e.recomputeDerivedState()
	return nil
}

// SaveCapture persists the current adapter, AP list, and LAN hosts as a sandboxed .wifijson record.
func (e *Engine) SaveCapture(name, notes string) (wifistore.CaptureRecord, error) {
	if e.deps.captures == nil {
		return wifistore.CaptureRecord{}, errors.New("wifiengine: capture store unavailable")
	}
	cleanName := strings.TrimSpace(name)
	if cleanName == "" {
		cleanName = "capture_" + time.Now().UTC().Format("20060102_150405")
	}

	snap := e.Snapshot()
	rawAPs := make([]wifidrv.APRecord, len(snap.APs))
	for i, ap := range snap.APs {
		rawAPs[i] = ap.APRecord
	}
	rec := wifistore.CaptureRecord{
		Name:      cleanName,
		CreatedAt: time.Now().UTC().Format(time.RFC3339),
		Scene:     snap.SimScene.String(),
		Adapter:   snap.Adapter,
		APs:       rawAPs,
		Hosts:     snap.Hosts,
		Notes:     strings.TrimSpace(notes),
	}
	return e.deps.captures.Save(rec)
}

// ListCaptures returns all saved .wifijson captures sorted newest-first.
func (e *Engine) ListCaptures() ([]wifistore.CaptureRecord, error) {
	if e.deps.captures == nil {
		return nil, nil
	}
	return e.deps.captures.List()
}

// LoadCapture loads one sandboxed .wifijson capture by name.
func (e *Engine) LoadCapture(name string) (wifistore.CaptureRecord, error) {
	if e.deps.captures == nil {
		return wifistore.CaptureRecord{}, errors.New("wifiengine: capture store unavailable")
	}
	return e.deps.captures.Load(name)
}

// DeleteCapture removes one sandboxed .wifijson capture by name.
func (e *Engine) DeleteCapture(name string) error {
	if e.deps.captures == nil {
		return errors.New("wifiengine: capture store unavailable")
	}
	return e.deps.captures.Delete(name)
}

// ExportBeaconsPCAP exports visible AP beacons strictly inside exportsDir as a Wireshark-native .pcap file.
func (e *Engine) ExportBeaconsPCAP(name string, bssidFilter string) (string, int, error) {
	if strings.TrimSpace(e.deps.exportsDir) == "" {
		return "", 0, errors.New("wifiengine: exports directory not configured")
	}
	cleanName, err := sanitizePCAPFilename(name)
	if err != nil {
		return "", 0, err
	}
	fullPath := filepath.Join(filepath.Clean(e.deps.exportsDir), cleanName)
	if filepath.Dir(fullPath) != filepath.Clean(e.deps.exportsDir) {
		return "", 0, fmt.Errorf("%w: path escapes exports directory", pcap.ErrInvalidPath)
	}

	filterNorm := wifidrv.NormalizeMAC(bssidFilter)
	snap := e.Snapshot()
	beacons := make([]pcap.BeaconCapture, 0, len(snap.APs))
	for _, ap := range snap.APs {
		if filterNorm != "" && ap.BSSID != filterNorm {
			continue
		}
		beacons = append(beacons, pcap.BeaconCapture{
			Timestamp:      ap.LastSeen,
			BSSID:          ap.BSSID,
			SSID:           ap.SSID,
			FreqMHz:        uint16(max(0, ap.FreqMHz)),
			RSSI:           int8(max(-127, min(0, ap.RSSI))),
			BeaconInterval: ap.BeaconInterval,
			Capabilities:   ap.Capabilities,
			RawIEs:         ap.RawIEs,
		})
	}
	if filterNorm != "" && len(beacons) == 0 {
		return "", 0, fmt.Errorf("wifiengine: no AP matching BSSID %s", filterNorm)
	}
	written, err := pcap.WriteBeaconsPCAP(fullPath, beacons)
	if err != nil {
		return "", 0, err
	}
	return fullPath, written, nil
}

func sanitizePCAPFilename(name string) (string, error) {
	raw := strings.TrimSpace(name)
	if raw == "" {
		return "beacons_" + time.Now().UTC().Format("20060102_150405") + pcapExportExt, nil
	}
	if strings.Contains(raw, "..") || strings.ContainsAny(raw, `/\`) || strings.ContainsRune(raw, '\x00') {
		return "", fmt.Errorf("%w: %q", pcap.ErrInvalidPath, name)
	}
	var sb strings.Builder
	for _, r := range raw {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-' || r == '.' {
			sb.WriteRune(r)
		} else {
			sb.WriteByte('_')
		}
	}
	out := sb.String()
	if out == "" || out == "." || out == ".." {
		return "", fmt.Errorf("%w: %q", pcap.ErrInvalidPath, name)
	}
	if len(out) > 64 {
		out = out[:64]
	}
	if !strings.HasSuffix(strings.ToLower(out), pcapExportExt) {
		out += pcapExportExt
	}
	return out, nil
}

// ListAlerts returns up to limit newest forensic WIDS alerts from alerts.jsonl.
func (e *Engine) ListAlerts(limit int) []wifistore.AlertEvent {
	if e.deps.alerts == nil {
		return nil
	}
	return e.deps.alerts.List(limit)
}

// ListMotionEvents returns up to limit newest MotionTripwire events from motion_log.jsonl or memory.
func (e *Engine) ListMotionEvents(limit int) []wifistore.MotionEvent {
	if e.deps.motionLog != nil {
		return e.deps.motionLog.List(limit)
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	if limit > 0 && len(e.linkMotion.events) > limit {
		return slices.Clone(e.linkMotion.events[:limit])
	}
	return slices.Clone(e.linkMotion.events)
}
