package config

import (
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDefaultSettings(t *testing.T) {
	s := DefaultSettings()
	if s.ExpertMode || s.GeigerAudio || s.MotionAlertSound || s.ResearchAck || s.MCPEnabled {
		t.Fatalf("expected all opt-in flags disabled by default, got %+v", s)
	}
	if s.ScanIntervalMs != DefaultScanIntervalMs {
		t.Fatalf("ScanIntervalMs = %d, want %d", s.ScanIntervalMs, DefaultScanIntervalMs)
	}
	if s.MotionSensitivity != DefaultMotionSensitivity {
		t.Fatalf("MotionSensitivity = %v, want %v", s.MotionSensitivity, DefaultMotionSensitivity)
	}
	if s.Interface != "wlan0" || s.HomeSSID != "" {
		t.Fatalf("unexpected interface/home_ssid: %+v", s)
	}
}

func TestSettingsSanitize(t *testing.T) {
	tests := []struct {
		name            string
		in              Settings
		wantInterval    int
		wantSensitivity float32
		wantIface       string
		wantHome        string
	}{
		{
			name:            "below lower bounds clamped",
			in:              Settings{ScanIntervalMs: 10, MotionSensitivity: -2.0, Interface: "   ", HomeSSID: " MyNet "},
			wantInterval:    MinScanIntervalMs,
			wantSensitivity: MinMotionSensitivity,
			wantIface:       "wlan0",
			wantHome:        "MyNet",
		},
		{
			name:            "above upper bounds clamped",
			in:              Settings{ScanIntervalMs: 999999, MotionSensitivity: 9.5, Interface: " wlan1 "},
			wantInterval:    MaxScanIntervalMs,
			wantSensitivity: MaxMotionSensitivity,
			wantIface:       "wlan1",
			wantHome:        "",
		},
		{
			name:            "NaN and Inf reset to default",
			in:              Settings{ScanIntervalMs: 1200, MotionSensitivity: float32(math.NaN()), Interface: "wlp2s0"},
			wantInterval:    1200,
			wantSensitivity: DefaultMotionSensitivity,
			wantIface:       "wlp2s0",
		},
		{
			name:            "positive Inf reset to default",
			in:              Settings{ScanIntervalMs: 2500, MotionSensitivity: float32(math.Inf(1)), Interface: "wlan0"},
			wantInterval:    2500,
			wantSensitivity: DefaultMotionSensitivity,
			wantIface:       "wlan0",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := tc.in
			s.Sanitize()
			if s.ScanIntervalMs != tc.wantInterval {
				t.Errorf("ScanIntervalMs = %d, want %d", s.ScanIntervalMs, tc.wantInterval)
			}
			if s.MotionSensitivity != tc.wantSensitivity {
				t.Errorf("MotionSensitivity = %v, want %v", s.MotionSensitivity, tc.wantSensitivity)
			}
			if s.Interface != tc.wantIface {
				t.Errorf("Interface = %q, want %q", s.Interface, tc.wantIface)
			}
			if s.HomeSSID != tc.wantHome {
				t.Errorf("HomeSSID = %q, want %q", s.HomeSSID, tc.wantHome)
			}
		})
	}
}

func TestSaveAndLoadRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sub", "config.json")

	// Missing file returns defaults with nil error.
	def, err := Load(path)
	if err != nil {
		t.Fatalf("Load missing file error: %v", err)
	}
	if def != DefaultSettings() {
		t.Fatalf("Load missing = %+v, want defaults", def)
	}

	want := Settings{
		ExpertMode:        true,
		ScanIntervalMs:    4000,
		GeigerAudio:       true,
		MotionAlertSound:  true,
		MotionSensitivity: 1.75,
		ResearchAck:       true,
		MCPEnabled:        true,
		Interface:         "wlan1",
		HomeSSID:          "LabNet",
	}
	if err := Save(path, want); err != nil {
		t.Fatalf("Save error: %v", err)
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("Stat saved config: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("file perm = %o, want 0600", perm)
	}
	dirInfo, err := os.Stat(filepath.Dir(path))
	if err != nil {
		t.Fatalf("Stat config dir: %v", err)
	}
	if perm := dirInfo.Mode().Perm(); perm != 0o700 {
		t.Errorf("dir perm = %o, want 0700", perm)
	}

	got, err := Load(path)
	if err != nil {
		t.Fatalf("Load saved error: %v", err)
	}
	if got != want {
		t.Fatalf("Load = %+v, want %+v", got, want)
	}
}

func TestLoadPartialAndMalformedJSON(t *testing.T) {
	dir := t.TempDir()

	// Partial JSON preserves defaults for omitted fields (especially MCPEnabled=false).
	partialPath := filepath.Join(dir, "partial.json")
	if err := os.WriteFile(partialPath, []byte(`{"expert_mode": true, "scan_interval_ms": 100}`), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := Load(partialPath)
	if err != nil {
		t.Fatalf("Load partial error: %v", err)
	}
	if !got.ExpertMode || got.MCPEnabled || got.ScanIntervalMs != MinScanIntervalMs || got.Interface != "wlan0" {
		t.Fatalf("unexpected partial load result: %+v", got)
	}

	// Corrupt JSON returns error and defaults.
	badPath := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(badPath, []byte(`{not valid json`), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err = Load(badPath)
	if err == nil {
		t.Fatal("expected decode error for corrupt JSON")
	}
	if got != DefaultSettings() {
		t.Fatalf("expected defaults on error, got %+v", got)
	}

	// Reading a directory returns read error.
	if _, err := Load(dir); err == nil {
		t.Fatal("expected error reading directory as config file")
	}
	// Saving under a regular file (impossible parent dir) returns mkdir error.
	blocker := filepath.Join(dir, "blocker")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Save(filepath.Join(blocker, "config.json"), DefaultSettings()); err == nil {
		t.Fatal("expected mkdir error when parent path is a regular file")
	}
}

func TestCanonicalPaths(t *testing.T) {
	fakeHome := t.TempDir()
	t.Setenv("HOME", fakeHome)

	cases := []struct {
		name   string
		fn     func() (string, error)
		suffix string
	}{
		{"DefaultPath", DefaultPath, filepath.Join(".config", "wifi-studio", "config.json")},
		{"ModelsOverrideDir", ModelsOverrideDir, filepath.Join(".config", "wifi-studio", "models")},
		{"KnownEnvPath", KnownEnvPath, filepath.Join(".config", "wifi-studio", "known_env.json")},
		{"CapturesDir", CapturesDir, filepath.Join("wifi-studio", "captures")},
		{"ExportsDir", ExportsDir, filepath.Join("wifi-studio", "exports")},
		{"AlertsLogPath", AlertsLogPath, filepath.Join("wifi-studio", "alerts.jsonl")},
		{"MotionLogPath", MotionLogPath, filepath.Join("wifi-studio", "motion_log.jsonl")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p, err := tc.fn()
			if err != nil {
				t.Fatalf("%s error: %v", tc.name, err)
			}
			want := filepath.Join(fakeHome, tc.suffix)
			if p != want || !strings.HasPrefix(p, fakeHome) {
				t.Errorf("%s = %q, want %q", tc.name, p, want)
			}
		})
	}
}
