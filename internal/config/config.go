package config

import (
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
)

const (
	// AppDirName is the canonical directory under $HOME/.config/ and $HOME/.
	AppDirName = "wifi-studio"
	// ConfigFileName is the JSON settings filename.
	ConfigFileName = "config.json"

	DefaultScanIntervalMs           = 2000
	MinScanIntervalMs               = 500
	MaxScanIntervalMs               = 15000
	DefaultMotionSensitivity        = float32(1.0)
	MinMotionSensitivity            = float32(0.5)
	MaxMotionSensitivity            = float32(2.0)
	DefaultInterface                = "wlan0"
)

// Settings persists user-controlled wifi-studio preferences at 0600 permissions.
// MCPEnabled MUST default to false (Default-Deny Opt-In Invariant).
type Settings struct {
	ExpertMode        bool    `json:"expert_mode"`
	ScanIntervalMs    int     `json:"scan_interval_ms"`
	GeigerAudio       bool    `json:"geiger_audio"`
	MotionAlertSound  bool    `json:"motion_alert_sound"`
	MotionSensitivity float32 `json:"motion_sensitivity"`
	ResearchAck       bool    `json:"research_ack"`
	MCPEnabled        bool    `json:"mcp_enabled"`
	Interface         string  `json:"interface"`
	HomeSSID          string  `json:"home_ssid"`
}

// DefaultSettings returns safe defaults with Simple Mode first and MCP disabled.
func DefaultSettings() Settings {
	return Settings{
		ExpertMode:        false,
		ScanIntervalMs:    DefaultScanIntervalMs,
		GeigerAudio:       false,
		MotionAlertSound:  false,
		MotionSensitivity: DefaultMotionSensitivity,
		ResearchAck:       false,
		MCPEnabled:        false,
		Interface:         DefaultInterface,
		HomeSSID:          "",
	}
}

// Sanitize clamps and normalizes all fields to valid domain bounds.
func (s *Settings) Sanitize() {
	s.ScanIntervalMs = max(MinScanIntervalMs, min(MaxScanIntervalMs, s.ScanIntervalMs))
	if math.IsNaN(float64(s.MotionSensitivity)) || math.IsInf(float64(s.MotionSensitivity), 0) {
		s.MotionSensitivity = DefaultMotionSensitivity
	} else {
		s.MotionSensitivity = max(MinMotionSensitivity, min(MaxMotionSensitivity, s.MotionSensitivity))
	}
	s.Interface = strings.TrimSpace(s.Interface)
	if s.Interface == "" {
		s.Interface = DefaultInterface
	}
	s.HomeSSID = strings.TrimSpace(s.HomeSSID)
}

func configSubPath(parts ...string) (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("config: resolve home dir: %w", err)
	}
	elems := make([]string, 0, len(parts)+3)
	elems = append(elems, home, ".config", AppDirName)
	elems = append(elems, parts...)
	return filepath.Join(elems...), nil
}

func dataSubPath(parts ...string) (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("config: resolve home dir: %w", err)
	}
	elems := make([]string, 0, len(parts)+2)
	elems = append(elems, home, AppDirName)
	elems = append(elems, parts...)
	return filepath.Join(elems...), nil
}

// DefaultPath returns $HOME/.config/wifi-studio/config.json.
func DefaultPath() (string, error) { return configSubPath(ConfigFileName) }

// ModelsOverrideDir returns $HOME/.config/wifi-studio/models for .czml hot-swap overrides.
func ModelsOverrideDir() (string, error) { return configSubPath("models") }

// KnownEnvPath returns $HOME/.config/wifi-studio/known_env.json.
func KnownEnvPath() (string, error) { return configSubPath("known_env.json") }

// CapturesDir returns $HOME/wifi-studio/captures for saved .wifijson dumps.
func CapturesDir() (string, error) { return dataSubPath("captures") }

// ExportsDir returns $HOME/wifi-studio/exports for Wireshark-native .pcap exports.
func ExportsDir() (string, error) { return dataSubPath("exports") }

// AlertsLogPath returns $HOME/wifi-studio/alerts.jsonl.
func AlertsLogPath() (string, error) { return dataSubPath("alerts.jsonl") }

// MotionLogPath returns $HOME/wifi-studio/motion_log.jsonl.
func MotionLogPath() (string, error) { return dataSubPath("motion_log.jsonl") }

// Load reads Settings from path, returning DefaultSettings when the file does not exist.
func Load(path string) (Settings, error) {
	def := DefaultSettings()
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return def, nil
		}
		return def, fmt.Errorf("config: read %s: %w", path, err)
	}
	s := def
	if err := json.Unmarshal(data, &s); err != nil {
		return def, fmt.Errorf("config: decode %s: %w", path, err)
	}
	s.Sanitize()
	return s, nil
}

// Save atomically persists Settings to path with 0700 directory and 0600 file permissions.
func Save(path string, s Settings) error {
	s.Sanitize()
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("config: mkdir %s: %w", dir, err)
	}
	data, err := json.Marshal(s, jsontext.WithIndent("  "))
	if err != nil {
		return fmt.Errorf("config: encode: %w", err)
	}
	data = append(data, '\n')
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return fmt.Errorf("config: write temp %s: %w", tmp, err)
	}
	if err := os.Chmod(tmp, 0o600); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("config: chmod temp %s: %w", tmp, err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("config: rename %s: %w", path, err)
	}
	return nil
}
