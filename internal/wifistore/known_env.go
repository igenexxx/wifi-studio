package wifistore

import (
	"bytes"
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"net"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"wifi-studio/internal/wifidrv"
)

// TrustedAP records one baseline-trusted Access Point and its structural IE fingerprint.
type TrustedAP struct {
	BSSID            string `json:"bssid"`
	SSID             string `json:"ssid,omitempty"`
	Channel          int    `json:"channel,omitzero"`
	Security         string `json:"security,omitempty"`
	IEFingerprintHex string `json:"ie_fingerprint_hex,omitempty"`
	Vendor           string `json:"vendor,omitempty"`
	LearnedAt        string `json:"learned_at,omitempty"`
}

// TrustedHost records one baseline-trusted LAN neighbor host.
type TrustedHost struct {
	MAC       string `json:"mac"`
	IP        string `json:"ip,omitempty"`
	Hostname  string `json:"hostname,omitempty"`
	RoleTag   string `json:"role_tag,omitempty"`
	LearnedAt string `json:"learned_at,omitempty"`
}

// WoLHost persists one named Wake-on-LAN target device.
type WoLHost struct {
	Name        string `json:"name"`
	MAC         string `json:"mac"`
	BroadcastIP string `json:"broadcast_ip,omitempty"`
}

// KnownEnv is the full room/home Wi-Fi & LAN baseline stored in known_env.json.
type KnownEnv struct {
	TrustedAPs   []TrustedAP   `json:"trusted_aps"`
	TrustedHosts []TrustedHost `json:"trusted_hosts"`
	WoLHosts     []WoLHost     `json:"wol_hosts"`
	GatewayIP    string        `json:"gateway_ip,omitempty"`
	GatewayMAC   string        `json:"gateway_mac,omitempty"`
	UpdatedAt    string        `json:"updated_at,omitempty"`
}

// KnownEnvStore persists ~/.config/wifi-studio/known_env.json atomically with 0600 permissions.
type KnownEnvStore struct {
	mu   sync.RWMutex
	path string
	env  KnownEnv
}

// NewKnownEnvStore opens or initializes a KnownEnvStore backed by path (empty = in-memory).
func NewKnownEnvStore(path string) *KnownEnvStore {
	s := &KnownEnvStore{path: path}
	_ = s.Load()
	return s
}

// Load reads known_env.json from disk. Missing or empty files yield a clean empty baseline.
func (s *KnownEnvStore) Load() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.path == "" {
		return nil
	}
	raw, err := os.ReadFile(s.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			s.env = KnownEnv{}
			return nil
		}
		return fmt.Errorf("wifistore: read known_env %s: %w", s.path, err)
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		s.env = KnownEnv{}
		return nil
	}
	var loaded KnownEnv
	if err := json.Unmarshal(raw, &loaded); err != nil {
		s.env = KnownEnv{}
		return fmt.Errorf("wifistore: decode known_env %s: %w", s.path, err)
	}
	s.env = loaded
	return nil
}

// Learn merges discovered APs, LAN hosts, and gateway MAC baseline, saving atomically at 0600.
func (s *KnownEnvStore) Learn(aps []wifidrv.APRecord, hosts []wifidrv.LANHost, gwIP, gwMAC string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC().Format(time.RFC3339)

	for _, ap := range aps {
		bssid := wifidrv.NormalizeMAC(ap.BSSID)
		if bssid == "" {
			continue
		}
		rec := TrustedAP{
			BSSID:            bssid,
			SSID:             ap.SSID,
			Channel:          ap.Channel,
			Security:         ap.IE.SecurityLabel,
			IEFingerprintHex: ap.IE.FingerprintHex,
			Vendor:           ap.Vendor,
			LearnedAt:        now,
		}
		if idx := slices.IndexFunc(s.env.TrustedAPs, func(x TrustedAP) bool { return x.BSSID == bssid }); idx >= 0 {
			s.env.TrustedAPs[idx] = rec
		} else {
			s.env.TrustedAPs = append(s.env.TrustedAPs, rec)
		}
	}

	for _, h := range hosts {
		mac := wifidrv.NormalizeMAC(h.MAC)
		if mac == "" {
			continue
		}
		rec := TrustedHost{
			MAC:       mac,
			IP:        h.IP,
			Hostname:  h.Hostname,
			RoleTag:   h.RoleTag,
			LearnedAt: now,
		}
		if idx := slices.IndexFunc(s.env.TrustedHosts, func(x TrustedHost) bool { return x.MAC == mac }); idx >= 0 {
			s.env.TrustedHosts[idx] = rec
		} else {
			s.env.TrustedHosts = append(s.env.TrustedHosts, rec)
		}
	}

	if ip := strings.TrimSpace(gwIP); ip != "" {
		s.env.GatewayIP = ip
	}
	if mac := wifidrv.NormalizeMAC(gwMAC); mac != "" {
		s.env.GatewayMAC = mac
	}
	s.env.UpdatedAt = now
	return s.saveLocked()
}

// IsTrustedAP looks up bssid (case-insensitive) in the learned AP baseline.
func (s *KnownEnvStore) IsTrustedAP(bssid string) (TrustedAP, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	norm := wifidrv.NormalizeMAC(bssid)
	if norm == "" {
		return TrustedAP{}, false
	}
	idx := slices.IndexFunc(s.env.TrustedAPs, func(x TrustedAP) bool { return x.BSSID == norm })
	if idx < 0 {
		return TrustedAP{}, false
	}
	return s.env.TrustedAPs[idx], true
}

// IsTrustedHost reports whether mac (case-insensitive) exists in the learned LAN host baseline.
func (s *KnownEnvStore) IsTrustedHost(mac string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	norm := wifidrv.NormalizeMAC(mac)
	if norm == "" {
		return false
	}
	return slices.ContainsFunc(s.env.TrustedHosts, func(x TrustedHost) bool { return x.MAC == norm })
}

// AddWoLHost validates and upserts a Wake-on-LAN host entry, saving atomically at 0600.
func (s *KnownEnvStore) AddWoLHost(h WoLHost) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	h.Name = strings.TrimSpace(h.Name)
	h.MAC = wifidrv.NormalizeMAC(h.MAC)
	h.BroadcastIP = strings.TrimSpace(h.BroadcastIP)
	if h.Name == "" {
		return errors.New("wifistore: WoL host name is required")
	}
	hw, err := net.ParseMAC(h.MAC)
	if err != nil || len(hw) != 6 {
		return fmt.Errorf("wifistore: invalid WoL MAC %q", h.MAC)
	}
	if h.BroadcastIP == "" {
		h.BroadcastIP = "255.255.255.255"
	}
	if idx := slices.IndexFunc(s.env.WoLHosts, func(x WoLHost) bool { return x.MAC == h.MAC || strings.EqualFold(x.Name, h.Name) }); idx >= 0 {
		s.env.WoLHosts[idx] = h
	} else {
		s.env.WoLHosts = append(s.env.WoLHosts, h)
	}
	s.env.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	return s.saveLocked()
}

// Clear resets the entire baseline in memory and removes the backing file if present.
func (s *KnownEnvStore) Clear() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.env = KnownEnv{}
	if s.path == "" {
		return nil
	}
	if err := os.Remove(s.path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("wifistore: remove known_env %s: %w", s.path, err)
	}
	return nil
}

// Snapshot returns a defensive deep copy of the current KnownEnv baseline.
func (s *KnownEnvStore) Snapshot() KnownEnv {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return KnownEnv{
		TrustedAPs:   slices.Clone(s.env.TrustedAPs),
		TrustedHosts: slices.Clone(s.env.TrustedHosts),
		WoLHosts:     slices.Clone(s.env.WoLHosts),
		GatewayIP:    s.env.GatewayIP,
		GatewayMAC:   s.env.GatewayMAC,
		UpdatedAt:    s.env.UpdatedAt,
	}
}

func (s *KnownEnvStore) saveLocked() error {
	if s.path == "" {
		return nil
	}
	data, err := json.Marshal(s.env, jsontext.WithIndent("  "))
	if err != nil {
		return fmt.Errorf("wifistore: encode known_env: %w", err)
	}
	return atomicWriteFile(s.path, append(data, '\n'))
}
