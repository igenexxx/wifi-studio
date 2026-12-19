package wifistore

import (
	"cmp"
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"wifi-studio/internal/wifidrv"
)

const (
	// MaxLogEntries bounds JSONL alert and motion logs on flash storage.
	MaxLogEntries = 200
	captureExt    = ".wifijson"
)

// ErrInvalidName is returned when a capture filename fails path-sandbox validation.
var ErrInvalidName = errors.New("wifistore: invalid capture filename")

// CaptureRecord persists one Wi-Fi RF & LAN scan snapshot as .wifijson.
type CaptureRecord struct {
	Name      string              `json:"name"`
	CreatedAt string              `json:"created_at"`
	Scene     string              `json:"scene,omitempty"`
	Adapter   wifidrv.AdapterInfo `json:"adapter"`
	APs       []wifidrv.APRecord  `json:"aps,omitempty"`
	Hosts     []wifidrv.LANHost   `json:"hosts,omitempty"`
	Notes     string              `json:"notes,omitempty"`
}

// CaptureStore manages path-sandboxed .wifijson captures under ~/wifi-studio/captures/.
type CaptureStore struct {
	mu  sync.Mutex
	dir string
}

// NewCaptureStore constructs a path-sandboxed capture repository rooted at dir.
func NewCaptureStore(dir string) *CaptureStore {
	return &CaptureStore{dir: dir}
}

// Dir returns the sandboxed capture directory.
func (s *CaptureStore) Dir() string { return s.dir }

// Save atomically persists rec as <sanitized>.wifijson inside s.dir with 0600 permissions.
func (s *CaptureStore) Save(rec CaptureRecord) (CaptureRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	clean, err := sanitizeCaptureName(rec.Name)
	if err != nil {
		return CaptureRecord{}, err
	}
	if !strings.HasSuffix(clean, captureExt) {
		clean += captureExt
	}
	rec.Name = clean
	if rec.CreatedAt == "" {
		rec.CreatedAt = time.Now().UTC().Format(time.RFC3339)
	}
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return CaptureRecord{}, fmt.Errorf("wifistore: mkdir %s: %w", s.dir, err)
	}
	data, err := json.Marshal(rec, jsontext.WithIndent("  "))
	if err != nil {
		return CaptureRecord{}, fmt.Errorf("wifistore: encode capture: %w", err)
	}
	if err := atomicWriteFile(filepath.Join(s.dir, clean), append(data, '\n')); err != nil {
		return CaptureRecord{}, err
	}
	return rec, nil
}

// Load reads one sandboxed .wifijson capture by filename.
func (s *CaptureStore) Load(name string) (CaptureRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	clean, err := sanitizeCaptureName(name)
	if err != nil {
		return CaptureRecord{}, err
	}
	if !strings.HasSuffix(clean, captureExt) {
		clean += captureExt
	}
	raw, err := os.ReadFile(filepath.Join(s.dir, clean))
	if err != nil {
		return CaptureRecord{}, fmt.Errorf("wifistore: read capture %s: %w", clean, err)
	}
	var rec CaptureRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return CaptureRecord{}, fmt.Errorf("wifistore: decode capture %s: %w", clean, err)
	}
	rec.Name = clean
	return rec, nil
}

// List returns all valid .wifijson captures sorted newest-first.
func (s *CaptureStore) List() ([]CaptureRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	out := make([]CaptureRecord, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), captureExt) {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(s.dir, e.Name()))
		if err != nil {
			continue
		}
		var rec CaptureRecord
		if err := json.Unmarshal(raw, &rec); err != nil {
			continue
		}
		rec.Name = e.Name()
		out = append(out, rec)
	}
	slices.SortFunc(out, func(a, b CaptureRecord) int {
		if c := cmp.Compare(b.CreatedAt, a.CreatedAt); c != 0 {
			return c
		}
		return cmp.Compare(a.Name, b.Name)
	})
	return out, nil
}

// Delete removes one .wifijson file strictly within s.dir (path-sandboxed).
func (s *CaptureStore) Delete(name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	clean, err := sanitizeCaptureName(name)
	if err != nil {
		return err
	}
	if !strings.HasSuffix(clean, captureExt) {
		clean += captureExt
	}
	return os.Remove(filepath.Join(s.dir, clean))
}

func sanitizeCaptureName(name string) (string, error) {
	n := strings.TrimSpace(name)
	if n == "" || strings.Contains(n, "..") || strings.ContainsAny(n, `/\`) || strings.ContainsRune(n, '\x00') {
		return "", fmt.Errorf("%w: %q", ErrInvalidName, name)
	}
	var sb strings.Builder
	for _, r := range n {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-' || r == '.' {
			sb.WriteRune(r)
		} else {
			sb.WriteByte('_')
		}
	}
	out := sb.String()
	if out == "" || out == "." || out == ".." {
		return "", ErrInvalidName
	}
	if len(out) > 64 {
		out = out[:64]
	}
	return out, nil
}

func atomicWriteFile(dst string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return fmt.Errorf("wifistore: mkdir %s: %w", filepath.Dir(dst), err)
	}
	tmp := dst + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return fmt.Errorf("wifistore: write temp %s: %w", tmp, err)
	}
	if err := os.Chmod(tmp, 0o600); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("wifistore: chmod temp %s: %w", tmp, err)
	}
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("wifistore: rename %s: %w", dst, err)
	}
	return nil
}

// AlertEvent is one forensic entry persisted to ~/wifi-studio/alerts.jsonl.
type AlertEvent struct {
	Timestamp string `json:"timestamp"`
	Kind      string `json:"kind"` // "EVIL_TWIN", "ARP_SPOOF", "SPY_CAM", "WPS_OPEN"
	BSSID     string `json:"bssid,omitempty"`
	SSID      string `json:"ssid,omitempty"`
	Severity  string `json:"severity,omitempty"`
	Detail    string `json:"detail"`
	RSSI      int    `json:"rssi,omitzero"`
}

// MotionEvent is one Wi-Fi Motion Tripwire event persisted to ~/wifi-studio/motion_log.jsonl.
type MotionEvent struct {
	Timestamp   string  `json:"timestamp"`
	Kind        string  `json:"kind"` // "HUMAN_WALK", "DOOR_STEP", "RF_INTERFERENCE"
	Confidence  float32 `json:"confidence"`
	Variance    float32 `json:"variance,omitzero"`
	PeakDeltaDB float32 `json:"peak_delta_db,omitzero"`
	Detail      string  `json:"detail,omitempty"`
}

// JSONLLogStore persists bounded newest-first JSONL forensic logs atomically at 0600.
type JSONLLogStore[T any] struct {
	mu   sync.Mutex
	path string
	capN int
}

// NewJSONLLogStore creates a bounded JSONL store capped at capN entries.
func NewJSONLLogStore[T any](path string, capN int) *JSONLLogStore[T] {
	if capN <= 0 {
		capN = MaxLogEntries
	}
	return &JSONLLogStore[T]{path: path, capN: capN}
}

// NewAlertLogStore creates a bounded JSONL store for ~/wifi-studio/alerts.jsonl.
func NewAlertLogStore(path string, capN int) *JSONLLogStore[AlertEvent] {
	return NewJSONLLogStore[AlertEvent](path, capN)
}

// NewMotionLogStore creates a bounded JSONL store for ~/wifi-studio/motion_log.jsonl.
func NewMotionLogStore(path string, capN int) *JSONLLogStore[MotionEvent] {
	return NewJSONLLogStore[MotionEvent](path, capN)
}

// Append prepends item to the log and trims it to capN newest entries.
func (l *JSONLLogStore[T]) Append(item T) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.path == "" {
		return nil
	}
	list := l.readLocked()
	list = append([]T{item}, list...)
	if len(list) > l.capN {
		list = list[:l.capN]
	}
	return l.writeLocked(list)
}

// List returns up to limit newest entries (all entries if limit <= 0).
func (l *JSONLLogStore[T]) List(limit int) []T {
	l.mu.Lock()
	defer l.mu.Unlock()
	list := l.readLocked()
	if limit > 0 && len(list) > limit {
		list = list[:limit]
	}
	return list
}

// Clear removes the backing JSONL file if present.
func (l *JSONLLogStore[T]) Clear() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.path == "" {
		return nil
	}
	if err := os.Remove(l.path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func (l *JSONLLogStore[T]) readLocked() []T {
	raw, err := os.ReadFile(l.path)
	if err != nil {
		return nil
	}
	var out []T
	for line := range strings.SplitSeq(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var item T
		if json.Unmarshal([]byte(line), &item) == nil {
			out = append(out, item)
		}
	}
	return out
}

func (l *JSONLLogStore[T]) writeLocked(list []T) error {
	var sb strings.Builder
	for _, item := range list {
		b, err := json.Marshal(item)
		if err != nil {
			continue
		}
		sb.Write(b)
		sb.WriteByte('\n')
	}
	return atomicWriteFile(l.path, []byte(sb.String()))
}
