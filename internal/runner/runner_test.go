package runner

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"wifi-studio/internal/config"
	"wifi-studio/internal/mcpserver"
)

func TestRunnerMCPOptInRefusalAndSuccess(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	cfgPath := filepath.Join(home, ".config", "wifi-studio", "config.json")

	// 1. Default config has mcp_enabled=false -> --mcp MUST refuse with ErrMCPDisabled.
	var out bytes.Buffer
	err := Run(context.Background(), Options{
		SimMode:    true,
		MCPMode:    true,
		ConfigPath: cfgPath,
		Stdin:      strings.NewReader(""),
		Stdout:     &out,
	})
	if !errors.Is(err, mcpserver.ErrMCPDisabled) {
		t.Fatalf("expected ErrMCPDisabled when mcp_enabled=false, got: %v", err)
	}
	if !strings.Contains(err.Error(), "Settings") {
		t.Fatalf("expected user-facing Settings opt-in guidance, got: %v", err)
	}

	// 2. Enabling mcp_enabled=true allows stdio initialize + tools/list (24 tools) + wifi_status.
	cfg := config.DefaultSettings()
	cfg.MCPEnabled = true
	if err := config.Save(cfgPath, cfg); err != nil {
		t.Fatalf("config.Save: %v", err)
	}

	reqs := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"wifi_status","arguments":{}}}`,
	}, "\n") + "\n"

	out.Reset()
	err = Run(context.Background(), Options{
		SimMode:    true,
		MCPMode:    true,
		ConfigPath: cfgPath,
		Stdin:      strings.NewReader(reqs),
		Stdout:     &out,
	})
	if err != nil {
		t.Fatalf("enabled --mcp run failed: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 3 {
		t.Fatalf("expected 3 JSON-RPC lines, got %d:\n%s", len(lines), out.String())
	}
	if !strings.Contains(lines[0], `"name":"wifi-studio"`) || !strings.Contains(lines[0], `"version":"0.1.1"`) {
		t.Fatalf("unexpected initialize output: %s", lines[0])
	}
	var listResp struct {
		Result struct {
			Tools []mcpserver.ToolSchema `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(lines[1]), &listResp); err != nil {
		t.Fatalf("decode tools/list: %v", err)
	}
	if len(listResp.Result.Tools) != 24 {
		t.Fatalf("expected 24 tools in runner --mcp mode, got %d", len(listResp.Result.Tools))
	}
	if !strings.Contains(lines[2], "WiFiAPNet-1D") {
		t.Fatalf("expected loaded ML model in wifi_status response: %s", lines[2])
	}
}

func TestRunnerProbeSimAndSceneOverride(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	cfgPath := filepath.Join(home, ".config", "wifi-studio", "config.json")

	var out bytes.Buffer
	err := Run(context.Background(), Options{
		SimMode:    true,
		SimScene:   "evil_twin",
		ProbeMode:  true,
		Iface:      "wlan1",
		ConfigPath: cfgPath,
		Stdout:     &out,
	})
	if err != nil {
		t.Fatalf("--probe --sim failed: %v", err)
	}

	var rep map[string]any
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("probe output invalid JSON: %v\n%s", err, out.String())
	}
	for _, k := range []string{"adapter", "link", "scan_ap_count", "sample_raw_ie_bytes", "models", "settings", "verdict"} {
		if _, ok := rep[k]; !ok {
			t.Fatalf("probe report missing key %q: %s", k, out.String())
		}
	}
	if cnt := int(rep["scan_ap_count"].(float64)); cnt == 0 {
		t.Fatalf("expected positive scan_ap_count, got 0")
	}
	if ieBytes := int(rep["sample_raw_ie_bytes"].(float64)); ieBytes == 0 {
		t.Fatalf("expected positive sample_raw_ie_bytes, got 0")
	}
	models, ok := rep["models"].([]any)
	if !ok || len(models) != 3 {
		t.Fatalf("expected 3 embedded .czml models in probe report, got %d: %s", len(models), out.String())
	}
	for _, item := range models {
		m, _ := item.(map[string]any)
		if sha, _ := m["sha256"].(string); len(sha) != 64 {
			t.Fatalf("expected 64-char SHA-256 digest on model %v", m)
		}
	}
	settings, _ := rep["settings"].(map[string]any)
	if settings["interface"] != "wlan1" {
		t.Fatalf("expected iface override wlan1 in settings, got %v", settings["interface"])
	}
	verdict, _ := rep["verdict"].(map[string]any)
	if verdict["level"] != "ALERT" {
		t.Fatalf("expected ALERT verdict for evil_twin scene, got %v", verdict)
	}
}

func TestRunnerMalformedConfigReturnsError(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	badCfg := filepath.Join(home, "bad_config.json")
	if err := os.WriteFile(badCfg, []byte("{not valid json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Run(context.Background(), Options{SimMode: true, ProbeMode: true, ConfigPath: badCfg}); err == nil {
		t.Fatal("expected error for malformed config.json")
	}
}
