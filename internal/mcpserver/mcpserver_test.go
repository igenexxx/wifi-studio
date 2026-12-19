package mcpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"wifi-studio/internal/config"
	"wifi-studio/internal/wifidrv"
	"wifi-studio/internal/wifiengine"
	"wifi-studio/internal/wifiml"
	"wifi-studio/internal/wifistore"
)

func newTestServer(t *testing.T, scene wifidrv.SimScene, withML bool) (*Server, *wifiengine.Engine, string, context.Context) {
	t.Helper()
	dir := t.TempDir()
	var suite *wifiml.Suite
	if withML {
		var err error
		suite, err = wifiml.LoadSuite("")
		if err != nil {
			t.Fatalf("LoadSuite: %v", err)
		}
	}
	tr := wifidrv.NewSimTransport(scene)
	caps := wifistore.NewCaptureStore(filepath.Join(dir, "captures"))
	known := wifistore.NewKnownEnvStore(filepath.Join(dir, "known_env.json"))
	alerts := wifistore.NewAlertLogStore(filepath.Join(dir, "alerts.jsonl"), 100)
	motion := wifistore.NewMotionLogStore(filepath.Join(dir, "motion_log.jsonl"), 100)
	exportsDir := filepath.Join(dir, "exports")
	cfg := config.DefaultSettings()
	cfg.ScanIntervalMs = 500
	eng := wifiengine.NewEngine(tr, suite, caps, known, alerts, motion, exportsDir, cfg)

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	if _, err := eng.ScanNow(ctx, false); err != nil {
		t.Fatalf("initial ScanNow: %v", err)
	}
	if _, err := eng.RefreshLAN(ctx); err != nil {
		t.Fatalf("initial RefreshLAN: %v", err)
	}
	return NewServer(eng, exportsDir), eng, dir, ctx
}

type toolCallEnvelope struct {
	Result struct {
		IsError bool `json:"isError"`
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
	} `json:"result"`
	Error *rpcError `json:"error"`
}

func callTool(t *testing.T, srv *Server, ctx context.Context, name, argsJSON string) (map[string]any, bool, string) {
	t.Helper()
	nameJSON, _ := json.Marshal(name)
	req := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":` + string(nameJSON) + `,"arguments":` + argsJSON + `}}` + "\n"
	var out bytes.Buffer
	if err := srv.ServeStdio(ctx, strings.NewReader(req), &out); err != nil {
		t.Fatalf("ServeStdio(%s): %v", name, err)
	}
	var env toolCallEnvelope
	if err := json.Unmarshal(bytes.TrimSpace(out.Bytes()), &env); err != nil {
		t.Fatalf("unmarshal rpc response for %s: %v\nraw: %s", name, err, out.String())
	}
	if env.Error != nil {
		return nil, true, env.Error.Message
	}
	text := ""
	if len(env.Result.Content) > 0 {
		text = env.Result.Content[0].Text
	}
	if env.Result.IsError {
		return nil, true, text
	}
	var payload map[string]any
	if err := json.Unmarshal([]byte(text), &payload); err != nil {
		t.Fatalf("unmarshal tool payload for %s: %v\ntext: %s", name, err, text)
	}
	return payload, false, text
}

func TestCheckOptInAndProtocolBasics(t *testing.T) {
	if err := CheckOptIn(false); !errors.Is(err, ErrMCPDisabled) {
		t.Fatalf("CheckOptIn(false) = %v, want ErrMCPDisabled", err)
	}
	if err := CheckOptIn(true); err != nil {
		t.Fatalf("CheckOptIn(true) = %v, want nil", err)
	}

	srv, _, _, ctx := newTestServer(t, wifidrv.SceneOfficeMix, true)
	reqs := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize"}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/list"}`,
		`{malformed json`,
		`{"jsonrpc":"2.0","id":4,"method":"unknown/method"}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":"bad"}`,
		`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"wifi_nonexistent","arguments":{}}}`,
	}, "\n") + "\n"

	var out bytes.Buffer
	if err := srv.ServeStdio(ctx, strings.NewReader(reqs), &out); err != nil {
		t.Fatalf("ServeStdio: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	// 8 requests minus 1 notification = 7 responses.
	if len(lines) != 7 {
		t.Fatalf("expected 7 responses, got %d:\n%s", len(lines), out.String())
	}
	if !strings.Contains(lines[0], `"name":"wifi-studio"`) || !strings.Contains(lines[0], `"version":"0.1.1"`) {
		t.Fatalf("unexpected initialize response: %s", lines[0])
	}
	if !strings.Contains(lines[1], `"result":{}`) {
		t.Fatalf("unexpected ping response: %s", lines[1])
	}

	var listResp struct {
		Result struct {
			Tools []ToolSchema `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(lines[2]), &listResp); err != nil {
		t.Fatalf("decode tools/list: %v", err)
	}
	wantTools := []string{
		"wifi_status", "wifi_scan_snapshot", "wifi_ap_inspect", "wifi_ap_actions", "wifi_channel_audit", "wifi_foxhunt_sample",
		"wifi_security_audit", "wifi_wids_status", "wifi_threat_scan", "wifi_ap_classify", "wifi_motion_assess",
		"wifi_link_health", "wifi_crowd_pulse", "wifi_hidden_camera_sweep", "wifi_heatmap_sample", "wifi_env_learn",
		"wifi_lan_passive", "wifi_lan_scan", "wifi_wol_send", "wifi_net_probe", "wifi_captive_check",
		"wifi_export_pcap", "wifi_captures_list", "wifi_captures_delete",
	}
	if len(listResp.Result.Tools) != 24 {
		t.Fatalf("expected exact count 24 tools, got %d", len(listResp.Result.Tools))
	}
	if len(srv.handlers) != 24 {
		t.Fatalf("handler count = %d, want 24", len(srv.handlers))
	}
	seen := make(map[string]bool, 24)
	for _, ts := range listResp.Result.Tools {
		if seen[ts.Name] {
			t.Fatalf("duplicate tool schema %q", ts.Name)
		}
		seen[ts.Name] = true
		if _, ok := srv.handlers[ts.Name]; !ok {
			t.Fatalf("schema tool %q has no registered handler", ts.Name)
		}
	}
	for _, name := range wantTools {
		if !seen[name] {
			t.Fatalf("missing required tool %q in tools/list", name)
		}
	}

	// Verify JSON-RPC error codes for parse error, unknown method, invalid params, unknown tool.
	for _, tc := range []struct {
		idx  int
		want string
	}{
		{3, `"-32700"`},
		{4, `-32601`},
		{5, `-32602`},
		{6, `-32601`},
	} {
		if !strings.Contains(lines[tc.idx], strings.Trim(tc.want, `"`)) {
			t.Errorf("line[%d] expected %s, got: %s", tc.idx, tc.want, lines[tc.idx])
		}
	}

	// Nil engine safety and cancelled context safety.
	nilSrv := NewServer(nil, "")
	if _, isErr, _ := callTool(t, nilSrv, ctx, "wifi_status", `{}`); !isErr {
		t.Fatal("expected error for nil engine")
	}
	cancelCtx, cancel := context.WithCancel(context.Background())
	cancel()
	var cancelOut bytes.Buffer
	if err := srv.ServeStdio(cancelCtx, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`+"\n"), &cancelOut); err != nil {
		t.Fatalf("cancelled ServeStdio returned err: %v", err)
	}
}

func TestSafetyGatesConfirmNetConfirmAndPathSandbox(t *testing.T) {
	srv, eng, _, ctx := newTestServer(t, wifidrv.SceneHotelSpyCam, true)
	if _, err := eng.SaveCapture("safe_cap", "test"); err != nil {
		t.Fatalf("SaveCapture: %v", err)
	}

	// 1. Every confirm_net gated tool MUST refuse without confirm_net=true.
	netGateCases := []struct {
		name string
		tool string
		args string
	}{
		{"lan_scan_missing_gate", "wifi_lan_scan", `{"ip":"172.16.0.42"}`},
		{"lan_scan_false_gate", "wifi_lan_scan", `{"ip":"172.16.0.42","confirm_net":false}`},
		{"wol_missing_gate", "wifi_wol_send", `{"mac":"AA:BB:CC:DD:EE:FF"}`},
		{"wol_false_gate", "wifi_wol_send", `{"mac":"AA:BB:CC:DD:EE:FF","confirm_net":false}`},
		{"net_probe_missing_gate", "wifi_net_probe", `{"target":"example.com","mode":"dns"}`},
		{"net_probe_false_gate", "wifi_net_probe", `{"target":"example.com","mode":"ping","confirm_net":false}`},
		{"captive_missing_gate", "wifi_captive_check", `{}`},
		{"captive_false_gate", "wifi_captive_check", `{"confirm_net":false}`},
		{"spycam_lan_missing_gate", "wifi_hidden_camera_sweep", `{"include_lan":true}`},
		{"spycam_lan_false_gate", "wifi_hidden_camera_sweep", `{"include_lan":true,"confirm_net":false}`},
	}
	for _, tc := range netGateCases {
		t.Run(tc.name, func(t *testing.T) {
			_, isErr, raw := callTool(t, srv, ctx, tc.tool, tc.args)
			if !isErr || !strings.Contains(raw, "confirm_net=true") {
				t.Fatalf("%s MUST refuse with confirm_net=true error; isErr=%v raw=%s", tc.name, isErr, raw)
			}
		})
	}

	// 2. Every destructive confirm gated tool MUST refuse without confirm=true and reject path traversal.
	destructiveCases := []struct {
		name string
		tool string
		args string
	}{
		{"delete_missing_confirm", "wifi_captures_delete", `{"name":"safe_cap.wifijson"}`},
		{"delete_false_confirm", "wifi_captures_delete", `{"name":"safe_cap.wifijson","confirm":false}`},
		{"delete_traversal_dotdot", "wifi_captures_delete", `{"name":"../evil","confirm":true}`},
		{"delete_traversal_pcap", "wifi_captures_delete", `{"name":"../evil.pcap","confirm":true}`},
		{"delete_traversal_slash", "wifi_captures_delete", `{"name":"sub/evil.wifijson","confirm":true}`},
		{"delete_traversal_backslash", "wifi_captures_delete", `{"name":"sub\\evil.wifijson","confirm":true}`},
		{"delete_empty_name", "wifi_captures_delete", `{"name":"   ","confirm":true}`},
		{"export_pcap_traversal", "wifi_export_pcap", `{"name":"../escape.pcap"}`},
		{"env_clear_missing_confirm", "wifi_env_learn", `{"action":"clear"}`},
		{"env_clear_false_confirm", "wifi_env_learn", `{"action":"clear","confirm":false}`},
		{"heatmap_clear_missing_confirm", "wifi_heatmap_sample", `{"action":"clear"}`},
		{"heatmap_clear_false_confirm", "wifi_heatmap_sample", `{"action":"clear","confirm":false}`},
	}
	for _, tc := range destructiveCases {
		t.Run(tc.name, func(t *testing.T) {
			_, isErr, raw := callTool(t, srv, ctx, tc.tool, tc.args)
			if !isErr {
				t.Fatalf("%s MUST error, got: %s", tc.name, raw)
			}
		})
	}
}

func TestAll24ToolsHappyPathsAndAdversarialEdges(t *testing.T) {
	srv, eng, dir, ctx := newTestServer(t, wifidrv.SceneOfficeMix, true)
	snap := eng.Snapshot()
	if len(snap.APs) == 0 {
		t.Fatal("expected SIM APs")
	}
	targetBSSID := snap.APs[0].BSSID

	// 1. wifi_status
	t.Run("wifi_status", func(t *testing.T) {
		res, isErr, raw := callTool(t, srv, ctx, "wifi_status", `{}`)
		if isErr {
			t.Fatalf("wifi_status failed: %s", raw)
		}
		models, ok := res["models"].([]any)
		if !ok || len(models) != 3 {
			t.Fatalf("expected 3 embedded .czml models, got %d: %s", len(models), raw)
		}
		for _, item := range models {
			m, _ := item.(map[string]any)
			if sha, _ := m["sha256"].(string); len(sha) != 64 {
				t.Fatalf("expected 64-char sha256 on model %v", m)
			}
		}
		for _, k := range []string{"adapter", "link", "settings", "verdict", "sim_mode", "sim_scene"} {
			if _, ok := res[k]; !ok {
				t.Fatalf("missing key %q in wifi_status: %s", k, raw)
			}
		}
	})

	// 2. wifi_scan_snapshot (filters + sorts + active + negative)
	t.Run("wifi_scan_snapshot", func(t *testing.T) {
		for _, args := range []string{
			`{}`,
			`{"active":true,"filter":"all","sort":"rssi"}`,
			`{"filter":"open","sort":"channel"}`,
			`{"filter":"wps","sort":"grade"}`,
			`{"filter":"new"}`,
			`{"filter":"threat"}`,
			`{"filter":"near"}`,
		} {
			res, isErr, raw := callTool(t, srv, ctx, "wifi_scan_snapshot", args)
			if isErr {
				t.Fatalf("wifi_scan_snapshot(%s) failed: %s", args, raw)
			}
			if _, ok := res["channels"]; !ok {
				t.Fatalf("missing channels in %s", raw)
			}
		}
		for _, bad := range []string{`{"filter":"bogus"}`, `{"sort":"bogus"}`, `{"active":"nope"}`} {
			if _, isErr, raw := callTool(t, srv, ctx, "wifi_scan_snapshot", bad); !isErr {
				t.Fatalf("expected error for %s, got: %s", bad, raw)
			}
		}
	})

	// 3. wifi_ap_inspect & 4. wifi_ap_actions
	t.Run("wifi_ap_inspect_and_actions", func(t *testing.T) {
		res, isErr, raw := callTool(t, srv, ctx, "wifi_ap_inspect", `{"bssid":"`+strings.ToLower(targetBSSID)+`"}`)
		if isErr {
			t.Fatalf("wifi_ap_inspect failed: %s", raw)
		}
		for _, k := range []string{"ie", "raw_ie_tags", "ie_fingerprint_hex", "rsn_pmf_wps", "bss_load", "ap_class", "threat"} {
			if _, ok := res[k]; !ok {
				t.Fatalf("missing key %q in wifi_ap_inspect: %s", k, raw)
			}
		}

		acts, isErr, raw := callTool(t, srv, ctx, "wifi_ap_actions", `{"bssid":"`+targetBSSID+`"}`)
		if isErr {
			t.Fatalf("wifi_ap_actions failed: %s", raw)
		}
		list, ok := acts["actions"].([]any)
		if !ok || len(list) < 5 {
			t.Fatalf("expected >=5 actions, got: %s", raw)
		}

		for _, tool := range []string{"wifi_ap_inspect", "wifi_ap_actions"} {
			for _, bad := range []string{`{}`, `{"bssid":"FF:FF:FF:FF:FF:FF"}`} {
				if _, isErr, _ := callTool(t, srv, ctx, tool, bad); !isErr {
					t.Errorf("%s(%s) expected error", tool, bad)
				}
			}
		}
	})

	// 5. wifi_channel_audit
	t.Run("wifi_channel_audit", func(t *testing.T) {
		res, isErr, raw := callTool(t, srv, ctx, "wifi_channel_audit", `{}`)
		if isErr {
			t.Fatalf("wifi_channel_audit failed: %s", raw)
		}
		bestCh := int(res["best_channel"].(float64))
		if !slices.Contains([]int{1, 6, 11}, bestCh) {
			t.Fatalf("best_channel=%d, want 1|6|11 (%s)", bestCh, raw)
		}
		chs, ok := res["channels"].([]any)
		if !ok || len(chs) != 13 {
			t.Fatalf("expected 13 channels, got %d", len(chs))
		}
	})

	// 6. wifi_foxhunt_sample
	t.Run("wifi_foxhunt_sample", func(t *testing.T) {
		// Inactive sample without BSSID succeeds cleanly.
		res0, isErr, raw := callTool(t, srv, ctx, "wifi_foxhunt_sample", `{}`)
		if isErr || res0["active"].(bool) {
			t.Fatalf("expected inactive foxhunt initially, isErr=%v raw=%s", isErr, raw)
		}
		// Start & update twice on targetBSSID.
		res1, isErr, raw := callTool(t, srv, ctx, "wifi_foxhunt_sample", `{"bssid":"`+targetBSSID+`"}`)
		if isErr || !res1["active"].(bool) {
			t.Fatalf("foxhunt start failed: %s", raw)
		}
		res2, isErr, raw := callTool(t, srv, ctx, "wifi_foxhunt_sample", `{"bssid":"`+targetBSSID+`"}`)
		if isErr {
			t.Fatalf("foxhunt continue failed: %s", raw)
		}
		// Sample without BSSID while active updates existing target.
		res3, isErr, raw := callTool(t, srv, ctx, "wifi_foxhunt_sample", `{}`)
		if isErr {
			t.Fatalf("foxhunt poll failed: %s", raw)
		}
		kalman, _ := res3["kalman"].(map[string]any)
		if samples := int(kalman["samples"].(float64)); samples < 3 {
			t.Fatalf("expected >=3 kalman samples across repeated calls, got %d (%s / %s)", samples, raw, res2)
		}
		if _, isErr, _ := callTool(t, srv, ctx, "wifi_foxhunt_sample", `{"bssid":"FF:FF:FF:FF:FF:FF"}`); !isErr {
			t.Fatal("expected error for unknown foxhunt BSSID")
		}
	})

	// 7. wifi_security_audit, 8. wifi_wids_status, 9. wifi_threat_scan, 10. wifi_ap_classify
	t.Run("security_wids_threat_classify", func(t *testing.T) {
		// Switch to Evil Twin scene to exercise remediation + WIDS alerts + threat Z-scores.
		eng.SetSimScene(wifidrv.SceneEvilTwinAttack)
		rogueBSSID := "DE:AD:BE:EF:66:01"

		sec, isErr, raw := callTool(t, srv, ctx, "wifi_security_audit", `{"bssid":"`+rogueBSSID+`"}`)
		if isErr {
			t.Fatalf("wifi_security_audit failed: %s", raw)
		}
		if sec["grade"] != "F" || !sec["evil_twin_suspect"].(bool) {
			t.Fatalf("expected Grade F evil twin for rogue AP: %s", raw)
		}
		if rem, ok := sec["remediation"].([]any); !ok || len(rem) == 0 {
			t.Fatalf("expected non-empty remediation: %s", raw)
		}
		// Also audit a strong WPA3 AP (Grade A) to cover clean remediation branch.
		wpa3, isErr, raw := callTool(t, srv, ctx, "wifi_security_audit", `{"bssid":"50:FF:20:44:55:01"}`)
		if isErr || wpa3["grade"] != "A" {
			t.Fatalf("expected Grade A for WPA3 AP, got: %s", raw)
		}

		wids, isErr, raw := callTool(t, srv, ctx, "wifi_wids_status", `{"limit":10}`)
		if isErr || wids["status"] != wifiengine.WIDSStatusAlert {
			t.Fatalf("expected WIDS ALERT, got: %s", raw)
		}

		// Default min_z (3.2) and low custom threshold.
		thDef, isErr, raw := callTool(t, srv, ctx, "wifi_threat_scan", `{}`)
		if isErr {
			t.Fatalf("wifi_threat_scan default failed: %s", raw)
		}
		if math.Abs(thDef["min_z"].(float64)-float64(wifiml.ThreatAnomalyZThreshold)) > 1e-4 {
			t.Fatalf("unexpected default min_z: %s", raw)
		}
		thLow, isErr, raw := callTool(t, srv, ctx, "wifi_threat_scan", `{"min_z":0.001}`)
		if isErr {
			t.Fatalf("wifi_threat_scan low failed: %s", raw)
		}
		tot := int(thLow["total_scanned"].(float64))
		if int(thLow["suspect_count"].(float64))+int(thLow["benign_count"].(float64)) != tot {
			t.Fatalf("suspect+benign != total_scanned: %s", raw)
		}

		// wifi_ap_classify: verify archetype, top3, and 16D L2-normalized SupCon embedding.
		cls, isErr, raw := callTool(t, srv, ctx, "wifi_ap_classify", `{"bssid":"74:83:C2:10:20:01"}`)
		if isErr {
			t.Fatalf("wifi_ap_classify failed: %s", raw)
		}
		top3, ok := cls["top3"].([]any)
		if !ok || len(top3) != 3 {
			t.Fatalf("expected 3 top3 probabilities, got: %s", raw)
		}
		emb, ok := cls["embedding"].([]any)
		if !ok || len(emb) != wifiml.APEmbedDim {
			t.Fatalf("expected 16D embedding, got %d: %s", len(emb), raw)
		}
		var normSq float64
		for _, v := range emb {
			f := v.(float64)
			normSq += f * f
		}
		if norm := math.Sqrt(normSq); norm < 0.9 || norm > 1.1 {
			t.Fatalf("expected L2-normalized 16D embedding (norm ~1.0), got %.4f", norm)
		}

		if _, isErr, _ := callTool(t, srv, ctx, "wifi_ap_classify", `{"bssid":"FF:FF:FF:FF:FF:FF"}`); !isErr {
			t.Fatal("expected error for unknown classify BSSID")
		}
		if _, isErr, _ := callTool(t, srv, ctx, "wifi_security_audit", `{"bssid":""}`); !isErr {
			t.Fatal("expected error for empty audit BSSID")
		}
	})

	// 11. wifi_motion_assess
	t.Run("wifi_motion_assess", func(t *testing.T) {
		for _, act := range []string{"status", "arm", "calibrate", "disarm"} {
			res, isErr, raw := callTool(t, srv, ctx, "wifi_motion_assess", `{"action":"`+act+`"}`)
			if isErr {
				t.Fatalf("wifi_motion_assess(%s) failed: %s", act, raw)
			}
			if res["action"] != act {
				t.Fatalf("action=%v want %s", res["action"], act)
			}
			if act == "arm" && !res["armed"].(bool) {
				t.Fatalf("expected armed=true: %s", raw)
			}
			if act == "disarm" && res["armed"].(bool) {
				t.Fatalf("expected armed=false: %s", raw)
			}
		}
		if _, isErr, _ := callTool(t, srv, ctx, "wifi_motion_assess", `{"action":"invalid"}`); !isErr {
			t.Fatal("expected error for invalid motion action")
		}
	})

	// 12. wifi_link_health, 13. wifi_crowd_pulse, 14. wifi_hidden_camera_sweep
	t.Run("edc_link_crowd_spycam", func(t *testing.T) {
		eng.SetSimScene(wifidrv.SceneHotelSpyCam)

		lh, isErr, raw := callTool(t, srv, ctx, "wifi_link_health", `{}`)
		if isErr {
			t.Fatalf("wifi_link_health failed: %s", raw)
		}
		for _, k := range []string{"adapter", "link", "public_safety", "verdict"} {
			if _, ok := lh[k]; !ok {
				t.Fatalf("missing key %q in wifi_link_health: %s", k, raw)
			}
		}

		cp, isErr, raw := callTool(t, srv, ctx, "wifi_crowd_pulse", `{}`)
		if isErr {
			t.Fatalf("wifi_crowd_pulse failed: %s", raw)
		}
		if !slices.Contains([]string{"QUIET", "MODERATE", "BUSY", "PACKED"}, cp["level"].(string)) {
			t.Fatalf("unexpected crowd level: %s", raw)
		}

		// Passive sweep works WITHOUT confirm_net.
		swPass, isErr, raw := callTool(t, srv, ctx, "wifi_hidden_camera_sweep", `{"include_lan":false}`)
		if isErr || swPass["safe"].(bool) {
			t.Fatalf("expected passive camera suspects in hotel_spycam, isErr=%v raw=%s", isErr, raw)
		}
		// Active LAN sweep with confirm_net=true discovers LAN_RTSP candidates.
		swLAN, isErr, raw := callTool(t, srv, ctx, "wifi_hidden_camera_sweep", `{"include_lan":true,"confirm_net":true}`)
		if isErr || !swLAN["include_lan"].(bool) || int(swLAN["scanned_hosts"].(float64)) == 0 || !strings.Contains(raw, "LAN_RTSP") {
			t.Fatalf("expected LAN_RTSP candidate in active camera sweep, isErr=%v raw=%s", isErr, raw)
		}
	})

	// 15. wifi_heatmap_sample & 16. wifi_env_learn
	t.Run("heatmap_and_env_learn", func(t *testing.T) {
		if _, isErr, raw := callTool(t, srv, ctx, "wifi_heatmap_sample", `{"action":"record","room":"Office"}`); isErr {
			t.Fatalf("heatmap record room failed: %s", raw)
		}
		if _, isErr, raw := callTool(t, srv, ctx, "wifi_heatmap_sample", `{"action":"record","x":2,"y":3}`); isErr {
			t.Fatalf("heatmap record grid failed: %s", raw)
		}
		st, isErr, raw := callTool(t, srv, ctx, "wifi_heatmap_sample", `{"action":"status"}`)
		if isErr {
			t.Fatalf("heatmap status failed: %s", raw)
		}
		survey, _ := st["survey"].(map[string]any)
		if rooms, _ := survey["rooms"].([]any); len(rooms) != 2 {
			t.Fatalf("expected 2 recorded rooms, got: %s", raw)
		}
		clr, isErr, raw := callTool(t, srv, ctx, "wifi_heatmap_sample", `{"action":"clear","confirm":true}`)
		if isErr || !clr["cleared"].(bool) {
			t.Fatalf("heatmap clear failed: %s", raw)
		}
		if _, isErr, _ := callTool(t, srv, ctx, "wifi_heatmap_sample", `{"action":"bogus"}`); !isErr {
			t.Fatal("expected error for invalid heatmap action")
		}

		// KnownEnv lifecycle: status -> learn -> status -> clear.
		lrn, isErr, raw := callTool(t, srv, ctx, "wifi_env_learn", `{"action":"learn"}`)
		if isErr || int(lrn["trusted_ap_count"].(float64)) == 0 {
			t.Fatalf("wifi_env_learn learn failed: %s", raw)
		}
		if _, isErr, raw := callTool(t, srv, ctx, "wifi_env_learn", `{"action":"status"}`); isErr {
			t.Fatalf("wifi_env_learn status failed: %s", raw)
		}
		envClr, isErr, raw := callTool(t, srv, ctx, "wifi_env_learn", `{"action":"clear","confirm":true}`)
		if isErr || !envClr["cleared"].(bool) {
			t.Fatalf("wifi_env_learn clear failed: %s", raw)
		}
		if _, isErr, _ := callTool(t, srv, ctx, "wifi_env_learn", `{"action":"bogus"}`); !isErr {
			t.Fatal("expected error for invalid env_learn action")
		}
	})

	// 17. wifi_lan_passive, 18. wifi_lan_scan, 19. wifi_wol_send, 20. wifi_net_probe, 21. wifi_captive_check
	t.Run("lan_wol_net_probe_captive", func(t *testing.T) {
		lp, isErr, raw := callTool(t, srv, ctx, "wifi_lan_passive", `{}`)
		if isErr || int(lp["host_count"].(float64)) == 0 {
			t.Fatalf("wifi_lan_passive failed: %s", raw)
		}

		// Explicit IP + auto-discovered hosts + custom ports.
		ls1, isErr, raw := callTool(t, srv, ctx, "wifi_lan_scan", `{"ip":"172.16.0.42","ports":[80,554],"confirm_net":true}`)
		if isErr || int(ls1["scanned_count"].(float64)) != 1 {
			t.Fatalf("wifi_lan_scan explicit ip failed: %s", raw)
		}
		ls2, isErr, raw := callTool(t, srv, ctx, "wifi_lan_scan", `{"confirm_net":true}`)
		if isErr || int(ls2["scanned_count"].(float64)) == 0 {
			t.Fatalf("wifi_lan_scan auto-hosts failed: %s", raw)
		}
		if _, isErr, _ := callTool(t, srv, ctx, "wifi_lan_scan", `{"ip":"172.16.0.42","ports":[70000],"confirm_net":true}`); !isErr {
			t.Fatal("expected invalid port error")
		}

		wol, isErr, raw := callTool(t, srv, ctx, "wifi_wol_send", `{"mac":"AA:BB:CC:DD:EE:FF","broadcast":"192.168.1.255","confirm_net":true}`)
		if isErr || !wol["sent"].(bool) || int(wol["packet_bytes"].(float64)) != 102 {
			t.Fatalf("wifi_wol_send failed: %s", raw)
		}
		if _, isErr, _ := callTool(t, srv, ctx, "wifi_wol_send", `{"mac":"bad-mac","confirm_net":true}`); !isErr {
			t.Fatal("expected invalid MAC error")
		}

		for _, tc := range []struct {
			name string
			args string
		}{
			{"ping", `{"target":"192.168.1.1","mode":"ping","confirm_net":true}`},
			{"dns", `{"target":"example.com","mode":"dns","confirm_net":true}`},
			{"http", `{"target":"example.com","mode":"http","port":8080,"confirm_net":true}`},
			{"tls", `{"target":"example.com","mode":"tls","port":443,"confirm_net":true}`},
		} {
			if _, isErr, raw := callTool(t, srv, ctx, "wifi_net_probe", tc.args); isErr {
				t.Fatalf("wifi_net_probe(%s) failed: %s", tc.name, raw)
			}
		}
		for _, bad := range []string{
			`{"target":"","mode":"ping","confirm_net":true}`,
			`{"target":"example.com","mode":"icmp","confirm_net":true}`,
			`{"target":"example.com","mode":"ping","port":70000,"confirm_net":true}`,
		} {
			if _, isErr, _ := callTool(t, srv, ctx, "wifi_net_probe", bad); !isErr {
				t.Errorf("wifi_net_probe(%s) expected error", bad)
			}
		}

		capRes, isErr, raw := callTool(t, srv, ctx, "wifi_captive_check", `{"confirm_net":true}`)
		if isErr || int(capRes["status_code"].(float64)) != 204 {
			t.Fatalf("wifi_captive_check failed: %s", raw)
		}
	})

	// 22. wifi_export_pcap, 23. wifi_captures_list, 24. wifi_captures_delete
	t.Run("pcap_and_captures_lifecycle", func(t *testing.T) {
		saved, err := eng.SaveCapture("mcp_snap", "from test")
		if err != nil {
			t.Fatalf("SaveCapture: %v", err)
		}

		exp, isErr, raw := callTool(t, srv, ctx, "wifi_export_pcap", `{"name":"mcp_dump"}`)
		if isErr {
			t.Fatalf("wifi_export_pcap failed: %s", raw)
		}
		pcapFile := exp["filename"].(string)
		if !strings.HasSuffix(pcapFile, ".pcap") || filepath.Dir(exp["path"].(string)) != filepath.Join(dir, "exports") {
			t.Fatalf("unexpected pcap export path: %s", raw)
		}
		if st, err := os.Stat(exp["path"].(string)); err != nil || st.Size() < 24 {
			t.Fatalf("exported pcap invalid: %v", err)
		}

		listed, isErr, raw := callTool(t, srv, ctx, "wifi_captures_list", `{}`)
		if isErr {
			t.Fatalf("wifi_captures_list failed: %s", raw)
		}
		if int(listed["capture_count"].(float64)) != 1 || int(listed["export_count"].(float64)) != 1 {
			t.Fatalf("expected 1 capture and 1 pcap export, got: %s", raw)
		}

		// Delete both .wifijson and .pcap with confirm=true.
		if _, isErr, raw := callTool(t, srv, ctx, "wifi_captures_delete", `{"name":"`+saved.Name+`","confirm":true}`); isErr {
			t.Fatalf("delete wifijson failed: %s", raw)
		}
		if _, isErr, raw := callTool(t, srv, ctx, "wifi_captures_delete", `{"name":"`+pcapFile+`","confirm":true}`); isErr {
			t.Fatalf("delete pcap failed: %s", raw)
		}

		listedAfter, isErr, raw := callTool(t, srv, ctx, "wifi_captures_list", `{}`)
		if isErr || int(listedAfter["total_count"].(float64)) != 0 {
			t.Fatalf("expected 0 remaining files after deletion, got: %s", raw)
		}
	})
}

func TestFallbackWithoutMLAndConcurrentCalls(t *testing.T) {
	srv, eng, _, ctx := newTestServer(t, wifidrv.SceneOfficeMix, false)
	bssid := eng.Snapshot().APs[0].BSSID

	// Verify wifi_ap_classify works gracefully without loaded .czml models (zero logits fallback).
	cls, isErr, raw := callTool(t, srv, ctx, "wifi_ap_classify", `{"bssid":"`+bssid+`"}`)
	if isErr || !cls["valid"].(bool) {
		t.Fatalf("fallback wifi_ap_classify failed: %s", raw)
	}

	// Verify concurrent MCP calls serialize safely under -race.
	var wg sync.WaitGroup
	for range 6 {
		wg.Go(func() {
			for range 4 {
				req := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"wifi_status","arguments":{}}}` + "\n"
				var out bytes.Buffer
				if err := srv.ServeStdio(ctx, strings.NewReader(req), &out); err != nil {
					t.Errorf("concurrent ServeStdio: %v", err)
				}
				time.Sleep(time.Millisecond)
			}
		})
	}
	wg.Wait()
}

func TestAdversarialErrorsBoundariesAndColdStart(t *testing.T) {
	ctx := context.Background()

	// 1. Cold-start engine (no prior ScanNow) + default NewServer(eng) exportsDir + blank stdio lines.
	t.Run("cold_start_and_default_exports_dir", func(t *testing.T) {
		t.Setenv("HOME", t.TempDir())
		tr := wifidrv.NewSimTransport(wifidrv.SceneCongestedCh6)
		eng := wifiengine.NewEngine(tr, nil, nil, nil, nil, nil, filepath.Join(t.TempDir(), "exports"), config.DefaultSettings())
		srv := NewServer(eng)

		var out bytes.Buffer
		in := "\n  \n" + `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"wifi_status","arguments":null}}` + "\n"
		if err := srv.ServeStdio(ctx, strings.NewReader(in), &out); err != nil {
			t.Fatalf("ServeStdio cold start: %v", err)
		}
		if !strings.Contains(out.String(), "wlan0") {
			t.Fatalf("expected cold-start adapter info, got: %s", out.String())
		}
		// Trigger ensureScan via wifi_scan_snapshot on CongestedCh6 (exercises channel/grade sort tie-breakers).
		for _, sortMode := range []string{"rssi", "channel", "grade"} {
			if _, isErr, raw := callTool(t, srv, ctx, "wifi_scan_snapshot", `{"sort":"`+sortMode+`"}`); isErr {
				t.Fatalf("cold scan sort=%s failed: %s", sortMode, raw)
			}
		}
		// Audit WPA1 + unlocked WPS APs to cover all remediation branches.
		for _, bssid := range []string{"00:E0:FC:06:06:05", "50:C7:BF:06:06:01"} {
			res, isErr, raw := callTool(t, srv, ctx, "wifi_security_audit", `{"bssid":"`+bssid+`"}`)
			if isErr || len(res["remediation"].([]any)) == 0 {
				t.Fatalf("security audit %s failed: %s", bssid, raw)
			}
		}
		// Active WIDS alert in link_health passive summary + default room name in heatmap.
		eng.SetSimScene(wifidrv.SceneEvilTwinAttack)
		lh, isErr, raw := callTool(t, srv, ctx, "wifi_link_health", `{}`)
		if isErr {
			t.Fatalf("wifi_link_health failed: %s", raw)
		}
		ps, _ := lh["public_safety"].(map[string]any)
		if ps["grade"] != "F" {
			t.Fatalf("expected passive public_safety grade F on evil twin, got: %s", raw)
		}
		if _, isErr, raw := callTool(t, srv, ctx, "wifi_heatmap_sample", `{"action":"record"}`); isErr {
			t.Fatalf("default room record failed: %s", raw)
		}
	})

	// 2. Nil-transport & nil-store error propagation across tools (no panics, clean tool errors).
	t.Run("nil_transport_and_store_errors", func(t *testing.T) {
		eng := wifiengine.NewEngine(nil, nil, nil, nil, nil, nil, "", config.DefaultSettings())
		srv := NewServer(eng, "")
		failCalls := []struct {
			tool string
			args string
		}{
			{"wifi_scan_snapshot", `{"active":true}`},
			{"wifi_scan_snapshot", `{}`},
			{"wifi_ap_inspect", `{"bssid":"04:D4:C4:11:22:33"}`},
			{"wifi_ap_actions", `{"bssid":"04:D4:C4:11:22:33"}`},
			{"wifi_channel_audit", `{}`},
			{"wifi_foxhunt_sample", `{"bssid":"04:D4:C4:11:22:33"}`},
			{"wifi_security_audit", `{"bssid":"04:D4:C4:11:22:33"}`},
			{"wifi_wids_status", `{}`},
			{"wifi_threat_scan", `{}`},
			{"wifi_ap_classify", `{"bssid":"04:D4:C4:11:22:33"}`},
			{"wifi_link_health", `{}`},
			{"wifi_crowd_pulse", `{}`},
			{"wifi_hidden_camera_sweep", `{}`},
			{"wifi_env_learn", `{"action":"learn"}`},
			{"wifi_env_learn", `{"action":"clear","confirm":true}`},
			{"wifi_lan_passive", `{}`},
			{"wifi_lan_scan", `{"confirm_net":true}`},
			{"wifi_export_pcap", `{}`},
			{"wifi_captures_delete", `{"name":"a.pcap","confirm":true}`},
			{"wifi_captures_delete", `{"name":"a.wifijson","confirm":true}`},
		}
		for _, tc := range failCalls {
			if _, isErr, raw := callTool(t, srv, ctx, tc.tool, tc.args); !isErr {
				t.Errorf("%s(%s) expected error with nil transport/store, got: %s", tc.tool, tc.args, raw)
			}
		}
		// wifi_captures_list with empty stores & empty exportsDir succeeds cleanly with 0 files.
		if res, isErr, raw := callTool(t, srv, ctx, "wifi_captures_list", `{}`); isErr || int(res["total_count"].(float64)) != 0 {
			t.Fatalf("expected empty captures list, isErr=%v raw=%s", isErr, raw)
		}
	})

	// 3. Boundary checks: >32 ports, >8 hosts cap, existing URL scheme, empty WoL MAC, multiple exports, malformed JSON args.
	t.Run("boundaries_exports_and_malformed_args", func(t *testing.T) {
		srv, _, dir, tctx := newTestServer(t, wifidrv.SceneOfficeMix, true)

		// >32 ports MUST error; >8 hosts MUST be capped at maxLANScanHosts (8).
		manyPorts := make([]int, maxAuditPorts+1)
		for i := range manyPorts {
			manyPorts[i] = 1000 + i
		}
		portsBlob, _ := json.Marshal(map[string]any{"ip": "192.168.1.1", "ports": manyPorts, "confirm_net": true})
		if _, isErr, _ := callTool(t, srv, tctx, "wifi_lan_scan", string(portsBlob)); !isErr {
			t.Fatal("expected error for >32 audit ports")
		}
		tenHosts := []string{"192.168.1.1", "192.168.1.2", "192.168.1.3", "192.168.1.4", "192.168.1.5", "192.168.1.6", "192.168.1.7", "192.168.1.8", "192.168.1.9", "192.168.1.10"}
		hostsBlob, _ := json.Marshal(map[string]any{"hosts": tenHosts, "ports": []int{80, 80}, "confirm_net": true})
		ls, isErr, raw := callTool(t, srv, tctx, "wifi_lan_scan", string(hostsBlob))
		if isErr || int(ls["scanned_count"].(float64)) != maxLANScanHosts {
			t.Fatalf("expected scanned_count capped at %d, isErr=%v raw=%s", maxLANScanHosts, isErr, raw)
		}

		// Explicit URL scheme in wifi_net_probe and empty MAC in wifi_wol_send.
		if _, isErr, raw := callTool(t, srv, tctx, "wifi_net_probe", `{"target":"https://example.com","mode":"tls","confirm_net":true}`); isErr {
			t.Fatalf("wifi_net_probe full URL failed: %s", raw)
		}
		if _, isErr, _ := callTool(t, srv, tctx, "wifi_wol_send", `{"mac":"   ","confirm_net":true}`); !isErr {
			t.Fatal("expected error for empty WoL MAC")
		}

		// Multiple PCAP exports + ignored non-pcap file in exportsDir + missing pcap delete error.
		if _, isErr, raw := callTool(t, srv, tctx, "wifi_export_pcap", `{"name":"dump_a"}`); isErr {
			t.Fatalf("export dump_a failed: %s", raw)
		}
		if _, isErr, raw := callTool(t, srv, tctx, "wifi_export_pcap", `{"name":"dump_b"}`); isErr {
			t.Fatalf("export dump_b failed: %s", raw)
		}
		_ = os.WriteFile(filepath.Join(dir, "exports", "ignore.txt"), []byte("x"), 0o600)
		listed, isErr, raw := callTool(t, srv, tctx, "wifi_captures_list", `{}`)
		if isErr || int(listed["export_count"].(float64)) != 2 {
			t.Fatalf("expected 2 pcap exports (ignoring .txt), isErr=%v raw=%s", isErr, raw)
		}
		if _, isErr, _ := callTool(t, srv, tctx, "wifi_captures_delete", `{"name":"missing.pcap","confirm":true}`); !isErr {
			t.Fatal("expected error deleting non-existent .pcap")
		}

		// Malformed argument types across handlers MUST return clean tool errors.
		badArgs := []struct {
			tool string
			args string
		}{
			{"wifi_ap_inspect", `{"bssid":123}`},
			{"wifi_ap_actions", `{"bssid":123}`},
			{"wifi_foxhunt_sample", `{"bssid":123}`},
			{"wifi_security_audit", `{"bssid":123}`},
			{"wifi_wids_status", `{"limit":"ten"}`},
			{"wifi_threat_scan", `{"min_z":"high"}`},
			{"wifi_ap_classify", `{"bssid":123}`},
			{"wifi_motion_assess", `{"action":123}`},
			{"wifi_hidden_camera_sweep", `{"include_lan":"yes"}`},
			{"wifi_heatmap_sample", `{"x":"bad"}`},
			{"wifi_env_learn", `{"action":123}`},
			{"wifi_lan_scan", `{"confirm_net":"yes"}`},
			{"wifi_wol_send", `{"confirm_net":"yes"}`},
			{"wifi_net_probe", `{"confirm_net":"yes"}`},
			{"wifi_captive_check", `{"confirm_net":"yes"}`},
			{"wifi_export_pcap", `{"name":123}`},
			{"wifi_captures_delete", `{"confirm":"yes"}`},
		}
		for _, tc := range badArgs {
			if _, isErr, raw := callTool(t, srv, tctx, tc.tool, tc.args); !isErr {
				t.Errorf("%s(%s) expected JSON type error, got: %s", tc.tool, tc.args, raw)
			}
		}
	})
}
