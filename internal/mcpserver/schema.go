package mcpserver

// ToolSchema describes one MCP tool entry (SSOT).
type ToolSchema struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
}

func objSchema(props map[string]any, req ...string) map[string]any {
	s := map[string]any{"type": "object", "properties": props}
	if len(req) > 0 {
		s["required"] = req
	}
	return s
}

func strProp(desc string) map[string]any {
	return map[string]any{"type": "string", "description": desc}
}
func boolProp(desc string) map[string]any {
	return map[string]any{"type": "boolean", "description": desc}
}
func intProp(desc string) map[string]any {
	return map[string]any{"type": "integer", "description": desc}
}
func numProp(desc string) map[string]any {
	return map[string]any{"type": "number", "description": desc}
}

func strArrayProp(desc string) map[string]any {
	return map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": desc}
}

func intArrayProp(desc string) map[string]any {
	return map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": desc}
}

// ToolSchemas returns all 24 canonical wifi-studio MCP tool definitions (SSOT).
func ToolSchemas() []ToolSchema {
	return []ToolSchema{
		// Group 1: Discovery & Spectrum (6)
		{
			Name:        "wifi_status",
			Description: "Inspect local Wi-Fi adapter info, connected link summary, loaded 3-model .czml neural suite with SHA-256 digests, settings, verdict, and simulator state.",
			InputSchema: objSchema(map[string]any{}),
		},
		{
			Name:        "wifi_scan_snapshot",
			Description: "Return live 2.4 GHz AP scan snapshots with WiFiSecurityGrade, WiFiAPNet-1D class, IEFingerprintHash, and ChannelPlan summary.",
			InputSchema: objSchema(map[string]any{
				"active": boolProp("Trigger a fresh active Wi-Fi scan before reading results"),
				"filter": strProp("Filter APs: all | open | wps | new | threat | near (default all)"),
				"sort":   strProp("Sort APs: rssi | channel | grade (default rssi)"),
			}),
		},
		{
			Name:        "wifi_ap_inspect",
			Description: "Deep 802.11 Beacon IE inspection for a visible AP including raw IE tags, RSN/PMF/WPS flags, BSS Load, IEFingerprintHex, WiFiAPNet-1D class, and WiFiThreatAE Z-score.",
			InputSchema: objSchema(map[string]any{
				"bssid": strProp("Target Access Point BSSID (MAC address)"),
			}, "bssid"),
		},
		{
			Name:        "wifi_ap_actions",
			Description: "Return ranked context-aware Smart Action Sheet recommendations for a visible Access Point.",
			InputSchema: objSchema(map[string]any{
				"bssid": strProp("Target Access Point BSSID (MAC address)"),
			}, "bssid"),
		},
		{
			Name:        "wifi_channel_audit",
			Description: "Compute 2.4 GHz 22 MHz ChannelBellScore (0-100) across channels 1-13 and recommend the cleanest non-overlapping 1/6/11 channel.",
			InputSchema: objSchema(map[string]any{}),
		},
		{
			Name:        "wifi_foxhunt_sample",
			Description: "Start or update 1D-Kalman RSSI Foxhunt on bssid and return filtered RSSI, estimated distance in meters, and CLOSER/FARTHER/STEADY trend.",
			InputSchema: objSchema(map[string]any{
				"bssid": strProp("Optional target AP BSSID to start or continue tracking"),
			}),
		},

		// Group 2: Security, WIDS & ML (5)
		{
			Name:        "wifi_security_audit",
			Description: "Perform a plain-English WiFiSecurityGrade (A-F) security posture audit for an AP with findings, remediation advice, and Evil-Twin status.",
			InputSchema: objSchema(map[string]any{
				"bssid": strProp("Target Access Point BSSID (MAC address)"),
			}, "bssid"),
		},
		{
			Name:        "wifi_wids_status",
			Description: "Return live Evil-Twin/Rogue/WPS/ARP-Spoof/DNS-Hijack WIDS report and recent forensic alerts from alerts.jsonl.",
			InputSchema: objSchema(map[string]any{
				"limit": intProp("Maximum number of recent alerts.jsonl entries to return (default 25, max 200)"),
			}),
		},
		{
			Name:        "wifi_threat_scan",
			Description: "Scan all visible APs with the unsupervised WiFiThreatAE autoencoder and return suspects meeting min_z along with fault attribution.",
			InputSchema: objSchema(map[string]any{
				"min_z": numProp("Minimum anomaly Z-score threshold (default 3.2)"),
			}),
		},
		{
			Name:        "wifi_ap_classify",
			Description: "Return WiFiAPNet-1D predicted AP archetype, calibrated confidence, top-3 class probabilities, and 16D L2-normalized SupCon embedding.",
			InputSchema: objSchema(map[string]any{
				"bssid": strProp("Target Access Point BSSID (MAC address)"),
			}, "bssid"),
		},
		{
			Name:        "wifi_motion_assess",
			Description: "Inspect or control the 10 Hz through-wall MotionTripwire Fresnel variance, peak delta dB, WiFiMotionNet-1D classification, and motion_log.jsonl events.",
			InputSchema: objSchema(map[string]any{
				"action": strProp("Optional control action: status | arm | disarm | calibrate (default status)"),
			}),
		},

		// Group 3: EDC Sensing & Link (5)
		{
			Name:        "wifi_link_health",
			Description: "Return active wlan0 link RSSI, TX/RX bitrate, TX retry ratio, rolling link history, and passive public Wi-Fi safety summary.",
			InputSchema: objSchema(map[string]any{}),
		},
		{
			Name:        "wifi_crowd_pulse",
			Description: "Return ambient CrowdPulse telemetry from BSS Load (IE 0x0B) station counts, average channel airtime %, mobile hotspot count, and occupancy level.",
			InputSchema: objSchema(map[string]any{}),
		},
		{
			Name:        "wifi_hidden_camera_sweep",
			Description: "Run HiddenCameraSweep over 2.4 GHz SoftAP OUIs/IEs and optionally authorized LAN RTSP/ONVIF probes. Setting include_lan=true requires confirm_net=true.",
			InputSchema: objSchema(map[string]any{
				"include_lan": boolProp("Also run active authorized LAN RTSP/HTTP camera port probes"),
				"confirm_net": boolProp("Required (true) when include_lan=true to authorize active LAN probes"),
			}),
		},
		{
			Name:        "wifi_heatmap_sample",
			Description: "Inspect, record, or clear RoomHeatmap spatial RSSI walkthrough samples. Clearing requires confirm=true.",
			InputSchema: objSchema(map[string]any{
				"action":  strProp("Action: status | record | clear (default status)"),
				"room":    strProp("Optional room label when action=record"),
				"x":       intProp("Optional grid X coordinate when action=record"),
				"y":       intProp("Optional grid Y coordinate when action=record"),
				"confirm": boolProp("Must be true when action=clear"),
			}),
		},
		{
			Name:        "wifi_env_learn",
			Description: "Inspect, learn, or clear the KnownEnv room baseline (~/.config/wifi-studio/known_env.json). Clearing requires confirm=true.",
			InputSchema: objSchema(map[string]any{
				"action":  strProp("Action: status | learn | clear (default status)"),
				"confirm": boolProp("Must be true when action=clear"),
			}),
		},

		// Group 4: LAN, Active Net-Tools & Exports (8)
		{
			Name:        "wifi_lan_passive",
			Description: "Passive local subnet neighbor discovery via /proc/net/arp, mDNS/SSDP, and ARP-Spoof gateway MAC integrity check (no active port scanning).",
			InputSchema: objSchema(map[string]any{}),
		},
		{
			Name:        "wifi_lan_scan",
			Description: "Authorized bounded TCP port service audit on specified or discovered LAN hosts (capped at 8 hosts). Requires confirm_net=true.",
			InputSchema: objSchema(map[string]any{
				"ip":          strProp("Single target LAN IPv4 address"),
				"hosts":       strArrayProp("List of target LAN IPv4 addresses (capped at 8)"),
				"ports":       intArrayProp("Optional TCP port list to audit (defaults to common LAN/IoT/RTSP ports)"),
				"confirm_net": boolProp("Must be true to authorize active LAN port scanning"),
			}, "confirm_net"),
		},
		{
			Name:        "wifi_wol_send",
			Description: "Send a 102-byte UDP Wake-on-LAN magic packet to an authorized LAN device. Requires confirm_net=true.",
			InputSchema: objSchema(map[string]any{
				"mac":         strProp("Target Ethernet/Wi-Fi MAC address (e.g. AA:BB:CC:DD:EE:FF)"),
				"broadcast":   strProp("Optional UDP broadcast address (default 255.255.255.255:9)"),
				"confirm_net": boolProp("Must be true to authorize Wake-on-LAN transmission"),
			}, "mac", "confirm_net"),
		},
		{
			Name:        "wifi_net_probe",
			Description: "Run authorized non-root network diagnostics (TCP ping, DNS hijack check, HTTP probe, or TLS cert check). Requires confirm_net=true.",
			InputSchema: objSchema(map[string]any{
				"target":      strProp("Target host, domain, or URL"),
				"mode":        strProp("Probe mode: ping | dns | http | tls"),
				"port":        intProp("Optional TCP port (default 80 for ping/http, 443 for tls)"),
				"confirm_net": boolProp("Must be true to authorize active network probing"),
			}, "target", "mode", "confirm_net"),
		},
		{
			Name:        "wifi_captive_check",
			Description: "Check active Wi-Fi internet connectivity for hotel/public captive-portal HTTP 204 interception. Requires confirm_net=true.",
			InputSchema: objSchema(map[string]any{
				"confirm_net": boolProp("Must be true to authorize active HTTP captive-portal check"),
			}, "confirm_net"),
		},
		{
			Name:        "wifi_export_pcap",
			Description: "Export visible 802.11 Beacon frames as a Wireshark-native Radiotap .pcap file strictly inside ~/wifi-studio/exports/.",
			InputSchema: objSchema(map[string]any{
				"name":  strProp("Optional sandboxed output filename (no path separators or ..)"),
				"bssid": strProp("Optional BSSID filter to export a single Access Point"),
			}),
		},
		{
			Name:        "wifi_captures_list",
			Description: "List sandboxed .wifijson captures and Wireshark .pcap exports owned by wifi-studio.",
			InputSchema: objSchema(map[string]any{}),
		},
		{
			Name:        "wifi_captures_delete",
			Description: "Delete one sandboxed .wifijson capture or .pcap export strictly inside wifi-studio storage. Requires confirm=true.",
			InputSchema: objSchema(map[string]any{
				"name":    strProp("Exact filename to delete (no path traversal allowed)"),
				"confirm": boolProp("Must be true to authorize file deletion"),
			}, "name", "confirm"),
		},
	}
}
