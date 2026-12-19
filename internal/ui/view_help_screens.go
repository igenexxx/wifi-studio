package ui

func helpForMissions(stage MissionStage, active MissionKind) ScreenHelp {
	if stage == StageMenu {
		return ScreenHelp{
			ScreenTitle: "QUICK MISSIONS",
			Summary: [2]string{
				"6 guided 3-step Wi-Fi & EDC privacy wizards.",
				"Channel, Heatmap, Safety, Cam, Motion, Home.",
			},
			Keys: []HelpKeyHint{
				{"F/X", "Select one of the 6 Quick Missions", false},
				{"4/Ent", "Start highlighted guided mission", true},
				{"5 SPEC", "Jump to 2.4 GHz Channel Spectrum", true},
				{"6 RADR", "Jump to Wi-Fi Radar AP list", true},
				{"Esc/8", "Return to Home Menu", true},
			},
		}
	}
	if stage == StageRunning {
		return ScreenHelp{
			ScreenTitle: "MISSION RUNNING",
			Summary: [2]string{
				"Scanning 2.4 GHz radio & LAN telemetry.",
				"Wait for scorecard or cancel with Esc/8.",
			},
			Keys: []HelpKeyHint{
				{"Esc/8", "Cancel and return to Missions menu", true},
				{"H", "Show or hide this Help window", false},
			},
		}
	}
	switch active {
	case MissionBestChannel:
		return ScreenHelp{
			ScreenTitle: "MISSION: BEST CHANNEL",
			Summary: [2]string{
				"Models 22 MHz overlap across Ch 1-13.",
				"Recommends cleanest 1 / 6 / 11 channel.",
			},
			Keys: []HelpKeyHint{
				{"4/Ent", "Open full 2.4 GHz Channel Spectrum", true},
				{"5 RSCN", "Re-run 2.4 GHz channel overlap scan", true},
				{"Esc/8", "Return to Quick Missions menu", true},
			},
		}
	case MissionRoomHeatmap:
		return ScreenHelp{
			ScreenTitle: "MISSION: ROOM HEATMAP",
			Summary: [2]string{
				"Walk room-to-room recording live RSSI.",
				"Highlights strongest room and dead zone.",
			},
			Keys: []HelpKeyHint{
				{"Z/C", "Select room preset to sample next", false},
				{"4/Ent", "Record live RSSI sample for room", true},
				{"5 MAP", "Open full Dead-Zone Bar Chart view", true},
				{"Esc/8", "Return to Quick Missions menu", true},
			},
		}
	case MissionPublicSafety:
		return ScreenHelp{
			ScreenTitle: "MISSION: PUBLIC SAFETY",
			Summary: [2]string{
				"Hotel & cafe Wi-Fi Grade A-F scorecard.",
				"Audits encryption, Evil Twin, ARP & DNS.",
			},
			Keys: []HelpKeyHint{
				{"4 RSCN", "Re-run hotel/cafe safety scorecard", true},
				{"5 WIDS", "Open Evil-Twin WIDS alert monitor", true},
				{"6 LINK", "Open Link Health & Captive Portal", true},
				{"Esc/8", "Return to Quick Missions menu", true},
			},
		}
	case MissionHiddenCam:
		return ScreenHelp{
			ScreenTitle: "MISSION: HIDDEN CAM",
			Summary: [2]string{
				"Correlates camera OUIs, hidden APs & LAN.",
				"Optional RTSP port check & Foxhunt handoff.",
			},
			Keys: []HelpKeyHint{
				{"F/X", "Select camera suspect in list", false},
				{"4 RTSP", "Run authorized LAN RTSP port sweep", true},
				{"5/Ent", "Foxhunt Wi-Fi suspect or open LAN", true},
				{"Esc/8", "Return to Quick Missions menu", true},
			},
		}
	case MissionMotionTripwire:
		return ScreenHelp{
			ScreenTitle: "MISSION: MOTION SETUP",
			Summary: [2]string{
				"Place device stationary for empty baseline.",
				"Arms 10Hz WiFiMotionNet-1D through-wall.",
			},
			Keys: []HelpKeyHint{
				{"4/Ent", "Calibrate baseline, arm & open wave", true},
				{"5 OPEN", "Open Motion Tripwire without arming", true},
				{"Esc/8", "Return to Quick Missions menu", true},
			},
		}
	default:
		return ScreenHelp{
			ScreenTitle: "MISSION: LEARN HOME",
			Summary: [2]string{
				"Trusted AP IE hashes & LAN hosts saved.",
				"Unfamiliar arrivals now show [NEW]/[EVIL].",
			},
			Keys: []HelpKeyHint{
				{"4 NEW", "Open Radar filtered to [NEW] APs", true},
				{"5 CLR", "Clear saved known_env.json baseline", true},
				{"Esc/8", "Return to Quick Missions menu", true},
			},
		}
	}
}

func helpForSaved(inspecting bool) ScreenHelp {
	if inspecting {
		return ScreenHelp{
			ScreenTitle: "CAPTURE INSPECTOR",
			Summary: [2]string{
				"Inspect saved .wifijson snapshot details.",
				"Shows timestamp, interface, APs & LAN count.",
			},
			Keys: []HelpKeyHint{
				{"Ent/8", "Close inspector back to Saved list", true},
				{"Esc", "Close inspector back to Saved list", false},
			},
		}
	}
	return ScreenHelp{
		ScreenTitle: "SAVED & PCAP",
		Summary: [2]string{
			"Manage ~/wifi-studio/captures/ .wifijson.",
			"Supports [x] multi-select & RadioTap PCAP.",
		},
		Keys: []HelpKeyHint{
			{"F/X", "Select saved capture file", false},
			{"Enter", "Inspect selected capture details", false},
			{"4 SAVE", "Save new .wifijson snapshot now", true},
			{"5/Spc", "Mark/unmark [x] for batch delete", true},
			{"6 PCAP", "Export Wireshark RadioTap .pcap", true},
			{"7/Del", "Delete selected (2-step confirm)", true},
			{"Esc/8", "Clear selection or return to Home", true},
		},
	}
}

func helpForSettings(expert bool) ScreenHelp {
	if !expert {
		return ScreenHelp{
			ScreenTitle: "SETTINGS (SIMPLE)",
			Summary: [2]string{
				"Configure UI Mode, scan rate, Geiger audio,",
				"motion alerts, baseline & opt-in --mcp.",
			},
			Keys: []HelpKeyHint{
				{"F/X", "Select setting row (8 options)", false},
				{"4/Ent", "Toggle or advance selected setting", true},
				{"Z/C", "Adjust value or learn/clear baseline", false},
				{"5 RST", "Restore safe factory defaults", true},
				{"6 LRN", "Learn trusted home AP/LAN baseline", true},
				{"7 CLR", "Clear saved known_env.json baseline", true},
				{"Esc/8", "Return to Home Menu", true},
			},
		}
	}
	return ScreenHelp{
		ScreenTitle: "SETTINGS (EXPERT)",
		Summary: [2]string{
			"Full Wi-Fi scan, motion sensitivity, Geiger,",
			"ResearchAck, baseline & opt-in MCP server.",
		},
		Keys: []HelpKeyHint{
			{"F/X", "Select setting row (8 options)", false},
			{"4/Ent", "Toggle or advance selected setting", true},
			{"Z/C", "Adjust scan rate / sensitivity / env", false},
			{"5 RST", "Restore defaults (disables MCP)", true},
			{"6 LRN", "Learn trusted home AP/LAN baseline", true},
			{"7 CLR", "Clear saved known_env.json baseline", true},
			{"Esc/8", "Return to Home Menu", true},
		},
	}
}

func helpForIEForensics(showAudit bool) ScreenHelp {
	if showAudit {
		return ScreenHelp{
			ScreenTitle: "IE FORENSICS (AUDIT)",
			Summary: [2]string{
				"Security Grade A-F findings & remediation.",
				"Audits WPA3/PMF, WPS lock & IE fingerprint.",
			},
			Keys: []HelpKeyHint{
				{"F/X", "Scroll security audit findings", false},
				{"4/Tab", "Switch to Raw 802.11 IE Tag list", true},
				{"5/Z/C", "Cycle target AP previous / next", true},
				{"6 PCAP", "Export AP Beacon as RadioTap .pcap", true},
				{"7 HUNT", "Lock AP into 1D-Kalman Foxhunt", true},
				{"Esc/8", "Return to Home Menu", true},
			},
		}
	}
	return ScreenHelp{
		ScreenTitle: "IE FORENSICS (TAGS)",
		Summary: [2]string{
			"Raw 802.11 Beacon IE TLV dissection viewer.",
			"Shows RSN/PMF, WPS, BSS Load & SHA-256 FP.",
		},
		Keys: []HelpKeyHint{
			{"F/X", "Scroll Raw 802.11 IE tag table", false},
			{"4/Tab", "Switch to Security Audit Findings", true},
			{"5/Z/C", "Cycle target AP previous / next", true},
			{"6 PCAP", "Export AP Beacon as RadioTap .pcap", true},
			{"7 HUNT", "Lock AP into 1D-Kalman Foxhunt", true},
			{"Esc/8", "Return to Home Menu", true},
		},
	}
}

func helpForWIDS() ScreenHelp {
	return ScreenHelp{
		ScreenTitle: "EVIL-TWIN WIDS",
		Summary: [2]string{
			"Detects Evil Twins, Karma, ARP & DNS hijack.",
			"Shows ThreatAE maxZ & pinned IE drift logs.",
		},
		Keys: []HelpKeyHint{
			{"F/X", "Select active WIDS alert row", false},
			{"Enter", "Inspect alert AP in IE Forensics", false},
			{"4 SCAN", "Trigger fresh WIDS & LAN scan", true},
			{"5 LRN", "Learn trusted home AP/LAN baseline", true},
			{"6 PCAP", "Export WIDS evidence RadioTap .pcap", true},
			{"7 CLR", "Dismiss displayed WIDS alert list", true},
			{"Esc/8", "Return to Home Menu", true},
		},
	}
}

func helpForLAN(inspecting bool) ScreenHelp {
	if inspecting {
		return ScreenHelp{
			ScreenTitle: "LAN PORT AUDIT",
			Summary: [2]string{
				"Authorized TCP service audit for LAN host.",
				"Shows risk level, port, service & banner.",
			},
			Keys: []HelpKeyHint{
				{"F/X", "Scroll discovered open TCP ports", false},
				{"Ent/8", "Close Port Audit back to LAN list", true},
				{"Esc", "Close Port Audit back to LAN list", false},
			},
		}
	}
	return ScreenHelp{
		ScreenTitle: "LAN & IOT RECON",
		Summary: [2]string{
			"Subnet hosts, roles, ARP-Spoof & mDNS/SSDP.",
			"Run authorized port audits or Wake-on-LAN.",
		},
		Keys: []HelpKeyHint{
			{"F/X", "Select discovered LAN host", false},
			{"4/Ent", "Run authorized TCP Port Audit", true},
			{"5 SCAN", "Refresh LAN ARP/mDNS/SSDP table", true},
			{"6 WOL", "Send Wake-on-LAN magic packet", true},
			{"7 SAVE", "Save host to WoL launcher list", true},
			{"Esc/8", "Return to Home Menu", true},
		},
	}
}

func helpForMotion(crowdSubTab bool) ScreenHelp {
	if crowdSubTab {
		return ScreenHelp{
			ScreenTitle: "CROWD PULSE",
			Summary: [2]string{
				"Passive venue busyness from BSS Load IEs.",
				"Tracks station count, airtime & hotspots.",
			},
			Keys: []HelpKeyHint{
				{"4 SCAN", "Refresh passive Crowd Pulse scan", true},
				{"5 SPEC", "Jump to 2.4 GHz Channel Spectrum", true},
				{"6/Tab", "Switch back to Motion Tripwire", true},
				{"7 RADR", "Jump to Wi-Fi Radar AP list", true},
				{"Esc/8", "Return to Home Menu", true},
			},
		}
	}
	return ScreenHelp{
		ScreenTitle: "MOTION TRIPWIRE",
		Summary: [2]string{
			"10Hz through-wall multipath RSSI scope.",
			"WiFiMotionNet-1D detects walk & door events.",
		},
		Keys: []HelpKeyHint{
			{"4/Ent", "Arm or disarm Motion Tripwire", true},
			{"5 CAL", "Calibrate stationary room baseline", true},
			{"6/Tab", "Switch to Crowd Pulse busyness view", true},
			{"7 CLR", "Clear displayed motion event log", true},
			{"Esc/8", "Return to Home Menu", true},
		},
	}
}

func helpForNetTools(mode NetToolMode) ScreenHelp {
	if mode == NetToolWoL {
		return ScreenHelp{
			ScreenTitle: "NET-TOOLS (WOL)",
			Summary: [2]string{
				"Wake-on-LAN magic packet launcher (UDP 9).",
				"Uses saved WoL hosts or cached LAN MACs.",
			},
			Keys: []HelpKeyHint{
				{"F/X", "Select Wake-on-LAN target host", false},
				{"4/Ent", "Send Wake-on-LAN magic packet", true},
				{"5/Tab", "Cycle PING -> HTTP -> DNS -> WOL", true},
				{"Z/C", "Cycle Net-Tool mode prev / next", false},
				{"7 CLR", "Clear Net-Tools output status", true},
				{"Esc/8", "Return to Home Menu", true},
			},
		}
	}
	return ScreenHelp{
		ScreenTitle: "POCKET NET-TOOLS",
		Summary: [2]string{
			"46-key QWERTY TCP Ping, HTTP/TLS & DNS lab.",
			"4 EDIT toggles [TYPE] mode; Enter runs tool.",
		},
		Keys: []HelpKeyHint{
			{"4 EDIT", "Toggle [TYPE] QWERTY target input", true},
			{"Enter", "Run active Ping / HTTP / DNS probe", false},
			{"5/Tab", "Cycle PING -> HTTP -> DNS -> WOL", true},
			{"6 PRST", "Cycle target presets for mode", true},
			{"Z/C", "Cycle Net-Tool mode prev / next", false},
			{"7 CLR", "Clear probe results & sparkline", true},
			{"Esc/8", "Return to Home Menu", true},
		},
	}
}
