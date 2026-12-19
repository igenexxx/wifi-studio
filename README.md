# WiFi Studio (`wifi-studio` v0.1.1) — 2.4 GHz Wi-Fi Engineering, WIDS, LAN Recon & EDC Sensing Lab for CardputerZero

A pure-Go (`CGO_ENABLED=0`) **non-root 2.4 GHz Wi-Fi engineering, Wireless Intrusion Detection (WIDS), LAN/IoT reconnaissance, and Everyday-Carry (EDC) RF sensing studio** built for **M5Stack CardputerZero** (`320×170` RGB565 LCD, `fi.w1.wpa_supplicant1` D-Bus `netdev`, `/proc/net/wireless`, and unprivileged Linux sockets).

Combines **6 Guided Quick Missions**, a **22 MHz Bell-Curve Channel Planner (`1 / 6 / 11`)**, **802.11 Beacon IE Forensics & Security Grade (`A–F`)**, **SHA-256 `IEFingerprintHash` Evil-Twin WIDS**, **1D-Kalman RSSI Foxhunt**, **Through-Wall Wi-Fi `MotionTripwire`**, **`CrowdPulse`**, **`HiddenCameraSweep`**, **`RoomHeatmap`**, **LAN/IoT Recon (`mDNS`, `SSDP`, ARP-Spoof, authorized TCP ports, Wake-on-LAN)**, Wireshark RadioTap `.pcap` export, an embedded **3-model Pure-Go INT8 `.czml` Neural Suite (`WiFiAPNet-1D`, `WiFiMotionNet-1D`, `WiFiThreatAE`)**, `radio-bridge` `StudioWiFi` triggers, and an **opt-in 24-tool MCP server**.

> **Authorized Research & Network Testing Disclaimer**: Active LAN host/port sweeps, RTSP/ONVIF hidden-camera probes, Ping/DNS/TLS diagnostics, Captive Portal checks, and Wake-on-LAN magic packets are intended strictly for **authorized network engineering, privacy auditing, and testing on networks and devices you own or have written permission to inspect**. Active network tools require in-app Disclaimer acknowledgement (`ResearchAck`) and explicit `confirm_net: true` in MCP and `radio-bridge`.

See the interactive step-by-step guides, 2.4 GHz / 802.11 IE / Fresnel-zone theory, 3-model Neural Suite architecture, and live browser **Bell-Curve Planner / IE Dissector / Motion Tripwire Lab** in **[../learning-portal/](../learning-portal/)**.

---

## On-Device 3-Model INT8 `.czml` Neural Suite (`0 allocs/op`)

All three neural models are trained offline with PyTorch Quantization-Aware Training (QAT, `DynActQ`), compiled in via `//go:embed`, SHA-256 verified on load, bit-exact with the Python INT8 reference (`<= 1e-4`), and execute at **`0 B/op, 0 allocs/op`** using pre-allocated Go workspaces on CardputerZero's ARM Cortex-A53:

| Model | `.czml` Domain | Architecture & Input | Purpose |
| --- | --- | --- | --- |
| **`WiFiAPNet-1D`** | Domain `14` | Raw-IE Tag 1D-CNN + Tabular RF/Security Fusion | Classifies 2.4 GHz AP hardware & ecosystem archetypes (Enterprise AP, Consumer Router, Mesh Node, Mobile Hotspot, IoT/ESP SoftAP, Hidden IP Cam, Rogue `hostapd`, Printer/Appliance) + **16D SupCon embedding** for vendor/clone correlation. |
| **`WiFiMotionNet-1D`** | Domain `15` | 10 Hz Dilated 1D-TCN (`d = 1, 2, 4`) over rolling RSSI + TX retry trajectories | Powers **Through-Wall `MotionTripwire`** without CSI monitor-mode hacks — classifies `Still_Room`, `Human_Walk`, `Door_Event`, and `RF_Interference`. |
| **`WiFiThreatAE`** | Domain `16` | Unsupervised Symmetric INT8 Autoencoder over AP IE/RF feature manifold | Computes calibrated reconstruction error **`AnomalyZ >= 3.2σ`** to flag **Evil-Twin** clones and rogue SoftAPs with per-feature `FaultReason` attribution (`IE Structure Drift`, `Security Downgrade`, `Beacon/Timing Anomaly`, `Vendor/OUI Mismatch`). |

- **Hot-Swap Model Overrides**: Drop custom SHA-256-verified `.czml` files into `~/.config/wifi-studio/models/` (`wifi_ap_v1.czml`, `wifi_motion_v1.czml`, `wifi_threat_ae_v1.czml`) to override embedded weights without recompiling (safe automatic fallback on mismatch).

---

## Features

### Simple Mode (7 Everyday Screens + 6 Guided Quick Missions)
1. **Quick Missions (6 Guided 3-Step Wizards)**:
   - **Check Room for Hidden Cameras (`HiddenCameraSweep`)**: Correlates 2.4 GHz SoftAP OUIs (Espressif, Tuya, Hikvision, Dahua, HiSilicon), minimal beacon IE footprints, and optional authorized LAN mDNS/SSDP/RTSP (`554`)/ONVIF checks into a ranked `SPYCAM_SUSPECT` report.
   - **Find Best Wi-Fi Channel**: Sweeps all 2.4 GHz APs, models 22 MHz DSSS/OFDM channel overlap + BSS Load airtime (`IE 0x0B`), and recommends the cleanest non-overlapping channel (`1 / 6 / 11`) using **`ChannelBellScore` (`0–100`)**.
   - **Audit My Wi-Fi Router**: Dissects 802.11 Beacon IEs (`RSN`, `WPA3-SAE`, `PMF 802.11w`, `WPS TLV`, `802.11k/v/r`) into a bold **`WiFiSecurityGrade (A–F)`** scorecard with one-press RadioTap `.pcap` export.
   - **Check for Evil Twin / Rogue AP**: Verifies SSID/BSSID consistency against `IEFingerprintHash` (SHA-256) baselines and **`WiFiThreatAE`** (`AnomalyZ >= 3.2σ`).
   - **Set Up Through-Wall Motion Tripwire**: Calibrates a 6-second still-room baseline on your connected AP (`/proc/net/wireless`) and arms **`MotionTripwire`** + **`WiFiMotionNet-1D`** at 10 Hz.
   - **Learn My Room (Baseline)**: Snapshots familiar ambient APs and LAN hosts to `~/.config/wifi-studio/known_env.json` (`0600`) so Radar's **`NEW ONLY`** filter highlights unfamiliar arrivals immediately.
2. **2.4 GHz Bell-Curve Spectrum & Channel Planner**: Plots live overlapping parabolic 22 MHz spectral curves across Channels `1–13`, overlays `1 / 6 / 11` reference markers, and scores co-channel + adjacent-channel interference (`ChannelBellScore`).
3. **Wi-Fi Radar & Smart Action Sheet**: Live non-root `wpa_supplicant1` AP list showing RSSI, channel, **`WiFiSecurityGrade (A–F)`**, **`WiFiAPNet-1D`** tag, red **`[ANOM]`** `WiFiThreatAE` badge, and **`[NEW]`** baseline badge. Press **`Enter`** to open the context-aware **Smart Action Sheet** (Foxhunt, IE Forensics, Security Audit, Pin WIDS Baseline, Export PCAP).
4. **RSSI Foxhunt (1D-Kalman Geiger)**: Zero-alloc 1D Kalman filter + Log-Distance Path Loss meter estimate, `CLOSER / FARTHER / STEADY` trend, 60-sample sparkline, and optional audio Geiger ticks (`OFF` by default).
5. **Link Health & Captive Portal**: Monitors active `wlan0` RSSI, bitrate, TX retry ratio, link quality, gateway RTT, DNS latency, and HTTP `204` captive-portal redirect status.
6. **Saved & Exports**: Sandboxed management of Wireshark RadioTap `.pcap`, `.wifijson` snapshots, and `RoomHeatmap` files under `~/wifi-studio/exports/` (`0600`).
7. **Settings**: Simple/Expert Mode toggle, scan interval, `MotionTripwire` sensitivity, WIDS `AnomalyZ` threshold, Geiger sound, KnownEnv reset, and **MCP Server (`--mcp`, disabled by default)**.

### Expert Mode (+6 Engineering & Unusual EDC Labs)
8. **802.11 Beacon IE Forensics**: Deep `BeaconIEInfo` TLV viewer (`0x00 SSID`, `0x03 DS`, `0x0B BSS Load`, `0x2D HT`, `0x30 RSN/WPA3/PMF`, `0x7F Ext Caps`, `0xDD Vendor/WPS`) plus live SHA-256 **`IEFingerprintHash`** diffing.
9. **Evil-Twin WIDS & Rogue Monitor**: Real-time Evil-Twin, security-downgrade, and IE-structure drift detector backed by `WiFiThreatAE` and persistent JSONL incident logging (`~/wifi-studio/alerts.jsonl`).
10. **LAN & IoT Recon + Wake-on-LAN**: Passive mDNS (`224.0.0.251:5353`), SSDP (`239.255.255.250:1900`), `/proc/net/arp` **ARP-Spoof duplicate-MAC detector**, authorized bounded TCP service discovery (HTTP/HTTPS/SSH/RTSP/ONVIF/MQTT), and confirmation-gated **Wake-on-LAN** UDP magic packet sender.
11. **Motion Tripwire & Crowd Pulse**: Live 10 Hz Fresnel-zone multipath RSSI + TX retry oscilloscope with **`WiFiMotionNet-1D`** probability bars (`Still_Room`, `Human_Walk`, `Door_Event`, `RF_Interference`) paired with **`CrowdPulse`** ambient BSSID churn and BSS Load station density.
12. **Room Heatmap Mapper (`RoomHeatmap`)**: Multi-point spatial walkthrough recorder placing `(x, y)` RSSI / link-quality pins across a room grid and exporting portable JSON/CSV heatmaps.
13. **Net-Tools Lab**: Non-root Ping RTT, DNS lookup timing, HTTP/Captive-Portal redirect check, TLS certificate expiry & cipher suite inspector, and Wake-on-LAN launcher.

---

## Controls (`320×170` CardputerZero)

| Key | Action |
| --- | --- |
| `F` / `X` | Move up / down (navigate Home, Missions, Radar, IE tags, LAN hosts, Smart Action Sheet, or Heatmap Y-axis) |
| `Z` / `C` | Adjust values / switch target channel or AP / move Heatmap X-axis |
| `Tab` | Switch sub-tabs (e.g., `MotionTripwire / CrowdPulse`, `Passive LAN / Active Recon`, `Channel 1-13 / 1-6-11`) |
| `Enter` | Open screen / launch Quick Mission / open Radar **Smart Action Sheet** / record Heatmap point / trigger action |
| `Esc` | Back (closes Smart Action Sheet or exits active mission cleanly; on Home exits app) |
| `4`..`8` | Bottom softkeys aligned above physical keys `4`–`8` (context-sensitive per screen) |
| `H` / `Q` / `R` | **Context-Aware Help (`H`)** for the active screen & sub-state (cyan `4..8` softkey badges, amber hotkey badges, auto-paginated) / Quit immediately / Cycle `--sim` demo scenario |

---

## Opt-In MCP Server (`--mcp` over SSH) & `radio-bridge`

Disabled by default (`mcp_enabled: false` in `~/.config/wifi-studio/config.json`). Enable **MCP Server (`--mcp`)** inside **Settings**, then connect an AI agent over SSH:

```bash
ssh zhenya@cardputerzero /usr/share/APPLaunch/bin/wifi-studio --mcp
```

### Exposed MCP Tools (24)

| Group | Tool Name | Key Parameters & Safety Gates | Description |
| --- | --- | --- | --- |
| **Discovery & Spectrum** | `wifi_status` | *(none)* | Interface/SIM state, link summary, loaded `.czml` models & SHA-256 digests |
| | `wifi_scan_snapshot` | `filter`, `sort` | Live 2.4 GHz AP scan with `WiFiSecurityGrade`, `WiFiAPNet-1D` class, `IEFingerprintHash` |
| | `wifi_ap_inspect` | `bssid` | Full `BeaconIEInfo` tag dump, RSN/PMF/WPS flags, BSS Load, `WiFiThreatAE` Z-score |
| | `wifi_ap_actions` | `bssid` | Ranked context-aware Smart Action Sheet recommendations for an AP |
| | `wifi_channel_audit` | *(none)* | 22 MHz `ChannelBellScore` (`0–100`) across Ch `1–13` + optimal `1 / 6 / 11` recommendation |
| | `wifi_foxhunt_sample` | `bssid` | 1D-Kalman filtered RSSI, Path-Loss distance estimate, `CLOSER`/`FARTHER`/`STEADY` trend |
| **Security, WIDS & ML** | `wifi_security_audit` | `bssid` | Plain-English `WiFiSecurityGrade (A–F)`, findings, and remediation advice |
| | `wifi_wids_status` | `limit` | Evil-Twin `IEFingerprintHash` drift alerts, security downgrades, `alerts.jsonl` feed |
| | `wifi_threat_scan` | `min_z` (default `3.2`) | Unsupervised `WiFiThreatAE` scan flagging Evil-Twin / rogue AP suspects & `fault_reason` |
| | `wifi_ap_classify` | `bssid` | `WiFiAPNet-1D` archetype probabilities + 16D L2-normalized SupCon embedding |
| | `wifi_motion_assess` | *(none)* | Live 10 Hz `MotionTripwire` Fresnel variance + `WiFiMotionNet-1D` state probabilities |
| **EDC Sensing & Link** | `wifi_link_health` | *(none)* | Active `wlan0` RSSI, bitrate, TX retry ratio, gateway RTT, captive-portal status |
| | `wifi_crowd_pulse` | *(none)* | Ambient BSSID churn rate and aggregated BSS Load (`IE 0x0B`) station occupancy |
| | `wifi_hidden_camera_sweep` | `include_lan`, **`confirm_net: true`** (if LAN) | `HiddenCameraSweep` SoftAP OUI/IE + authorized LAN RTSP/ONVIF `SPYCAM_SUSPECT` audit |
| | `wifi_heatmap_sample` | `action` (`status\|record\|clear`), `x`, `y`, **`confirm: true`** (for `clear`) | Multi-point `RoomHeatmap` grid recording & summary |
| | `wifi_env_learn` | `action` (`status\|learn\|clear`), **`confirm: true`** (for `clear`) | Manage `~/.config/wifi-studio/known_env.json` (`0600`) room baseline |
| **LAN & Active Net-Tools** | `wifi_lan_passive` | *(none)* | Passive `/proc/net/arp`, ARP-Spoof duplicate-MAC detector, mDNS & SSDP hosts |
| | `wifi_lan_scan` | `cidr` / `hosts`, **`confirm_net: true`** | Authorized bounded TCP service probe (HTTP/SSH/RTSP/ONVIF/MQTT) |
| | `wifi_wol_send` | `mac`, `broadcast`, **`confirm_net: true`** | Sends UDP port 9 Wake-on-LAN magic packet (`FF×6 + MAC×16`) |
| | `wifi_net_probe` | `target`, `mode` (`ping\|dns\|http\|tls`), **`confirm_net: true`** | Non-root Ping RTT, DNS timing, HTTP status, or TLS cert/cipher check |
| | `wifi_captive_check` | **`confirm_net: true`** | Detects hotel/public Wi-Fi captive-portal redirects via HTTP `204` probe |
| **Exports & Storage** | `wifi_export_pcap` | `name`, `bssid` | Exports Wireshark-native RadioTap + 802.11 Beacon `.pcap` to `~/wifi-studio/exports/` |
| | `wifi_captures_list` | *(none)* | Lists sandboxed `.pcap`, `.wifijson`, and heatmap files in `~/wifi-studio/exports/` |
| | `wifi_captures_delete` | `name`, **`confirm: true`** | Sandboxed deletion strictly inside `~/wifi-studio/exports/` |

### `radio-bridge` Integration (`StudioWiFi`)

`wifi-studio` is registered as `StudioWiFi ("wifi-studio")` in `radio-bridge`:
- **Match fields**: `wifi_ssid`, `wifi_bssid`, `wifi_event` (`EVIL_TWIN`, `MOTION_DETECTED`, `NEW_LAN_HOST`, `SPYCAM_SUSPECT`).
- **Allowlisted actions**: `wifi_export_pcap` (non-TX), `wifi_channel_audit` (non-TX), and `wifi_wol_send` (requires `confirm_tx: true`, automatically injects `confirm_net: true`).

---

## Build & Deploy

```bash
cd wifi-studio
go test -race -cover ./...
bash scripts/build_deb.sh
# Install on CardputerZero (non-root execution via APPLaunch):
scp dist/wifi-studio_0.1.1-1_arm64.deb zhenya@cardputerzero:/tmp/
ssh zhenya@cardputerzero "sudo dpkg -i /tmp/wifi-studio_0.1.1-1_arm64.deb"
```
