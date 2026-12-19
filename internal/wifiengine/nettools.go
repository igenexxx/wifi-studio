package wifiengine

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"wifi-studio/internal/lanprobe"
	"wifi-studio/internal/wifistore"
)

const (
	defaultPortAuditTimeout = 600 * time.Millisecond
	defaultHTTPProbeTimeout = 3 * time.Second
	defaultDNSCheckTimeout  = 2500 * time.Millisecond
	defaultPingTimeout      = 2 * time.Second
)

// AuditHostPorts sweeps authorized TCP ports on ip and feeds RTSP discoveries back into SpyCam detection.
func (e *Engine) AuditHostPorts(ctx context.Context, ip string, ports []int) []lanprobe.PortFinding {
	ip = strings.TrimSpace(ip)
	if ip == "" {
		return nil
	}
	if len(ports) == 0 {
		ports = lanprobe.DefaultAuditPorts
	}
	var findings []lanprobe.PortFinding
	if e.isSimMode() {
		findings = e.simAuditHostPorts(ip, ports)
	} else {
		findings = lanprobe.AuditHostPorts(ctx, ip, ports, defaultPortAuditTimeout)
	}
	e.mu.Lock()
	e.rf.openPortsByIP[ip] = slices.Clone(findings)
	e.rf.spycam = SweepHiddenCameras(e.rf.aps, e.lan.hosts, e.rf.openPortsByIP)
	e.mu.Unlock()
	return findings
}

func (e *Engine) simAuditHostPorts(ip string, ports []int) []lanprobe.PortFinding {
	openSet := map[int]string{}
	e.mu.RLock()
	for _, h := range e.lan.hosts {
		if h.IP != ip {
			continue
		}
		switch h.RoleTag {
		case "[CAM]":
			openSet[80] = "Hikvision-Webs"
			openSet[554] = "RTSP/1.0"
		case "[RTR]":
			openSet[22] = "OpenSSH"
			openSet[53] = "dnsmasq"
			openSet[80] = "lighttpd"
		case "[PRT]":
			openSet[80] = "HP-HTTP"
			openSet[9100] = "JetDirect"
		case "[IOT]":
			openSet[80] = "ESP-HTTP"
			openSet[1883] = "MQTT"
		default:
			openSet[22] = "OpenSSH"
		}
		break
	}
	e.mu.RUnlock()

	out := make([]lanprobe.PortFinding, 0, len(ports))
	for _, p := range ports {
		banner, open := openSet[p]
		f := lanprobe.PortFinding{Port: p, Service: simPortServiceName(p), Open: open, Banner: banner}
		if open {
			f.Risk = "INFO"
			if p == 23 || p == 554 || p == 8554 {
				f.Risk = "HIGH"
			} else if p == 1883 {
				f.Risk = "WARN"
			}
		}
		out = append(out, f)
	}
	return out
}

func simPortServiceName(port int) string {
	switch port {
	case 22:
		return "SSH"
	case 23:
		return "Telnet"
	case 53:
		return "DNS"
	case 80:
		return "HTTP"
	case 443:
		return "HTTPS"
	case 554:
		return "RTSP"
	case 1883:
		return "MQTT"
	case 8554:
		return "RTSP-Alt"
	case 9100:
		return "JetDirect"
	default:
		return fmt.Sprintf("TCP/%d", port)
	}
}

// ProbeHTTPTLS probes an HTTP/HTTPS endpoint for status, latency, and TLS certificate metadata.
func (e *Engine) ProbeHTTPTLS(ctx context.Context, rawURL string) lanprobe.HTTPProbeResult {
	if e.isSimMode() {
		u := strings.TrimSpace(rawURL)
		if u == "" {
			return lanprobe.HTTPProbeResult{Error: "empty URL"}
		}
		return lanprobe.HTTPProbeResult{
			URL:         u,
			StatusCode:  200,
			LatencyMs:   11.4,
			Server:      "sim-nginx/1.26",
			TLSIssuer:   "Let's Encrypt",
			TLSSubject:  u,
			TLSDaysLeft: 64,
		}
	}
	return lanprobe.ProbeHTTPTLS(ctx, rawURL, defaultHTTPProbeTimeout)
}

// CheckCaptivePortal checks for HTTP captive-portal interception on the active Wi-Fi network.
func (e *Engine) CheckCaptivePortal(ctx context.Context) lanprobe.HTTPProbeResult {
	return lanprobe.CheckCaptivePortalWithConfig(ctx, defaultHTTPProbeTimeout, lanprobe.NetToolsConfig{
		SimMode: e.isSimMode(),
	})
}

// CheckDNS compares system DNS resolution against direct public DNS and updates WIDS DNS-hijack status.
func (e *Engine) CheckDNS(ctx context.Context, domain string) lanprobe.DNSCheckResult {
	target := cmp.Or(strings.TrimSpace(domain), "example.com")
	res := lanprobe.CheckDNSWithConfig(ctx, target, defaultDNSCheckTimeout, lanprobe.NetToolsConfig{
		SimMode: e.isSimMode(),
	})
	e.mu.Lock()
	changed := e.rf.dnsHijack != res.HijackSuspect
	e.rf.dnsHijack = res.HijackSuspect
	e.mu.Unlock()
	if changed {
		e.recomputeDerivedState()
	}
	return res
}

// TCPPing measures non-root TCP connect latency to host:port.
func (e *Engine) TCPPing(ctx context.Context, host string, port int) lanprobe.PingResult {
	host = strings.TrimSpace(host)
	if host == "" {
		return lanprobe.PingResult{Error: "empty host"}
	}
	if e.isSimMode() {
		e.mu.RLock()
		rssi := e.linkMotion.link.RSSI
		e.mu.RUnlock()
		lat := 4.5
		if rssi < -45 {
			lat += float64(-45-rssi) * 0.35
		}
		return lanprobe.PingResult{Host: host, LatencyMs: lat, Reachable: true}
	}
	return lanprobe.TCPPing(ctx, host, port, defaultPingTimeout)
}

// SendWakeOnLAN validates mac and sends a 102-byte WoL magic packet (no-op UDP send in SIM mode).
func (e *Engine) SendWakeOnLAN(mac, broadcast string) error {
	if _, err := lanprobe.BuildWakeOnLANPacket(mac); err != nil {
		return err
	}
	if e.isSimMode() {
		return nil
	}
	return lanprobe.SendWakeOnLAN(mac, broadcast)
}

// SaveWoLHost persists a named Wake-on-LAN target inside KnownEnv.
func (e *Engine) SaveWoLHost(h wifistore.WoLHost) error {
	if e.deps.known == nil {
		return errors.New("wifiengine: known environment store unavailable")
	}
	return e.deps.known.AddWoLHost(h)
}

func (e *Engine) isSimMode() bool {
	return e.deps.tr == nil || e.deps.tr.IsSim()
}
