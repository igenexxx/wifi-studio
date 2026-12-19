package lanprobe

import (
	"cmp"
	"context"
	"fmt"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultCaptivePortalURL is the standard lightweight HTTP 204 connectivity probe endpoint.
	DefaultCaptivePortalURL = "http://connectivitycheck.gstatic.com/generate_204"
	// DefaultDirectDNSServer is the public direct resolver used to detect local DNS hijacking.
	DefaultDirectDNSServer = "1.1.1.1:53"
)

// DefaultAuditPorts lists high-signal LAN management, camera, IoT, and printer ports.
var DefaultAuditPorts = []int{22, 23, 53, 80, 443, 554, 1883, 7125, 8000, 8080, 8123, 8554, 9100}

// PortFinding captures one TCP port reachability check, optional banner, and risk level.
type PortFinding struct {
	Port    int    `json:"port"`
	Service string `json:"service"`
	Open    bool   `json:"open"`
	Banner  string `json:"banner,omitempty"`
	Risk    string `json:"risk,omitempty"` // "", "INFO", "WARN", "HIGH"
}

// PingResult records one non-root TCP RTT reachability measurement.
type PingResult struct {
	Host      string  `json:"host"`
	LatencyMs float64 `json:"latency_ms,omitzero"`
	Reachable bool    `json:"reachable"`
	Error     string  `json:"error,omitempty"`
}

// NetToolsConfig allows DI/SIM overrides so tests and --sim never require external Internet.
type NetToolsConfig struct {
	CaptivePortalURL string
	DirectDNSServer  string
	HTTPTransport    http.RoundTripper
	SimMode          bool
}

// AuditHostPorts concurrently probes TCP ports on ip and classifies risky services.
func AuditHostPorts(ctx context.Context, ip string, ports []int, timeout time.Duration) []PortFinding {
	if len(ports) == 0 {
		ports = DefaultAuditPorts
	}
	if timeout <= 0 {
		timeout = 600 * time.Millisecond
	}
	results := make([]PortFinding, len(ports))
	var wg sync.WaitGroup
	for i, port := range ports {
		wg.Go(func() {
			results[i] = probeSinglePort(ctx, ip, port, timeout)
		})
	}
	wg.Wait()
	slices.SortFunc(results, func(a, b PortFinding) int {
		return cmp.Compare(a.Port, b.Port)
	})
	return results
}

func probeSinglePort(ctx context.Context, ip string, port int, timeout time.Duration) PortFinding {
	finding := PortFinding{Port: port, Service: knownServiceName(port)}
	dialer := net.Dialer{Timeout: timeout}
	conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(ip, strconv.Itoa(port)))
	if err != nil {
		return finding
	}
	defer func() { _ = conn.Close() }()

	finding.Open = true
	finding.Risk = portRiskLevel(port)
	_ = conn.SetReadDeadline(time.Now().Add(min(timeout, 200*time.Millisecond)))
	var buf [96]byte
	if n, _ := conn.Read(buf[:]); n > 0 {
		finding.Banner = sanitizeBanner(buf[:n])
	}
	return finding
}

func knownServiceName(port int) string {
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
	case 7125:
		return "Moonraker"
	case 8000:
		return "HTTP-Alt"
	case 8080:
		return "HTTP-Proxy"
	case 8123:
		return "HomeAssistant"
	case 8554:
		return "RTSP-Alt"
	case 9100:
		return "JetDirect"
	default:
		return fmt.Sprintf("TCP/%d", port)
	}
}

func portRiskLevel(port int) string {
	switch port {
	case 23, 554, 8554:
		return "HIGH"
	case 1883:
		return "WARN"
	default:
		return "INFO"
	}
}

func sanitizeBanner(b []byte) string {
	out := make([]byte, 0, min(len(b), 64))
	for _, c := range b {
		if c == '\r' || c == '\n' {
			break
		}
		if c >= 0x20 && c <= 0x7E {
			out = append(out, c)
		}
		if len(out) >= 64 {
			break
		}
	}
	return strings.TrimSpace(string(out))
}

// TCPPing measures non-root TCP connect RTT to host:port (defaults to port 80).
func TCPPing(ctx context.Context, host string, port int, timeout time.Duration) PingResult {
	host = strings.TrimSpace(host)
	if host == "" {
		return PingResult{Error: "empty host"}
	}
	if port <= 0 {
		port = 80
	}
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	dialer := net.Dialer{Timeout: timeout}
	start := time.Now()
	conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	lat := float64(time.Since(start).Microseconds()) / 1000.0
	if err != nil {
		return PingResult{Host: host, LatencyMs: lat, Reachable: false, Error: err.Error()}
	}
	_ = conn.Close()
	return PingResult{Host: host, LatencyMs: lat, Reachable: true}
}

// BuildWakeOnLANPacket validates mac and constructs a 102-byte Wake-on-LAN magic packet.
func BuildWakeOnLANPacket(mac string) ([]byte, error) {
	hw, err := net.ParseMAC(strings.TrimSpace(mac))
	if err != nil || len(hw) != 6 {
		return nil, fmt.Errorf("lanprobe: invalid MAC %q", mac)
	}
	pkt := make([]byte, 102)
	for i := range 6 {
		pkt[i] = 0xFF
	}
	for i := range 16 {
		copy(pkt[6+i*6:], hw)
	}
	return pkt, nil
}

// SendWakeOnLAN transmits a 102-byte WoL magic packet via UDP to broadcastAddr (default 255.255.255.255:9).
func SendWakeOnLAN(mac string, broadcastAddr string) error {
	pkt, err := BuildWakeOnLANPacket(mac)
	if err != nil {
		return err
	}
	target := strings.TrimSpace(broadcastAddr)
	if target == "" {
		target = "255.255.255.255:9"
	} else if !strings.Contains(target, ":") {
		target += ":9"
	}
	conn, err := net.DialTimeout("udp4", target, 2*time.Second)
	if err != nil {
		return fmt.Errorf("lanprobe: dial wol %s: %w", target, err)
	}
	defer func() { _ = conn.Close() }()
	if _, err := conn.Write(pkt); err != nil {
		return fmt.Errorf("lanprobe: send wol: %w", err)
	}
	return nil
}
