package lanprobe

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"strings"
	"time"
)

const (
	mdnsMulticastAddr = "224.0.0.251:5353"
	ssdpMulticastAddr = "239.255.255.250:1900"
	dnsTypeA          = 1
	dnsTypePTR        = 12
	dnsTypeSRV        = 33
	maxDNSJumps       = 16
)

// DefaultMDNSQueries enumerates high-signal LAN service types probed via mDNS.
var DefaultMDNSQueries = []string{
	"_services._dns-sd._udp.local",
	"_http._tcp.local",
	"_ssh._tcp.local",
	"_rtsp._tcp.local",
	"_esphome._tcp.local",
	"_googlecast._tcp.local",
	"_airplay._tcp.local",
	"_ipp._tcp.local",
}

// MDNSService describes one mDNS/DNS-SD record discovered on the local LAN.
type MDNSService struct {
	Name        string `json:"name"`
	ServiceType string `json:"service_type"`
	Host        string `json:"host,omitempty"`
	IP          string `json:"ip,omitempty"`
	Port        int    `json:"port,omitzero"`
}

// SSDPDevice describes one UPnP/SSDP responder discovered via multicast M-SEARCH.
type SSDPDevice struct {
	IP       string `json:"ip"`
	Server   string `json:"server,omitempty"`
	Location string `json:"location,omitempty"`
	USN      string `json:"usn,omitempty"`
	ST       string `json:"st,omitempty"`
}

// BuildMDNSQuery encodes an RFC 6762 PTR query packet for service (e.g. "_http._tcp.local").
func BuildMDNSQuery(service string) []byte {
	var buf bytes.Buffer
	var hdr [12]byte
	binary.BigEndian.PutUint16(hdr[4:6], 1) // QDCOUNT = 1
	buf.Write(hdr[:])
	for label := range strings.SplitSeq(strings.TrimSuffix(service, "."), ".") {
		if len(label) == 0 || len(label) > 63 {
			continue
		}
		buf.WriteByte(byte(len(label)))
		buf.WriteString(label)
	}
	buf.WriteByte(0)
	var tail [4]byte
	binary.BigEndian.PutUint16(tail[0:2], dnsTypePTR)
	binary.BigEndian.PutUint16(tail[2:4], 0x0001) // IN class
	buf.Write(tail[:])
	return buf.Bytes()
}

// ParseMDNSResponse extracts PTR, SRV, and A records from a raw DNS/mDNS response packet.
func ParseMDNSResponse(pkt []byte, srcIP string) []MDNSService {
	if len(pkt) < 12 {
		return nil
	}
	qdCount := int(binary.BigEndian.Uint16(pkt[4:6]))
	anCount := int(binary.BigEndian.Uint16(pkt[6:8]))
	nsCount := int(binary.BigEndian.Uint16(pkt[8:10]))
	arCount := int(binary.BigEndian.Uint16(pkt[10:12]))

	off := 12
	for range qdCount {
		var ok bool
		_, off, ok = readDNSName(pkt, off, 0)
		if !ok || off+4 > len(pkt) {
			return nil
		}
		off += 4
	}

	var out []MDNSService
	hostIPs := map[string]string{}
	srvTargets := map[string]struct {
		host string
		port int
	}{}

	for range anCount + nsCount + arCount {
		name, next, ok := readDNSName(pkt, off, 0)
		if !ok || next+10 > len(pkt) {
			break
		}
		rrType := binary.BigEndian.Uint16(pkt[next : next+2])
		rdLen := int(binary.BigEndian.Uint16(pkt[next+8 : next+10]))
		rdataOff := next + 10
		if rdataOff+rdLen > len(pkt) {
			break
		}
		off = rdataOff + rdLen

		switch rrType {
		case dnsTypePTR:
			if target, _, ok := readDNSName(pkt, rdataOff, 0); ok {
				out = append(out, MDNSService{Name: target, ServiceType: name, IP: srcIP})
			}
		case dnsTypeSRV:
			if rdLen >= 6 {
				port := int(binary.BigEndian.Uint16(pkt[rdataOff+4 : rdataOff+6]))
				if target, _, ok := readDNSName(pkt, rdataOff+6, 0); ok {
					srvTargets[strings.ToLower(name)] = struct {
						host string
						port int
					}{host: target, port: port}
				}
			}
		case dnsTypeA:
			if rdLen == 4 {
				ip := net.IPv4(pkt[rdataOff], pkt[rdataOff+1], pkt[rdataOff+2], pkt[rdataOff+3]).String()
				hostIPs[strings.ToLower(name)] = ip
			}
		}
	}

	for i := range out {
		if srv, ok := srvTargets[strings.ToLower(out[i].Name)]; ok {
			out[i].Host = srv.host
			out[i].Port = srv.port
			if ip, ok := hostIPs[strings.ToLower(srv.host)]; ok {
				out[i].IP = ip
			}
		}
	}
	return out
}

func readDNSName(pkt []byte, off, depth int) (string, int, bool) {
	if depth > maxDNSJumps || off < 0 || off >= len(pkt) {
		return "", 0, false
	}
	var labels []string
	cur := off
	jumped := false
	nextOff := off
	for cur < len(pkt) {
		ln := int(pkt[cur])
		if ln == 0 {
			if !jumped {
				nextOff = cur + 1
			}
			return strings.Join(labels, "."), nextOff, true
		}
		if (ln & 0xC0) == 0xC0 {
			if cur+1 >= len(pkt) {
				return "", 0, false
			}
			ptr := int(binary.BigEndian.Uint16(pkt[cur:cur+2]) & 0x3FFF)
			if !jumped {
				nextOff = cur + 2
			}
			suffix, _, ok := readDNSName(pkt, ptr, depth+1)
			if !ok {
				return "", 0, false
			}
			if suffix != "" {
				labels = append(labels, suffix)
			}
			return strings.Join(labels, "."), nextOff, true
		}
		cur++
		if cur+ln > len(pkt) {
			return "", 0, false
		}
		labels = append(labels, string(pkt[cur:cur+ln]))
		cur += ln
		if !jumped {
			nextOff = cur
		}
	}
	return "", 0, false
}

// DiscoverMDNS probes the local LAN for common DNS-SD services via non-root UDP multicast.
func DiscoverMDNS(ctx context.Context, timeout time.Duration) ([]MDNSService, error) {
	return DiscoverMDNSAt(ctx, mdnsMulticastAddr, DefaultMDNSQueries, timeout)
}

// DiscoverMDNSAt sends mDNS queries to targetAddr (injectable for offline tests) and collects replies.
func DiscoverMDNSAt(ctx context.Context, targetAddr string, queries []string, timeout time.Duration) ([]MDNSService, error) {
	if timeout <= 0 {
		timeout = 800 * time.Millisecond
	}
	dst, err := net.ResolveUDPAddr("udp4", targetAddr)
	if err != nil {
		return nil, fmt.Errorf("lanprobe: resolve mdns %s: %w", targetAddr, err)
	}
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		return nil, fmt.Errorf("lanprobe: listen mdns udp: %w", err)
	}
	defer func() { _ = conn.Close() }()

	deadline := time.Now().Add(timeout)
	if ctxDead, ok := ctx.Deadline(); ok && ctxDead.Before(deadline) {
		deadline = ctxDead
	}
	_ = conn.SetDeadline(deadline)

	for _, q := range queries {
		_, _ = conn.WriteToUDP(BuildMDNSQuery(q), dst)
	}
	var out []MDNSService
	seen := map[string]struct{}{}
	buf := make([]byte, 2048)
	for ctx.Err() == nil {
		n, src, err := conn.ReadFromUDP(buf)
		if err != nil {
			break
		}
		for _, svc := range ParseMDNSResponse(buf[:n], src.IP.String()) {
			key := svc.IP + "|" + svc.ServiceType + "|" + svc.Name
			if _, dup := seen[key]; !dup {
				seen[key] = struct{}{}
				out = append(out, svc)
			}
		}
	}
	return out, nil
}

// BuildSSDPMSearch builds an RFC-compliant UPnP SSDP M-SEARCH datagram.
func BuildSSDPMSearch(st string, mx int) []byte {
	if st == "" {
		st = "ssdp:all"
	}
	if mx <= 0 {
		mx = 1
	}
	return fmt.Appendf(nil, "M-SEARCH * HTTP/1.1\r\nHOST: %s\r\nMAN: \"ssdp:discover\"\r\nMX: %d\r\nST: %s\r\n\r\n", ssdpMulticastAddr, mx, st)
}

// ParseSSDPResponse parses a raw SSDP HTTP response into SSDPDevice.
func ParseSSDPResponse(raw []byte, srcIP string) (SSDPDevice, bool) {
	text := string(raw)
	upper := strings.ToUpper(text)
	if !strings.Contains(upper, "HTTP/1.1") && !strings.Contains(upper, "NOTIFY") {
		return SSDPDevice{}, false
	}
	dev := SSDPDevice{IP: srcIP}
	for line := range strings.SplitSeq(text, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), ":")
		if !ok {
			continue
		}
		val := strings.TrimSpace(v)
		switch strings.ToUpper(strings.TrimSpace(k)) {
		case "SERVER":
			dev.Server = val
		case "LOCATION":
			dev.Location = val
		case "USN":
			dev.USN = val
		case "ST", "NT":
			dev.ST = val
		}
	}
	return dev, dev.Server != "" || dev.Location != "" || dev.USN != ""
}

// DiscoverSSDP runs a non-root UPnP SSDP M-SEARCH scan on 239.255.255.250:1900.
func DiscoverSSDP(ctx context.Context, timeout time.Duration) ([]SSDPDevice, error) {
	return DiscoverSSDPAt(ctx, ssdpMulticastAddr, timeout)
}

// DiscoverSSDPAt sends an SSDP M-SEARCH datagram to targetAddr and collects replies.
func DiscoverSSDPAt(ctx context.Context, targetAddr string, timeout time.Duration) ([]SSDPDevice, error) {
	if timeout <= 0 {
		timeout = 800 * time.Millisecond
	}
	dst, err := net.ResolveUDPAddr("udp4", targetAddr)
	if err != nil {
		return nil, fmt.Errorf("lanprobe: resolve ssdp %s: %w", targetAddr, err)
	}
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		return nil, fmt.Errorf("lanprobe: listen ssdp udp: %w", err)
	}
	defer func() { _ = conn.Close() }()

	deadline := time.Now().Add(timeout)
	if ctxDead, ok := ctx.Deadline(); ok && ctxDead.Before(deadline) {
		deadline = ctxDead
	}
	_ = conn.SetDeadline(deadline)
	_, _ = conn.WriteToUDP(BuildSSDPMSearch("ssdp:all", 1), dst)

	var out []SSDPDevice
	seen := map[string]struct{}{}
	buf := make([]byte, 2048)
	for ctx.Err() == nil {
		n, src, err := conn.ReadFromUDP(buf)
		if err != nil {
			break
		}
		if dev, ok := ParseSSDPResponse(buf[:n], src.IP.String()); ok {
			key := dev.IP + "|" + dev.USN + "|" + dev.Location
			if _, dup := seen[key]; !dup {
				seen[key] = struct{}{}
				out = append(out, dev)
			}
		}
	}
	return out, nil
}
