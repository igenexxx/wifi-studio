package mcpserver

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"

	"wifi-studio/internal/lanprobe"
	"wifi-studio/internal/wifidrv"
)

const maxAuditPorts = 32

func (s *Server) registerNetTools() {
	s.handlers["wifi_lan_passive"] = s.toolLANPassive
	s.handlers["wifi_lan_scan"] = s.toolLANScan
	s.handlers["wifi_wol_send"] = s.toolWoLSend
	s.handlers["wifi_net_probe"] = s.toolNetProbe
	s.handlers["wifi_captive_check"] = s.toolCaptiveCheck
}

func (s *Server) toolLANPassive(ctx context.Context, _ json.RawMessage) (any, error) {
	hosts, err := s.engine.RefreshLAN(ctx)
	if err != nil {
		return nil, err
	}
	snap := s.engine.Snapshot()
	return map[string]any{
		"host_count":     len(hosts),
		"new_host_count": snap.NewHostCount,
		"arp_spoof":      snap.WIDS.ARPSpoof,
		"gateway_ip":     snap.Adapter.GatewayIP,
		"gateway_mac":    snap.Adapter.GatewayMAC,
		"hosts":          hosts,
	}, nil
}

type hostScanResult struct {
	IP        string                 `json:"ip"`
	OpenCount int                    `json:"open_count"`
	Findings  []lanprobe.PortFinding `json:"findings"`
}

func (s *Server) toolLANScan(ctx context.Context, raw json.RawMessage) (any, error) {
	var args struct {
		IP         string   `json:"ip"`
		Hosts      []string `json:"hosts"`
		Ports      []int    `json:"ports"`
		ConfirmNet bool     `json:"confirm_net"`
	}
	if err := unmarshalArgs(raw, &args); err != nil {
		return nil, err
	}
	if !args.ConfirmNet {
		return nil, fmt.Errorf("confirm_net=true is required to authorize active LAN TCP port scanning")
	}
	ports, err := validatePorts(args.Ports)
	if err != nil {
		return nil, err
	}
	targets := s.resolveLANTargets(ctx, args.IP, args.Hosts)
	if len(targets) == 0 {
		return nil, fmt.Errorf("no target LAN hosts specified or discovered")
	}

	results := make([]hostScanResult, 0, len(targets))
	for _, ip := range targets {
		findings := s.engine.AuditHostPorts(ctx, ip, ports)
		openCnt := 0
		for _, f := range findings {
			if f.Open {
				openCnt++
			}
		}
		results = append(results, hostScanResult{
			IP:        ip,
			OpenCount: openCnt,
			Findings:  findings,
		})
	}
	return map[string]any{
		"scanned_count": len(results),
		"results":       results,
	}, nil
}

func validatePorts(ports []int) ([]int, error) {
	if len(ports) == 0 {
		return nil, nil
	}
	if len(ports) > maxAuditPorts {
		return nil, fmt.Errorf("too many ports (%d); maximum is %d", len(ports), maxAuditPorts)
	}
	out := make([]int, 0, len(ports))
	for _, p := range ports {
		if p < 1 || p > 65535 {
			return nil, fmt.Errorf("invalid TCP port %d (must be 1..65535)", p)
		}
		if !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	return out, nil
}

func (s *Server) resolveLANTargets(ctx context.Context, singleIP string, hostList []string) []string {
	var targets []string
	add := func(ip string) {
		clean := strings.TrimSpace(ip)
		if clean == "" || len(targets) >= maxLANScanHosts || slices.Contains(targets, clean) {
			return
		}
		targets = append(targets, clean)
	}
	add(singleIP)
	for _, h := range hostList {
		add(h)
	}
	if len(targets) > 0 {
		return targets
	}
	hosts, _ := s.engine.RefreshLAN(ctx)
	for _, h := range hosts {
		add(h.IP)
	}
	return targets
}

func (s *Server) toolWoLSend(_ context.Context, raw json.RawMessage) (any, error) {
	var args struct {
		MAC        string `json:"mac"`
		Broadcast  string `json:"broadcast"`
		ConfirmNet bool   `json:"confirm_net"`
	}
	if err := unmarshalArgs(raw, &args); err != nil {
		return nil, err
	}
	if !args.ConfirmNet {
		return nil, fmt.Errorf("confirm_net=true is required to authorize Wake-on-LAN packet transmission")
	}
	if strings.TrimSpace(args.MAC) == "" {
		return nil, fmt.Errorf("mac is required")
	}
	if err := s.engine.SendWakeOnLAN(args.MAC, args.Broadcast); err != nil {
		return nil, err
	}
	bcast := cmp.Or(strings.TrimSpace(args.Broadcast), "255.255.255.255:9")
	return map[string]any{
		"sent":         true,
		"mac":          wifidrv.NormalizeMAC(args.MAC),
		"broadcast":    bcast,
		"packet_bytes": 102,
		"sim_mode":     s.engine.Snapshot().Adapter.IsSim,
	}, nil
}

func (s *Server) toolNetProbe(ctx context.Context, raw json.RawMessage) (any, error) {
	var args struct {
		Target     string `json:"target"`
		Mode       string `json:"mode"`
		Port       int    `json:"port"`
		ConfirmNet bool   `json:"confirm_net"`
	}
	if err := unmarshalArgs(raw, &args); err != nil {
		return nil, err
	}
	if !args.ConfirmNet {
		return nil, fmt.Errorf("confirm_net=true is required to authorize active network probing")
	}
	target := strings.TrimSpace(args.Target)
	if target == "" {
		return nil, fmt.Errorf("target is required")
	}
	if args.Port < 0 || args.Port > 65535 {
		return nil, fmt.Errorf("invalid port %d (must be 0..65535)", args.Port)
	}

	mode := strings.ToLower(strings.TrimSpace(args.Mode))
	switch mode {
	case "ping":
		port := args.Port
		if port == 0 {
			port = 80
		}
		return map[string]any{"mode": mode, "target": target, "result": s.engine.TCPPing(ctx, target, port)}, nil
	case "dns":
		return map[string]any{"mode": mode, "target": target, "result": s.engine.CheckDNS(ctx, target)}, nil
	case "http":
		urlStr := formatProbeURL("http", target, args.Port)
		return map[string]any{"mode": mode, "target": urlStr, "result": s.engine.ProbeHTTPTLS(ctx, urlStr)}, nil
	case "tls":
		urlStr := formatProbeURL("https", target, args.Port)
		return map[string]any{"mode": mode, "target": urlStr, "result": s.engine.ProbeHTTPTLS(ctx, urlStr)}, nil
	default:
		return nil, fmt.Errorf("unsupported mode %q; expected ping|dns|http|tls", args.Mode)
	}
}

func formatProbeURL(scheme, target string, port int) string {
	if strings.Contains(target, "://") {
		return target
	}
	host := target
	if port > 0 && !strings.Contains(target, ":") {
		host = net.JoinHostPort(target, strconv.Itoa(port))
	}
	return scheme + "://" + host
}

func (s *Server) toolCaptiveCheck(ctx context.Context, raw json.RawMessage) (any, error) {
	var args struct {
		ConfirmNet bool `json:"confirm_net"`
	}
	if err := unmarshalArgs(raw, &args); err != nil {
		return nil, err
	}
	if !args.ConfirmNet {
		return nil, fmt.Errorf("confirm_net=true is required to authorize active captive-portal HTTP probe")
	}
	return s.engine.CheckCaptivePortal(ctx), nil
}
