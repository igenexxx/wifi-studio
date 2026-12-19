package lanprobe

import (
	"cmp"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

// HTTPProbeResult captures HTTP status, TLS certificate health, and captive-portal state.
type HTTPProbeResult struct {
	URL           string  `json:"url"`
	StatusCode    int     `json:"status_code,omitzero"`
	LatencyMs     float64 `json:"latency_ms,omitzero"`
	Server        string  `json:"server,omitempty"`
	TLSIssuer     string  `json:"tls_issuer,omitempty"`
	TLSSubject    string  `json:"tls_subject,omitempty"`
	TLSDaysLeft   int     `json:"tls_days_left,omitzero"`
	CaptivePortal bool    `json:"captive_portal,omitzero"`
	RedirectURL   string  `json:"redirect_url,omitempty"`
	Error         string  `json:"error,omitempty"`
}

// DNSCheckResult compares system DNS resolution against a direct public resolver.
type DNSCheckResult struct {
	Domain        string   `json:"domain"`
	SystemIPs     []string `json:"system_ips,omitempty"`
	DirectIPs     []string `json:"direct_ips,omitempty"`
	LatencyMs     float64  `json:"latency_ms,omitzero"`
	HijackSuspect bool     `json:"hijack_suspect,omitzero"`
	Error         string   `json:"error,omitempty"`
}

// ProbeHTTPTLS performs an HTTP/HTTPS probe capturing status, latency, and TLS cert metadata.
func ProbeHTTPTLS(ctx context.Context, rawURL string, timeout time.Duration) HTTPProbeResult {
	return ProbeHTTPTLSWithTransport(ctx, rawURL, timeout, nil)
}

// ProbeHTTPTLSWithTransport performs ProbeHTTPTLS with an injectable http.RoundTripper.
func ProbeHTTPTLSWithTransport(ctx context.Context, rawURL string, timeout time.Duration, rt http.RoundTripper) HTTPProbeResult {
	target := strings.TrimSpace(rawURL)
	if target == "" {
		return HTTPProbeResult{Error: "empty URL"}
	}
	if !strings.Contains(target, "://") {
		target = "http://" + target
	}
	parsed, err := url.Parse(target)
	if err != nil || parsed.Host == "" {
		return HTTPProbeResult{URL: target, Error: "invalid URL"}
	}
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	if rt == nil {
		rt = &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, // intentional: inspect expired/self-signed certs
		}
	}
	client := &http.Client{
		Timeout:   timeout,
		Transport: rt,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return HTTPProbeResult{URL: target, Error: err.Error()}
	}
	req.Header.Set("User-Agent", "wifi-studio/1.0")

	start := time.Now()
	resp, err := client.Do(req)
	latency := float64(time.Since(start).Microseconds()) / 1000.0
	if err != nil {
		return HTTPProbeResult{URL: target, LatencyMs: latency, Error: err.Error()}
	}
	defer func() { _ = resp.Body.Close() }()

	res := HTTPProbeResult{
		URL:        target,
		StatusCode: resp.StatusCode,
		LatencyMs:  latency,
		Server:     resp.Header.Get("Server"),
	}
	if loc := resp.Header.Get("Location"); loc != "" {
		res.RedirectURL = loc
		if locURL, err := url.Parse(loc); err == nil && locURL.Host != "" && !strings.EqualFold(locURL.Host, parsed.Host) {
			res.CaptivePortal = true
		}
	}
	if resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
		cert := resp.TLS.PeerCertificates[0]
		res.TLSIssuer = cmp.Or(cert.Issuer.CommonName, cert.Issuer.String())
		res.TLSSubject = cmp.Or(cert.Subject.CommonName, cert.Subject.String())
		res.TLSDaysLeft = int(time.Until(cert.NotAfter).Hours() / 24)
	}
	return res
}

// CheckCaptivePortal tests connectivitycheck.gstatic.com/generate_204 for captive-portal interception.
func CheckCaptivePortal(ctx context.Context, timeout time.Duration) HTTPProbeResult {
	return CheckCaptivePortalWithConfig(ctx, timeout, NetToolsConfig{})
}

// CheckCaptivePortalWithConfig runs captive-portal detection with DI/SIM hooks.
func CheckCaptivePortalWithConfig(ctx context.Context, timeout time.Duration, cfg NetToolsConfig) HTTPProbeResult {
	if cfg.SimMode {
		return HTTPProbeResult{
			URL:           cmp.Or(cfg.CaptivePortalURL, DefaultCaptivePortalURL),
			StatusCode:    204,
			LatencyMs:     14.2,
			CaptivePortal: false,
		}
	}
	endpoint := cmp.Or(cfg.CaptivePortalURL, DefaultCaptivePortalURL)
	res := ProbeHTTPTLSWithTransport(ctx, endpoint, timeout, cfg.HTTPTransport)
	if res.Error == "" && res.StatusCode != http.StatusNoContent {
		res.CaptivePortal = true
	}
	return res
}

// CheckDNS resolves domain through system DNS and 1.1.1.1:53 to spot local DNS hijacking.
func CheckDNS(ctx context.Context, domain string, timeout time.Duration) DNSCheckResult {
	return CheckDNSWithConfig(ctx, domain, timeout, NetToolsConfig{})
}

// CheckDNSWithConfig resolves domain using injectable resolver settings or SIM output.
func CheckDNSWithConfig(ctx context.Context, domain string, timeout time.Duration, cfg NetToolsConfig) DNSCheckResult {
	domain = strings.TrimSpace(domain)
	if domain == "" {
		return DNSCheckResult{Error: "empty domain"}
	}
	if cfg.SimMode {
		return DNSCheckResult{
			Domain:    domain,
			SystemIPs: []string{"93.184.216.34"},
			DirectIPs: []string{"93.184.216.34"},
			LatencyMs: 9.8,
		}
	}
	if timeout <= 0 {
		timeout = 2500 * time.Millisecond
	}
	directAddr := cmp.Or(cfg.DirectDNSServer, DefaultDirectDNSServer)
	directRes := &net.Resolver{
		PreferGo: true,
		Dial: func(dctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: timeout}).DialContext(dctx, "udp", directAddr)
		},
	}
	return CheckDNSWithResolvers(ctx, domain, net.DefaultResolver, directRes, timeout)
}

// CheckDNSWithResolvers compares two net.Resolver instances for DNS hijack detection.
func CheckDNSWithResolvers(ctx context.Context, domain string, sysRes, directRes *net.Resolver, timeout time.Duration) DNSCheckResult {
	qctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	start := time.Now()
	sysIPs, sysErr := lookupSortedIPv4(qctx, sysRes, domain)
	lat := float64(time.Since(start).Microseconds()) / 1000.0
	dirIPs, dirErr := lookupSortedIPv4(qctx, directRes, domain)

	res := DNSCheckResult{
		Domain:    domain,
		SystemIPs: sysIPs,
		DirectIPs: dirIPs,
		LatencyMs: lat,
	}
	if sysErr != nil && dirErr != nil {
		res.Error = sysErr.Error()
		return res
	}
	res.HijackSuspect = detectDNSHijack(sysIPs, dirIPs)
	return res
}

func lookupSortedIPv4(ctx context.Context, r *net.Resolver, domain string) ([]string, error) {
	if r == nil {
		return nil, errors.New("nil resolver")
	}
	addrs, err := r.LookupIP(ctx, "ip4", domain)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(addrs))
	for _, ip := range addrs {
		if v4 := ip.To4(); v4 != nil {
			s := v4.String()
			if !slices.Contains(out, s) {
				out = append(out, s)
			}
		}
	}
	slices.Sort(out)
	return out, nil
}

func detectDNSHijack(sysIPs, directIPs []string) bool {
	if len(sysIPs) == 0 || len(directIPs) == 0 {
		return false
	}
	for _, sip := range sysIPs {
		if slices.Contains(directIPs, sip) {
			return false
		}
	}
	for _, sip := range sysIPs {
		ip := net.ParseIP(sip)
		if ip != nil && (ip.IsPrivate() || ip.IsLoopback() || ip.IsUnspecified()) {
			return true
		}
	}
	for _, sip := range sysIPs {
		sNet := ipv4Prefix16(sip)
		for _, dip := range directIPs {
			if sNet != "" && sNet == ipv4Prefix16(dip) {
				return false
			}
		}
	}
	return true
}

func ipv4Prefix16(ipStr string) string {
	ip := net.ParseIP(ipStr).To4()
	if ip == nil {
		return ""
	}
	return fmt.Sprintf("%d.%d", ip[0], ip[1])
}
