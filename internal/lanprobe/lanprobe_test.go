package lanprobe

import (
	"bytes"
	"encoding/binary"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func buildMockMDNSResponse() []byte {
	var buf bytes.Buffer
	var hdr [12]byte
	binary.BigEndian.PutUint16(hdr[2:4], 0x8400) // standard response
	binary.BigEndian.PutUint16(hdr[6:8], 1)      // ANCOUNT = 1 (PTR)
	binary.BigEndian.PutUint16(hdr[10:12], 2)    // ARCOUNT = 2 (SRV + A)
	buf.Write(hdr[:])

	writeName := func(n string) {
		for part := range strings.SplitSeq(n, ".") {
			buf.WriteByte(byte(len(part)))
			buf.WriteString(part)
		}
		buf.WriteByte(0)
	}

	// PTR: _rtsp._tcp.local -> cam1._rtsp._tcp.local
	writeName("_rtsp._tcp.local")
	var rr [10]byte
	binary.BigEndian.PutUint16(rr[0:2], dnsTypePTR)
	binary.BigEndian.PutUint16(rr[2:4], 1)
	var rdata bytes.Buffer
	for part := range strings.SplitSeq("cam1._rtsp._tcp.local", ".") {
		rdata.WriteByte(byte(len(part)))
		rdata.WriteString(part)
	}
	rdata.WriteByte(0)
	binary.BigEndian.PutUint16(rr[8:10], uint16(rdata.Len()))
	buf.Write(rr[:])
	buf.Write(rdata.Bytes())

	// SRV: cam1._rtsp._tcp.local -> ipcam.local:554
	writeName("cam1._rtsp._tcp.local")
	var srvData bytes.Buffer
	var srvHdr [6]byte
	binary.BigEndian.PutUint16(srvHdr[4:6], 554)
	srvData.Write(srvHdr[:])
	for part := range strings.SplitSeq("ipcam.local", ".") {
		srvData.WriteByte(byte(len(part)))
		srvData.WriteString(part)
	}
	srvData.WriteByte(0)
	binary.BigEndian.PutUint16(rr[0:2], dnsTypeSRV)
	binary.BigEndian.PutUint16(rr[8:10], uint16(srvData.Len()))
	buf.Write(rr[:])
	buf.Write(srvData.Bytes())

	// A: ipcam.local -> 192.168.1.42
	writeName("ipcam.local")
	binary.BigEndian.PutUint16(rr[0:2], dnsTypeA)
	binary.BigEndian.PutUint16(rr[8:10], 4)
	buf.Write(rr[:])
	buf.Write([]byte{192, 168, 1, 42})

	return buf.Bytes()
}

func TestMDNSAndSSDPDiscoveryOffline(t *testing.T) {
	q := BuildMDNSQuery("_rtsp._tcp.local")
	if len(q) < 20 || binary.BigEndian.Uint16(q[4:6]) != 1 {
		t.Fatalf("unexpected mDNS query len=%d", len(q))
	}

	// Spin up local UDP responder to verify DiscoverMDNSAt end-to-end without network.
	srvConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srvConn.Close() }()
	go func() {
		buf := make([]byte, 512)
		if _, src, err := srvConn.ReadFromUDP(buf); err == nil {
			_, _ = srvConn.WriteToUDP(buildMockMDNSResponse(), src)
		}
	}()

	svcs, err := DiscoverMDNSAt(t.Context(), srvConn.LocalAddr().String(), []string{"_rtsp._tcp.local"}, 250*time.Millisecond)
	if err != nil || len(svcs) != 1 {
		t.Fatalf("DiscoverMDNSAt = (%+v, %v)", svcs, err)
	}
	if svcs[0].IP != "192.168.1.42" || svcs[0].Port != 554 || svcs[0].Host != "ipcam.local" {
		t.Fatalf("unexpected parsed mDNS service: %+v", svcs[0])
	}

	// Malformed cyclic DNS pointer must not infinite loop.
	cyclic := []byte{0, 0, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0xC0, 0x0C}
	if got := ParseMDNSResponse(cyclic, "1.2.3.4"); len(got) != 0 {
		t.Fatalf("expected empty result for cyclic pointer, got %+v", got)
	}

	// SSDP local UDP responder test.
	ssdpConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ssdpConn.Close() }()
	go func() {
		buf := make([]byte, 512)
		if _, src, err := ssdpConn.ReadFromUDP(buf); err == nil {
			resp := "HTTP/1.1 200 OK\r\nSERVER: Linux/5.10 UPnP/1.1 Router/2.0\r\nLOCATION: http://192.168.1.1:1900/desc.xml\r\nUSN: uuid:router-1\r\nST: upnp:rootdevice\r\n\r\n"
			_, _ = ssdpConn.WriteToUDP([]byte(resp), src)
		}
	}()
	devs, err := DiscoverSSDPAt(t.Context(), ssdpConn.LocalAddr().String(), 250*time.Millisecond)
	if err != nil || len(devs) != 1 || devs[0].USN != "uuid:router-1" {
		t.Fatalf("DiscoverSSDPAt = (%+v, %v)", devs, err)
	}
}

func TestARPSpoofAndClassifyHostRole(t *testing.T) {
	arpText := `IP address       HW type     Flags       HW address            Mask     Device
192.168.1.1      0x1         0x2         74:83:c2:aa:bb:cc     *        wlan0
192.168.1.50     0x1         0x2         de:ad:be:ef:00:01     *        wlan0
192.168.1.99     0x1         0x0         00:00:00:00:00:00     *        wlan0`
	entries := ParseProcNetARP(arpText)
	if len(entries) != 2 {
		t.Fatalf("ParseProcNetARP len = %d, want 2", len(entries))
	}

	// Clean baseline -> no alert.
	if a := DetectARPSpoof("192.168.1.1", "74:83:C2:AA:BB:CC", entries); a.Suspected {
		t.Fatalf("unexpected spoof alert on clean ARP: %+v", a)
	}
	// Gateway MAC changed -> spoof suspected!
	if a := DetectARPSpoof("192.168.1.1", "04:D4:C4:11:22:33", entries); !a.Suspected || a.ObservedMAC != "74:83:C2:AA:BB:CC" {
		t.Fatalf("expected MAC-change spoof alert, got %+v", a)
	}
	// Duplicate MAC claiming both gateway and host -> spoof suspected!
	dupEntries := append(entries, ARPEntry{IP: "192.168.1.77", MAC: "74:83:C2:AA:BB:CC"})
	if a := DetectARPSpoof("192.168.1.1", "74:83:C2:AA:BB:CC", dupEntries); !a.Suspected {
		t.Fatalf("expected duplicate-MAC spoof alert, got %+v", a)
	}

	roleCases := []struct {
		vendor, host string
		svcs         []string
		ports        []int
		want         string
	}{
		{"Hikvision", "cam1", nil, []int{554}, "[CAM]"},
		{"HP", "laserjet", []string{"_ipp._tcp"}, []int{9100}, "[PRT]"},
		{"Google", "livingroom-tv", []string{"_googlecast._tcp"}, nil, "[TV]"},
		{"Synology", "diskstation-nas", nil, []int{445, 5000}, "[NAS]"},
		{"Espressif", "esp32-temp", []string{"_esphome._tcp"}, []int{1883}, "[IOT]"},
		{"Ubiquiti", "gateway", nil, []int{53, 443}, "[RTR]"},
		{"Apple", "workstation", nil, []int{22}, "[DEV]"},
	}
	for _, tc := range roleCases {
		if got := ClassifyHostRole(tc.vendor, tc.host, tc.svcs, tc.ports); got != tc.want {
			t.Errorf("ClassifyHostRole(%q,%q) = %q, want %q", tc.vendor, tc.host, got, tc.want)
		}
	}
}

func TestAuditHostPortsAndTCPPing(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_, _ = c.Write([]byte("SSH-2.0-OpenSSH_9.6\r\n"))
			_ = c.Close()
		}
	}()

	openPort := ln.Addr().(*net.TCPAddr).Port
	findings := AuditHostPorts(t.Context(), "127.0.0.1", []int{openPort, 1}, 300*time.Millisecond)
	if len(findings) != 2 {
		t.Fatalf("findings len = %d", len(findings))
	}
	var foundOpen bool
	for _, f := range findings {
		if f.Port == openPort {
			foundOpen = f.Open && strings.Contains(f.Banner, "OpenSSH")
		}
	}
	if !foundOpen {
		t.Fatalf("expected open port with banner, got %+v", findings)
	}

	pingOK := TCPPing(t.Context(), "127.0.0.1", openPort, 500*time.Millisecond)
	if !pingOK.Reachable || pingOK.Error != "" {
		t.Fatalf("TCPPing open port = %+v", pingOK)
	}
	pingEmpty := TCPPing(t.Context(), "", 80, 100*time.Millisecond)
	if pingEmpty.Reachable || pingEmpty.Error == "" {
		t.Fatalf("TCPPing empty host should fail: %+v", pingEmpty)
	}
	if portRiskLevel(23) != "HIGH" || portRiskLevel(554) != "HIGH" || portRiskLevel(1883) != "WARN" {
		t.Fatal("risk classification mismatch for Telnet/RTSP/MQTT")
	}
}

func TestHTTPProbeCaptivePortalDNSAndWoL(t *testing.T) {
	// 1. HTTPS TLS probe against local httptest TLS server.
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "CardputerLab/1.0")
		w.WriteHeader(http.StatusOK)
	}))
	defer tlsSrv.Close()

	res := ProbeHTTPTLSWithTransport(t.Context(), tlsSrv.URL, 2*time.Second, tlsSrv.Client().Transport)
	if res.Error != "" || res.StatusCode != 200 || res.Server != "CardputerLab/1.0" || res.TLSSubject == "" {
		t.Fatalf("ProbeHTTPTLS TLS = %+v", res)
	}

	// 2. Captive portal 204 vs 302 redirect.
	ok204 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer ok204.Close()
	if cp := CheckCaptivePortalWithConfig(t.Context(), time.Second, NetToolsConfig{CaptivePortalURL: ok204.URL}); cp.CaptivePortal || cp.StatusCode != 204 {
		t.Fatalf("204 check = %+v", cp)
	}

	portalSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://hotel-login.local/auth", http.StatusFound)
	}))
	defer portalSrv.Close()
	if cp := CheckCaptivePortalWithConfig(t.Context(), time.Second, NetToolsConfig{CaptivePortalURL: portalSrv.URL}); !cp.CaptivePortal || cp.RedirectURL != "http://hotel-login.local/auth" {
		t.Fatalf("captive redirect check = %+v", cp)
	}
	if simCP := CheckCaptivePortalWithConfig(t.Context(), time.Second, NetToolsConfig{SimMode: true}); simCP.CaptivePortal || simCP.StatusCode != 204 {
		t.Fatalf("SIM captive check = %+v", simCP)
	}

	// 3. DNS hijack logic + SIM mode.
	if !detectDNSHijack([]string{"192.168.1.1"}, []string{"93.184.216.34"}) {
		t.Fatal("private IP hijack should be detected")
	}
	if detectDNSHijack([]string{"93.184.216.34"}, []string{"93.184.216.34"}) {
		t.Fatal("matching IPs must not trigger hijack")
	}
	if simDNS := CheckDNSWithConfig(t.Context(), "example.com", time.Second, NetToolsConfig{SimMode: true}); simDNS.HijackSuspect || len(simDNS.SystemIPs) == 0 {
		t.Fatalf("SIM DNS check = %+v", simDNS)
	}

	// 4. Wake-on-LAN 102-byte magic packet validation and UDP delivery.
	pkt, err := BuildWakeOnLANPacket("AA:BB:CC:DD:EE:FF")
	if err != nil || len(pkt) != 102 {
		t.Fatalf("BuildWakeOnLANPacket = (%d, %v)", len(pkt), err)
	}
	for i := range 6 {
		if pkt[i] != 0xFF {
			t.Fatalf("sync byte %d = 0x%x, want 0xFF", i, pkt[i])
		}
	}
	if _, err := BuildWakeOnLANPacket("not-a-mac"); err == nil {
		t.Fatal("invalid MAC must fail")
	}

	wolRx, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = wolRx.Close() }()
	if err := SendWakeOnLAN("AA:BB:CC:DD:EE:FF", wolRx.LocalAddr().String()); err != nil {
		t.Fatalf("SendWakeOnLAN error: %v", err)
	}
	_ = wolRx.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	gotPkt := make([]byte, 128)
	n, _, err := wolRx.ReadFromUDP(gotPkt)
	if err != nil || n != 102 || !bytes.Equal(gotPkt[:n], pkt) {
		t.Fatalf("received WoL packet mismatch: n=%d err=%v", n, err)
	}

	// Additional edge cases: empty/invalid HTTP URL, DNS hijack prefix checks, SSDP invalid response, nil resolver.
	if r := ProbeHTTPTLS(t.Context(), "", time.Second); r.Error == "" {
		t.Fatal("empty URL must return error")
	}
	if r := ProbeHTTPTLS(t.Context(), "://bad", time.Second); r.Error == "" {
		t.Fatal("malformed URL must return error")
	}
	if r := CheckDNSWithConfig(t.Context(), "", time.Second, NetToolsConfig{}); r.Error == "" {
		t.Fatal("empty domain must return error")
	}
	if r := CheckDNSWithResolvers(t.Context(), "example.com", nil, nil, 100*time.Millisecond); r.Error == "" {
		t.Fatal("nil resolvers must return error")
	}
	if detectDNSHijack([]string{"93.184.216.34"}, []string{"93.184.100.1"}) {
		t.Fatal("same /16 CDN prefix should not be flagged as hijack")
	}
	if !detectDNSHijack([]string{"198.51.100.5"}, []string{"93.184.216.34"}) {
		t.Fatal("unrelated /16 prefixes should be flagged as hijack")
	}
	if _, ok := ParseSSDPResponse([]byte("garbage"), "1.2.3.4"); ok {
		t.Fatal("invalid SSDP response should return false")
	}
	if s := string(BuildSSDPMSearch("", 0)); !strings.Contains(s, "ssdp:all") {
		t.Fatalf("default SSDP search mismatch: %q", s)
	}
	for _, p := range DefaultAuditPorts {
		if knownServiceName(p) == "" {
			t.Errorf("empty service name for port %d", p)
		}
	}
}
