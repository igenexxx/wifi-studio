package wifiengine

import (
	"context"
	"errors"
	"slices"
	"sync"
	"time"

	"wifi-studio/internal/ieparse"
	"wifi-studio/internal/lanprobe"
	"wifi-studio/internal/wifidrv"
	"wifi-studio/internal/wifistore"
)

const lanDiscoveryTimeout = 350 * time.Millisecond

// RefreshLAN refreshes LAN neighbors, merges mDNS/SSDP metadata when non-sim, tags roles, and checks ARP spoofing.
func (e *Engine) RefreshLAN(ctx context.Context) ([]wifidrv.LANHost, error) {
	if e.deps.tr == nil {
		return nil, errors.New("wifiengine: transport unavailable")
	}
	hosts, err := e.deps.tr.LANNeighbors(ctx)
	if err != nil {
		return nil, err
	}

	var arpEntries []lanprobe.ARPEntry
	if !e.deps.tr.IsSim() {
		hosts = e.enrichHostsWithDiscovery(ctx, hosts)
		if parsed, arpErr := lanprobe.ReadARPTable(); arpErr == nil {
			arpEntries = parsed
		}
	} else {
		arpEntries = synthesizeARPEntries(hosts)
	}

	portsCopy := e.snapshotOpenPortsByIP()
	for i := range hosts {
		hosts[i].MAC = wifidrv.NormalizeMAC(hosts[i].MAC)
		if hosts[i].Vendor == "" {
			hosts[i].Vendor = ieparse.LookupOUI(hosts[i].MAC).Vendor
		}
		role := lanprobe.ClassifyHostRole(hosts[i].Vendor, hosts[i].Hostname, hosts[i].Services, portsCopy[hosts[i].IP])
		if hosts[i].IsGateway && role == "[DEV]" {
			role = "[RTR]"
		}
		hosts[i].RoleTag = role
	}

	known := e.knownSnapshot()
	e.mu.Lock()
	e.lan.hosts = hosts
	e.lan.arpEntries = arpEntries
	newAlerts := e.applyDerivedStateLocked(known)
	out := slices.Clone(e.lan.hosts)
	e.mu.Unlock()

	e.persistAlerts(newAlerts)
	return out, nil
}

func (e *Engine) snapshotOpenPortsByIP() map[string][]int {
	e.mu.RLock()
	defer e.mu.RUnlock()
	out := make(map[string][]int, len(e.rf.openPortsByIP))
	for ip, findings := range e.rf.openPortsByIP {
		for _, f := range findings {
			if f.Open {
				out[ip] = append(out[ip], f.Port)
			}
		}
	}
	return out
}

func (e *Engine) enrichHostsWithDiscovery(ctx context.Context, hosts []wifidrv.LANHost) []wifidrv.LANHost {
	var mdnsList []lanprobe.MDNSService
	var ssdpList []lanprobe.SSDPDevice
	var wg sync.WaitGroup
	wg.Go(func() { mdnsList, _ = lanprobe.DiscoverMDNS(ctx, lanDiscoveryTimeout) })
	wg.Go(func() { ssdpList, _ = lanprobe.DiscoverSSDP(ctx, lanDiscoveryTimeout) })
	wg.Wait()

	byIP := make(map[string]int, len(hosts))
	for i, h := range hosts {
		byIP[h.IP] = i
	}
	for _, m := range mdnsList {
		idx, ok := byIP[m.IP]
		if !ok {
			continue
		}
		if hosts[idx].Hostname == "" && m.Host != "" {
			hosts[idx].Hostname = m.Host
		}
		if m.ServiceType != "" && !slices.Contains(hosts[idx].Services, m.ServiceType) {
			hosts[idx].Services = append(hosts[idx].Services, m.ServiceType)
		}
	}
	for _, s := range ssdpList {
		idx, ok := byIP[s.IP]
		if !ok {
			continue
		}
		if hosts[idx].Hostname == "" && s.Server != "" {
			hosts[idx].Hostname = s.Server
		}
		if !slices.Contains(hosts[idx].Services, "_upnp._udp") {
			hosts[idx].Services = append(hosts[idx].Services, "_upnp._udp")
		}
	}
	return hosts
}

func synthesizeARPEntries(hosts []wifidrv.LANHost) []lanprobe.ARPEntry {
	out := make([]lanprobe.ARPEntry, 0, len(hosts))
	for _, h := range hosts {
		if h.IP != "" && h.MAC != "" {
			out = append(out, lanprobe.ARPEntry{IP: h.IP, MAC: h.MAC, Interface: "wlan0", Flags: "0x2"})
		}
	}
	return out
}

func countNewHosts(hosts []wifidrv.LANHost, known wifistore.KnownEnv) int {
	if len(known.TrustedHosts) == 0 {
		return 0
	}
	trusted := make(map[string]struct{}, len(known.TrustedHosts))
	for _, h := range known.TrustedHosts {
		trusted[wifidrv.NormalizeMAC(h.MAC)] = struct{}{}
	}
	n := 0
	for _, h := range hosts {
		if _, ok := trusted[wifidrv.NormalizeMAC(h.MAC)]; !ok {
			n++
		}
	}
	return n
}
