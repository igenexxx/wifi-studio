package ui

import (
	"context"
	"fmt"
	"strings"
	"time"

	"wifi-studio/internal/fb"
	"wifi-studio/internal/input"
	"wifi-studio/internal/wifistore"
)

var (
	pingPresets = []string{"192.168.1.1", "1.1.1.1", "8.8.8.8"}
	httpPresets = []string{"https://example.com", "http://192.168.1.1", "https://cloudflare.com"}
	dnsPresets  = []string{"example.com", "cloudflare.com", "github.com"}
)

func (a *App) isNetToolsEditing() bool {
	a.NetTools.mu.Lock()
	defer a.NetTools.mu.Unlock()
	return a.NetTools.EditMode
}

func (a *App) handleNetToolsEvent(ctx context.Context, ev input.KeyEvent) {
	a.NetTools.mu.Lock()
	switch ev.TextNav {
	case input.KeyBack:
		if a.NetTools.TargetBuf != "" {
			a.NetTools.TargetBuf = ""
		} else {
			a.NetTools.EditMode = false
		}
		a.NetTools.mu.Unlock()
		return
	case input.KeyTab:
		a.NetTools.EditMode = false
		a.NetTools.mu.Unlock()
		a.showToast("[KEYS] Softkeys active", fb.ColAmber)
		return
	case input.KeyEnter:
		a.NetTools.EditMode = false
		a.NetTools.mu.Unlock()
		a.triggerActiveNetTool(ctx)
		return
	case input.KeyDel:
		if len(a.NetTools.TargetBuf) > 0 {
			a.NetTools.TargetBuf = a.NetTools.TargetBuf[:len(a.NetTools.TargetBuf)-1]
		}
		a.NetTools.mu.Unlock()
		return
	}
	if ev.Rune >= 0x20 && ev.Rune <= 0x7E && len(a.NetTools.TargetBuf) < 38 {
		a.NetTools.TargetBuf += string(ev.Rune)
	}
	a.NetTools.mu.Unlock()
}

func (a *App) handleNetToolsKey(ctx context.Context, k input.KeyAction) {
	a.NetTools.mu.Lock()
	mode := a.NetTools.Mode
	a.NetTools.mu.Unlock()

	switch k {
	case input.KeyTab, input.KeySoft5, input.KeyRight:
		a.cycleNetToolMode(1)
	case input.KeyLeft:
		a.cycleNetToolMode(-1)
	case input.KeyUp:
		if mode == NetToolWoL {
			targets := a.wolTargets()
			if len(targets) > 0 {
				a.NetTools.mu.Lock()
				a.NetTools.WoLCursor = (a.NetTools.WoLCursor + len(targets) - 1) % len(targets)
				a.NetTools.mu.Unlock()
			}
		}
	case input.KeyDown:
		if mode == NetToolWoL {
			targets := a.wolTargets()
			if len(targets) > 0 {
				a.NetTools.mu.Lock()
				a.NetTools.WoLCursor = (a.NetTools.WoLCursor + 1) % len(targets)
				a.NetTools.mu.Unlock()
			}
		}
	case input.KeySoft4:
		if mode == NetToolWoL {
			a.triggerActiveNetTool(ctx)
			return
		}
		a.NetTools.mu.Lock()
		a.NetTools.EditMode = !a.NetTools.EditMode
		ed := a.NetTools.EditMode
		a.NetTools.mu.Unlock()
		if ed {
			a.showToast("[TYPE] QWERTY target edit (Enter=RUN)", fb.ColCyan)
		}
	case input.KeyEnter:
		a.triggerActiveNetTool(ctx)
	case input.KeySoft6:
		a.cycleNetToolPreset()
	case input.KeySoft7:
		a.NetTools.mu.Lock()
		a.NetTools.PingHistory = nil
		a.NetTools.LastPing = nil
		a.NetTools.LastHTTP = nil
		a.NetTools.LastDNS = nil
		a.NetTools.WoLStatus = ""
		a.NetTools.mu.Unlock()
		a.showToast("Net-Tools output cleared", fb.ColMuted)
	case input.KeySoft8:
		a.SetTab(TabHome)
	}
}

func (a *App) cycleNetToolMode(dir int) {
	a.NetTools.mu.Lock()
	a.NetTools.Mode = NetToolMode((int(a.NetTools.Mode) + 4 + dir) % 4)
	a.NetTools.EditMode = false
	a.NetTools.PresetIdx = 0
	a.NetTools.TargetBuf = a.defaultTargetForMode(a.NetTools.Mode)
	mode := a.NetTools.Mode
	a.NetTools.mu.Unlock()
	a.showToast("Net-Tool: "+mode.Label(), fb.ColCyan)
}

func (a *App) defaultTargetForMode(m NetToolMode) string {
	switch m {
	case NetToolHTTPTLS:
		return httpPresets[0]
	case NetToolDNS:
		return dnsPresets[0]
	default:
		if a.snap.Adapter.GatewayIP != "" {
			return a.snap.Adapter.GatewayIP
		}
		return pingPresets[0]
	}
}

func (a *App) cycleNetToolPreset() {
	a.NetTools.mu.Lock()
	defer a.NetTools.mu.Unlock()
	var list []string
	switch a.NetTools.Mode {
	case NetToolHTTPTLS:
		list = httpPresets
	case NetToolDNS:
		list = dnsPresets
	case NetToolPing:
		list = pingPresets
	default:
		return
	}
	a.NetTools.PresetIdx = (a.NetTools.PresetIdx + 1) % len(list)
	a.NetTools.TargetBuf = list[a.NetTools.PresetIdx]
}

func (a *App) triggerActiveNetTool(ctx context.Context) {
	a.requireResearchAck(func() {
		a.executeNetToolAsync(ctx)
	})
}

func (a *App) executeNetToolAsync(ctx context.Context) {
	if a.engine == nil {
		return
	}
	a.NetTools.mu.Lock()
	if a.NetTools.Running {
		a.NetTools.mu.Unlock()
		return
	}
	mode := a.NetTools.Mode
	target := strings.TrimSpace(a.NetTools.TargetBuf)
	wolCur := a.NetTools.WoLCursor
	a.NetTools.Running = true
	a.NetTools.mu.Unlock()

	if mode == NetToolWoL {
		a.sendSelectedWoL(wolCur)
		return
	}

	go func() {
		tctx, cancel := context.WithTimeout(ctx, 4*time.Second)
		defer cancel()
		switch mode {
		case NetToolPing:
			res := a.engine.TCPPing(tctx, target, 80)
			a.NetTools.mu.Lock()
			a.NetTools.LastPing = &res
			if res.Reachable {
				a.NetTools.PingHistory = append(a.NetTools.PingHistory, float32(res.LatencyMs))
				if len(a.NetTools.PingHistory) > 36 {
					a.NetTools.PingHistory = a.NetTools.PingHistory[len(a.NetTools.PingHistory)-36:]
				}
			}
			a.NetTools.Running = false
			a.NetTools.mu.Unlock()
		case NetToolHTTPTLS:
			res := a.engine.ProbeHTTPTLS(tctx, target)
			a.NetTools.mu.Lock()
			a.NetTools.LastHTTP = &res
			a.NetTools.Running = false
			a.NetTools.mu.Unlock()
		case NetToolDNS:
			res := a.engine.CheckDNS(tctx, target)
			a.NetTools.mu.Lock()
			a.NetTools.LastDNS = &res
			a.NetTools.Running = false
			a.NetTools.mu.Unlock()
		}
	}()
}

func (a *App) sendSelectedWoL(wolCur int) {
	targets := a.wolTargets()
	a.NetTools.mu.Lock()
	a.NetTools.Running = false
	a.NetTools.mu.Unlock()
	if len(targets) == 0 {
		a.showToast("No WoL hosts available", fb.ColAmber)
		return
	}
	t := targets[wolCur%len(targets)]
	if err := a.engine.SendWakeOnLAN(t.MAC, t.BroadcastIP); err != nil {
		a.NetTools.mu.Lock()
		a.NetTools.WoLStatus = "ERR: " + err.Error()
		a.NetTools.mu.Unlock()
		a.showToast("WoL failed", fb.ColRed)
		return
	}
	a.NetTools.mu.Lock()
	a.NetTools.WoLStatus = fmt.Sprintf("Magic packet sent to %s (%s)", t.Name, t.MAC)
	a.NetTools.mu.Unlock()
	a.showToast("WoL sent -> "+truncate(t.Name, 18), fb.ColEmerald)
}

func (a *App) wolTargets() []wifistore.WoLHost {
	if len(a.snap.KnownEnv.WoLHosts) > 0 {
		return a.snap.KnownEnv.WoLHosts
	}
	var out []wifistore.WoLHost
	for _, h := range a.snap.Hosts {
		if h.MAC == "" {
			continue
		}
		nm := h.Hostname
		if nm == "" {
			nm = h.Vendor
		}
		if nm == "" {
			nm = h.IP
		}
		out = append(out, wifistore.WoLHost{Name: nm, MAC: h.MAC, BroadcastIP: "255.255.255.255"})
	}
	return out
}
