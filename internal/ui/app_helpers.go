package ui

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"math"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"wifi-studio/internal/config"
	"wifi-studio/internal/fb"
	"wifi-studio/internal/input"
	"wifi-studio/internal/wifidrv"
	"wifi-studio/internal/wifiengine"
)

func (a *App) onTabEntered(t Tab) {
	a.RefreshSnapshot()
	switch t {
	case TabSaved:
		a.reloadSaved()
	case TabFoxhunt:
		if a.Foxhunt.TargetBSSID == "" && len(a.snap.APs) > 0 {
			a.lockFoxhuntAP(a.snap.APs[0].BSSID)
		}
	case TabIEForensics:
		if a.IEForensics.TargetBSSID == "" && len(a.snap.APs) > 0 {
			a.IEForensics.TargetBSSID = a.snap.APs[0].BSSID
		}
		a.IEForensics.Scroll = 0
	}
}

func (a *App) requireResearchAck(fn func()) {
	if a.Set.Settings.ResearchAck {
		fn()
		return
	}
	a.Chrome.DisclaimerOpen = true
	a.Chrome.PendingAction = fn
}

func (a *App) handleDisclaimerKey(k input.KeyAction) {
	if k == input.KeyEnter || k == input.KeySoft4 {
		a.Set.Settings.ResearchAck = true
		a.persistSettings()
		if a.engine != nil {
			a.engine.UpdateSettings(a.Set.Settings)
		}
		fn := a.Chrome.PendingAction
		a.Chrome.DisclaimerOpen = false
		a.Chrome.PendingAction = nil
		if fn != nil {
			fn()
		}
		return
	}
	a.Chrome.DisclaimerOpen = false
	a.Chrome.PendingAction = nil
	a.showToast("Action cancelled", fb.ColMuted)
}

func (a *App) showToast(text string, col uint16) {
	a.Chrome.ToastText = text
	a.Chrome.ToastCol = col
	a.Chrome.ToastTicks = toastTicks
}

func (a *App) persistSettings() {
	if a.Set.ConfigPath != "" {
		_ = config.Save(a.Set.ConfigPath, a.Set.Settings)
	}
}

func (a *App) cycleSimScene() {
	if a.engine == nil {
		return
	}
	scenes := wifidrv.AllSimScenes()
	next := scenes[(int(a.snap.SimScene)+1)%len(scenes)]
	a.engine.SetSimScene(next)
	a.WIDS.Dismissed = false
	a.RefreshSnapshot()
	a.showToast("SIM Scene: "+next.String(), fb.ColAmber)
}

func (a *App) exportPCAPToast(name, bssidFilter string) {
	if a.engine == nil {
		return
	}
	p, cnt, err := a.engine.ExportBeaconsPCAP(name, bssidFilter)
	if err != nil {
		a.showToast("PCAP err: "+truncate(err.Error(), 24), fb.ColRed)
		return
	}
	a.showToast(fmt.Sprintf("PCAP %d APs: %s", cnt, truncate(filepath.Base(p), 20)), fb.ColEmerald)
}

func (a *App) reloadSaved() {
	if a.engine == nil {
		return
	}
	items, err := a.engine.ListCaptures()
	if err == nil {
		a.Saved.Items = items
	}
}

func (a *App) findAPByBSSID(bssid string) (wifiengine.APSnapshot, bool) {
	norm := wifidrv.NormalizeMAC(bssid)
	for _, ap := range a.snap.APs {
		if ap.BSSID == norm {
			return ap, true
		}
	}
	return wifiengine.APSnapshot{}, false
}

func (a *App) lockFoxhuntAP(bssid string) {
	norm := wifidrv.NormalizeMAC(bssid)
	if norm == "" {
		return
	}
	a.Foxhunt.TargetBSSID = norm
	if a.engine != nil {
		a.engine.StartFoxhunt(norm)
		a.RefreshSnapshot()
	}
}

func (a *App) tickAudio() {
	if a.Chrome.SimMode {
		return
	}
	if a.Chrome.Tab == TabFoxhunt && a.Set.Settings.GeigerAudio && a.snap.Foxhunt.Kalman.Samples > 0 {
		prox := a.snap.Foxhunt.Kalman.ProximityPct
		ms := max(120, 950-prox*8)
		if time.Since(a.Foxhunt.LastBeepAt) >= time.Duration(ms)*time.Millisecond {
			a.Foxhunt.LastBeepAt = time.Now()
			a.beeper.ClickAsync(prox)
		}
	}
	if a.Set.Settings.MotionAlertSound && a.snap.Motion.Armed {
		st := a.snap.Motion.State
		if (st == wifiengine.MotionStateWalking || st == wifiengine.MotionStateDoor) && time.Since(a.Motion.LastAlertAt) >= 2*time.Second {
			a.Motion.LastAlertAt = time.Now()
			a.beeper.ClickAsync(90)
		}
	}
}

type audioBeeper struct {
	busy atomic.Bool
}

func (b *audioBeeper) ClickAsync(proxPct int) {
	if !b.busy.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer b.busy.Store(false)
		bin, err := exec.LookPath("pw-cat")
		if err != nil {
			return
		}
		freq := 620.0 + float64(max(0, min(100, proxPct)))*11.0
		pcm := synthPipPCM16(16000, freq, 0.035, 0.28)
		ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
		defer cancel()
		cmd := exec.CommandContext(ctx, bin, "--playback", "--raw", "--rate", "16000", "--channels", "1", "--format", "s16", "-")
		cmd.Stdin = bytes.NewReader(pcm)
		_ = cmd.Run()
	}()
}

func synthPipPCM16(sr int, freqHz, durSec, amp float64) []byte {
	n := int(float64(sr) * durSec)
	buf := make([]byte, n*2)
	for i := range n {
		env := math.Sin(math.Pi * float64(i) / float64(max(1, n-1)))
		v := math.Sin(2.0*math.Pi*freqHz*float64(i)/float64(sr)) * amp * env
		s := int16(max(-32767.0, min(32767.0, v*32767.0)))
		binary.LittleEndian.PutUint16(buf[i*2:], uint16(s))
	}
	return buf
}

func rssiCol(rssi int) uint16 {
	switch {
	case rssi >= -55:
		return fb.ColEmerald
	case rssi >= -68:
		return fb.ColCyan
	case rssi >= -78:
		return fb.ColAmber
	default:
		return fb.ColRed
	}
}

func gradeCol(g string) uint16 {
	switch g {
	case "A":
		return fb.ColEmerald
	case "B":
		return fb.ColCyan
	case "C":
		return fb.ColAmber
	default:
		return fb.ColRed
	}
}

func cleanScoreCol(score int) uint16 {
	switch {
	case score >= 75:
		return fb.ColEmerald
	case score >= 45:
		return fb.ColAmber
	default:
		return fb.ColRed
	}
}

func zoneShort(z string) string {
	switch z {
	case wifiengine.ZoneTouch:
		return "TCH"
	case wifiengine.ZoneNear:
		return "NR"
	case wifiengine.ZoneRoom:
		return "RM"
	default:
		return "FR"
	}
}

func zoneCol(z string) uint16 {
	switch z {
	case wifiengine.ZoneTouch:
		return fb.ColEmerald
	case wifiengine.ZoneNear:
		return fb.ColCyan
	case wifiengine.ZoneRoom:
		return fb.ColAmber
	default:
		return fb.ColMuted
	}
}

func severityCol(sev string) uint16 {
	switch sev {
	case "CRITICAL", "HIGH":
		return fb.ColRed
	case "MEDIUM", "WARN":
		return fb.ColAmber
	default:
		return fb.ColCyan
	}
}

func roleTagCol(tag string) uint16 {
	switch tag {
	case "[CAM]":
		return fb.ColRed
	case "[RTR]":
		return fb.ColCyan
	case "[IOT]", "[PRT]":
		return fb.ColAmber
	case "[NAS]", "[TV]":
		return fb.ColMagenta
	default:
		return fb.ColEmerald
	}
}

func shortMLClass(label string) string {
	switch label {
	case "Consumer_Router":
		return "HomeRtr"
	case "Enterprise_AP":
		return "EntAP"
	case "Mesh_Node":
		return "Mesh"
	case "ISP_Gateway":
		return "ISP-GW"
	case "iOS_Hotspot":
		return "iOS-AP"
	case "Android_Hotspot":
		return "Andr-AP"
	case "IP_Camera_NVR":
		return "IP-Cam"
	case "IoT_SoftAP":
		return "IoT-AP"
	case "Printer_Direct":
		return "Printer"
	case "Car_WiFi":
		return "CarWiFi"
	case "Drone_FPV":
		return "Drone"
	case "Rogue_Hostapd":
		return "RogueAP"
	case "Guest_Captive":
		return "GuestAP"
	default:
		return truncate(strings.ReplaceAll(label, "_", " "), 9)
	}
}

// asciiClean maps common Unicode punctuation to 5x7-safe ASCII so no '?' artifacts appear on LCD.
func asciiClean(s string) string {
	if s == "" {
		return ""
	}
	repl := strings.NewReplacer(
		"\u2014", "-",
		"\u2013", "-",
		"\u2192", "->",
		"\u0394", "d",
		"\u2022", "|",
		"\u00b1", "+/-",
		"\u2019", "'",
		"\u2018", "'",
		"\u201c", "\"",
		"\u201d", "\"",
	)
	s = repl.Replace(s)
	var sb strings.Builder
	sb.Grow(len(s))
	for i := range len(s) {
		b := s[i]
		if b >= 0x20 && b <= 0x7E {
			sb.WriteByte(b)
		}
	}
	return sb.String()
}
