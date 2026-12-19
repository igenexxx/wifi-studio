package main

import (
	"context"
	"flag"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"math"
	"os"
	"path/filepath"
	"time"

	"wifi-studio/internal/config"
	"wifi-studio/internal/fb"
	"wifi-studio/internal/input"
	"wifi-studio/internal/wifidrv"
	"wifi-studio/internal/wifiengine"
	"wifi-studio/internal/wifiml"
	"wifi-studio/internal/wifistore"
	"wifi-studio/internal/ui"
)

func main() {
	outDir := flag.String("out", "assets/screenshots", "Output directory for 12 320x170 screenshots")
	iconPath := flag.String("icon", "assets/images/wifi-studio-icon.png", "Output path for 256x256 icon PNG")
	flag.Parse()

	if err := run(*outDir, *iconPath); err != nil {
		fmt.Fprintf(os.Stderr, "shots: %v\n", err)
		os.Exit(1)
	}
}

func run(outDir, iconPath string) error {
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return err
	}
	if iconPath != "" {
		if err := os.MkdirAll(filepath.Dir(iconPath), 0o755); err != nil {
			return err
		}
		if err := writeIcon(iconPath); err != nil {
			return err
		}
		fmt.Printf("wrote %s\n", iconPath)
	}

	suite, err := wifiml.LoadSuite("")
	if err != nil {
		return err
	}
	tmp, err := os.MkdirTemp("", "wifi-studio-shots-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)

	sim := wifidrv.NewSimTransport(wifidrv.SceneOfficeMix)
	captures := wifistore.NewCaptureStore(filepath.Join(tmp, "captures"))
	known := wifistore.NewKnownEnvStore(filepath.Join(tmp, "known_env.json"))
	alerts := wifistore.NewAlertLogStore(filepath.Join(tmp, "alerts.jsonl"), 50)
	motionLog := wifistore.NewMotionLogStore(filepath.Join(tmp, "motion_log.jsonl"), 50)
	cfg := config.DefaultSettings()
	cfg.ResearchAck = true

	eng := wifiengine.NewEngine(sim, suite, captures, known, alerts, motionLog, filepath.Join(tmp, "exports"), cfg)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	eng.Start(ctx)
	defer eng.Stop()

	canvas, err := fb.NewCanvas("")
	if err != nil {
		return err
	}
	app := ui.NewApp(eng, canvas, nil, cfg, filepath.Join(tmp, "config.json"))
	waitLinkSamples(eng, 18, 2200*time.Millisecond)
	_, _ = eng.ScanNow(ctx, false)
	_, _ = eng.RefreshLAN(ctx)
	app.RefreshSnapshot()

	type shotSpec struct {
		name  string
		setup func()
	}
	shots := []shotSpec{
		{"home", func() {
			eng.SetSimScene(wifidrv.SceneOfficeMix)
			app.Set.Settings.ExpertMode = false
			app.Home.Cursor = 0
			app.SetTab(ui.TabHome)
		}},
		{"missions", func() {
			eng.SetSimScene(wifidrv.SceneHotelSpyCam)
			eng.AuditHostPorts(ctx, "172.16.0.42", []int{80, 554})
			app.Set.Settings.ExpertMode = false
			app.SetTab(ui.TabMissions)
			app.Missions.Cursor = 3
			app.HandleKey(ctx, input.KeyEnter)
			time.Sleep(120 * time.Millisecond)
			app.RefreshSnapshot()
		}},
		{"spectrum", func() {
			eng.SetSimScene(wifidrv.SceneOfficeMix)
			app.Set.Settings.ExpertMode = false
			app.Spectrum.Mode = ui.SpecBellCurves
			app.SetTab(ui.TabSpectrum)
		}},
		{"radar", func() {
			eng.SetSimScene(wifidrv.SceneOfficeMix)
			app.Set.Settings.ExpertMode = false
			app.Radar.Filter = ui.FilterAll
			app.Radar.Cursor = 0
			app.SetTab(ui.TabRadar)
		}},
		{"radar_actions", func() {
			eng.SetSimScene(wifidrv.SceneOfficeMix)
			app.Set.Settings.ExpertMode = false
			app.SetTab(ui.TabRadar)
			app.Radar.Cursor = 0
			app.HandleKey(ctx, input.KeyEnter)
		}},
		{"ie_forensics", func() {
			eng.SetSimScene(wifidrv.SceneOfficeMix)
			app.Set.Settings.ExpertMode = true
			app.IEForensics.TargetBSSID = "74:83:C2:AA:BB:01"
			app.IEForensics.ShowAudit = false
			app.SetTab(ui.TabIEForensics)
		}},
		{"wids", func() {
			eng.SetSimScene(wifidrv.SceneEvilTwinAttack)
			app.Set.Settings.ExpertMode = true
			app.WIDS.Dismissed = false
			app.WIDS.Cursor = 0
			app.SetTab(ui.TabWIDS)
		}},
		{"link", func() {
			eng.SetSimScene(wifidrv.SceneOfficeMix)
			waitLinkSamples(eng, 20, 2200*time.Millisecond)
			app.Set.Settings.ExpertMode = false
			app.SetTab(ui.TabLink)
			app.HandleKey(ctx, input.KeySoft4) // Probe GW RTT, Captive Portal, DNS
			time.Sleep(150 * time.Millisecond)
			app.RefreshSnapshot()
		}},
		{"motion", func() {
			eng.SetSimScene(wifidrv.SceneMotionTripwireWalk)
			eng.SetMotionArmed(true)
			waitLinkSamples(eng, 36, 3800*time.Millisecond)
			eng.CalibrateMotion()
			waitLinkSamples(eng, 46, 1200*time.Millisecond)
			app.Set.Settings.ExpertMode = true
			app.Motion.CrowdSubTab = false
			app.SetTab(ui.TabMotion)
		}},
		{"lan", func() {
			eng.SetSimScene(wifidrv.SceneOfficeMix)
			eng.SetMotionArmed(false)
			app.Set.Settings.ExpertMode = true
			app.LAN.Cursor = 0
			app.SetTab(ui.TabLAN)
		}},
		{"heatmap", func() {
			eng.ResetHeatmap()
			surveyScenes := []struct {
				room  string
				scene wifidrv.SimScene
			}{
				{"Living", wifidrv.SceneCleanHome},
				{"Desk", wifidrv.SceneOfficeMix},
				{"Bedroom", wifidrv.SceneEvilTwinAttack},
				{"Kitchen", wifidrv.SceneMotionTripwireWalk},
				{"Balcony", wifidrv.SceneCongestedCh6},
			}
			for _, st := range surveyScenes {
				eng.SetSimScene(st.scene)
				eng.RecordRoomSample(ctx, st.room)
			}
			eng.SetSimScene(wifidrv.SceneOfficeMix)
			app.Set.Settings.ExpertMode = true
			app.SetTab(ui.TabHeatmap)
		}},
		{"nettools", func() {
			eng.SetSimScene(wifidrv.SceneOfficeMix)
			app.Set.Settings.ExpertMode = true
			app.SetTab(ui.TabNetTools)
			app.HandleKey(ctx, input.KeyTab) // Switch to HTTP/TLS mode
			app.HandleKey(ctx, input.KeyEnter)
			time.Sleep(120 * time.Millisecond)
			app.RefreshSnapshot()
		}},
	}

	for _, sh := range shots {
		sh.setup()
		app.RefreshSnapshot()
		app.Chrome.ToastTicks = 0
		app.Render(canvas)
		p := filepath.Join(outDir, sh.name+".png")
		if err := canvas.SavePNG(p, 1); err != nil {
			return err
		}
		fmt.Printf("wrote %s\n", p)
	}
	return nil
}

func waitLinkSamples(eng *wifiengine.Engine, target int, maxWait time.Duration) {
	deadline := time.Now().Add(maxWait)
	for time.Now().Before(deadline) {
		if len(eng.Snapshot().LinkHistory) >= target {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func writeIcon(path string) error {
	const sz = 256
	img := image.NewRGBA(image.Rect(0, 0, sz, sz))
	bg := color.RGBA{11, 17, 23, 255}
	surface := color.RGBA{18, 26, 35, 255}
	bdr := color.RGBA{30, 41, 59, 255}
	cyan := color.RGBA{0, 217, 255, 255}
	emerald := color.RGBA{16, 225, 145, 255}
	amber := color.RGBA{245, 158, 11, 255}

	for y := range sz {
		for x := range sz {
			img.SetRGBA(x, y, bg)
		}
	}
	// Subtle dark panel + 4px border frame.
	for y := 16; y < sz-16; y++ {
		for x := 16; x < sz-16; x++ {
			img.SetRGBA(x, y, surface)
		}
	}
	for i := 12; i < sz-12; i++ {
		for t := range 4 {
			img.SetRGBA(i, 12+t, bdr)
			img.SetRGBA(i, sz-13-t, bdr)
			img.SetRGBA(12+t, i, bdr)
			img.SetRGBA(sz-13-t, i, bdr)
		}
	}

	// Three crisp concentric Wi-Fi radar arcs centered at (128, 146).
	drawWiFiArc(img, 128, 146, 36, 9, emerald)
	drawWiFiArc(img, 128, 146, 66, 10, cyan)
	drawWiFiArc(img, 128, 146, 96, 10, cyan)
	drawDisc(img, 128, 146, 13, emerald)

	// Sleek 2.4 GHz parabolic bell-curve spectrum along bottom (y = 224).
	drawIconBell(img, 88, 224, 52, 42, amber)
	drawIconBell(img, 168, 224, 54, 52, cyan)
	drawIconBell(img, 128, 224, 58, 62, emerald)

	f, err := os.Create(path)
	if err != nil {
		return err
	}
	if err := png.Encode(f, img); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

func drawWiFiArc(img *image.RGBA, cx, cy, radius, thick int, col color.RGBA) {
	rMin := float64(radius) - float64(thick)/2.0
	rMax := float64(radius) + float64(thick)/2.0
	for y := cy - radius - thick; y <= cy; y++ {
		for x := cx - radius - thick; x <= cx+radius+thick; x++ {
			if x < 16 || x >= 240 || y < 16 || y >= 240 {
				continue
			}
			dx := float64(x - cx)
			dy := float64(y - cy)
			dist := math.Hypot(dx, dy)
			if dist < rMin || dist > rMax {
				continue
			}
			ang := math.Atan2(-dy, dx) // upward is +pi/2
			if ang >= math.Pi*0.24 && ang <= math.Pi*0.76 {
				img.SetRGBA(x, y, col)
			}
		}
	}
}

func drawDisc(img *image.RGBA, cx, cy, r int, col color.RGBA) {
	for dy := -r; dy <= r; dy++ {
		for dx := -r; dx <= r; dx++ {
			if dx*dx+dy*dy <= r*r {
				img.SetRGBA(cx+dx, cy+dy, col)
			}
		}
	}
}

func drawIconBell(img *image.RGBA, cx, baseY, halfW, height int, col color.RGBA) {
	fill := color.RGBA{col.R / 5, col.G / 5, col.B / 5, 255}
	for dx := -halfW; dx <= halfW; dx++ {
		u := float64(dx) / float64(halfW)
		h := int(math.Round(float64(height) * (1.0 - u*u)))
		px := cx + dx
		if px < 18 || px >= 238 {
			continue
		}
		topY := baseY - h
		for py := topY + 4; py <= baseY; py++ {
			img.SetRGBA(px, py, fill)
		}
		for t := range 4 {
			if topY+t <= baseY {
				img.SetRGBA(px, topY+t, col)
			}
		}
	}
}
