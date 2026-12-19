package runner

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"

	"wifi-studio/internal/config"
	"wifi-studio/internal/fb"
	"wifi-studio/internal/input"
	"wifi-studio/internal/mcpserver"
	"wifi-studio/internal/ui"
	"wifi-studio/internal/wifidrv"
	"wifi-studio/internal/wifiengine"
	"wifi-studio/internal/wifiml"
	"wifi-studio/internal/wifistore"
)

// Options configures wifi-studio CLI execution modes and optional DI I/O streams.
type Options struct {
	SimMode    bool
	SimScene   string
	MCPMode    bool
	ProbeMode  bool
	Iface      string
	FBPath     string
	ConfigPath string
	Stdin      io.Reader
	Stdout     io.Writer
	Stderr     io.Writer
}

// Run is the Composition Root wiring config, 3-model .czml suite, transport, engine, UI, and MCP.
func Run(ctx context.Context, opts Options) error {
	stdin, stdout := resolveIO(opts)

	cfgPath, cfg, err := loadRuntimeConfig(opts)
	if err != nil {
		return err
	}

	// Enforce Default-Deny MCP Opt-In Invariant before touching radio or starting background loops.
	if opts.MCPMode {
		if err := mcpserver.CheckOptIn(cfg.MCPEnabled); err != nil {
			return err
		}
	}

	overrideDir, _ := config.ModelsOverrideDir()
	suite, err := wifiml.LoadSuite(overrideDir)
	if err != nil {
		return fmt.Errorf("wifi-studio: load neural suite: %w", err)
	}

	tr := buildTransport(opts, cfg)
	eng, exportsDir := buildEngine(tr, suite, cfg)

	if opts.ProbeMode {
		return runProbe(ctx, stdout, tr, eng, suite, cfg)
	}

	eng.Start(ctx)
	defer eng.Stop()

	if opts.MCPMode {
		srv := mcpserver.NewServer(eng, exportsDir)
		return srv.ServeStdio(ctx, stdin, stdout)
	}

	return runInteractiveUI(ctx, opts, eng, cfg, cfgPath)
}

func resolveIO(opts Options) (io.Reader, io.Writer) {
	stdin := opts.Stdin
	if stdin == nil {
		stdin = os.Stdin
	}
	stdout := opts.Stdout
	if stdout == nil {
		stdout = os.Stdout
	}
	return stdin, stdout
}

func loadRuntimeConfig(opts Options) (string, config.Settings, error) {
	cfgPath := opts.ConfigPath
	if cfgPath == "" {
		var err error
		cfgPath, err = config.DefaultPath()
		if err != nil {
			return "", config.Settings{}, err
		}
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return "", config.Settings{}, err
	}
	if iface := opts.Iface; iface != "" {
		cfg.Interface = iface
		cfg.Sanitize()
	}
	return cfgPath, cfg, nil
}

func buildTransport(opts Options, cfg config.Settings) wifidrv.Transport {
	if opts.SimMode {
		scene := wifidrv.SceneOfficeMix
		if opts.SimScene != "" {
			if parsed, ok := wifidrv.ParseSimScene(opts.SimScene); ok {
				scene = parsed
			}
		}
		return wifidrv.NewSimTransport(scene)
	}
	iface := cmp.Or(opts.Iface, cfg.Interface, config.DefaultInterface)
	return wifidrv.NewLinuxTransport(iface)
}

func buildEngine(tr wifidrv.Transport, suite *wifiml.Suite, cfg config.Settings) (*wifiengine.Engine, string) {
	capDir, _ := config.CapturesDir()
	exportsDir, _ := config.ExportsDir()
	knownPath, _ := config.KnownEnvPath()
	alertsPath, _ := config.AlertsLogPath()
	motionPath, _ := config.MotionLogPath()

	eng := wifiengine.NewEngine(
		tr,
		suite,
		wifistore.NewCaptureStore(capDir),
		wifistore.NewKnownEnvStore(knownPath),
		wifistore.NewAlertLogStore(alertsPath, wifistore.MaxLogEntries),
		wifistore.NewMotionLogStore(motionPath, wifistore.MaxLogEntries),
		exportsDir,
		cfg,
	)
	return eng, exportsDir
}

func runProbe(
	ctx context.Context,
	w io.Writer,
	tr wifidrv.Transport,
	eng *wifiengine.Engine,
	suite *wifiml.Suite,
	cfg config.Settings,
) error {
	adapter, adapterErr := eng.AdapterInfo(ctx)
	link, linkErr := tr.LinkMetrics(ctx)
	aps, scanErr := eng.ScanNow(ctx, false)

	sampleRawIEBytes := 0
	for _, ap := range aps {
		if len(ap.RawIEs) > 0 {
			sampleRawIEBytes = len(ap.RawIEs)
			break
		}
	}
	snap := eng.Snapshot()
	verdict := wifiengine.ComputeHomeVerdict(snap.APs, snap.Channels, snap.WIDS, snap.Hosts, link)

	out := map[string]any{
		"adapter":             adapter,
		"link":                link,
		"scan_ap_count":       len(aps),
		"sample_raw_ie_bytes": sampleRawIEBytes,
		"models":              suite.Infos(),
		"settings":            cfg,
		"verdict":             verdict,
	}
	if adapterErr != nil {
		out["adapter_error"] = adapterErr.Error()
	}
	if linkErr != nil {
		out["link_error"] = linkErr.Error()
	}
	if scanErr != nil {
		out["scan_error"] = scanErr.Error()
	}

	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(out)
}

func runInteractiveUI(
	ctx context.Context,
	opts Options,
	eng *wifiengine.Engine,
	cfg config.Settings,
	cfgPath string,
) error {
	fbPath := cmp.Or(opts.FBPath, "/dev/fb0")
	if opts.SimMode {
		if _, err := os.Stat(fbPath); err != nil {
			fbPath = ""
		}
	}
	canvas, err := fb.NewCanvas(fbPath)
	if err != nil {
		return fmt.Errorf("wifi-studio: open framebuffer %s: %w", fbPath, err)
	}
	defer func() { _ = canvas.Close() }()

	keys := input.StartEvdevReader()
	defer func() { _ = keys.Close() }()

	app := ui.NewApp(eng, canvas, keys, cfg, cfgPath)
	return app.Run(ctx)
}
