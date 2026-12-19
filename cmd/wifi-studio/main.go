package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"wifi-studio/internal/runner"
)

func main() {
	var opts runner.Options
	flag.BoolVar(&opts.SimMode, "sim", false, "Run with deterministic synthetic 2.4 GHz Wi-Fi simulator")
	flag.StringVar(&opts.SimScene, "scene", "", "Initial simulator scene (office_mix|evil_twin|hotel_spycam|motion_walk|congested_ch6|clean_home)")
	flag.BoolVar(&opts.MCPMode, "mcp", false, "Run JSON-RPC 2.0 stdio MCP server (must be enabled in Settings)")
	flag.BoolVar(&opts.ProbeMode, "probe", false, "Probe Wi-Fi adapter, live scan, 3-model .czml neural suite, and exit")
	flag.StringVar(&opts.Iface, "iface", "", "Linux Wi-Fi interface name (default wlan0)")
	flag.StringVar(&opts.FBPath, "fb", "", "Framebuffer device path (default /dev/fb0)")
	flag.StringVar(&opts.ConfigPath, "config", "", "Override config.json path")
	flag.Parse()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := runner.Run(ctx, opts); err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		os.Exit(1)
	}
}
