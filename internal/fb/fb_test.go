package fb

import (
	"image/png"
	"os"
	"path/filepath"
	"testing"
)

func TestRGB565AndWaterfallColor(t *testing.T) {
	px := RGB565(0xFF, 0x00, 0x00)
	rgba := RGB565ToRGBA(px)
	if rgba.R != 255 || rgba.G != 0 || rgba.B != 0 || rgba.A != 255 {
		t.Fatalf("RGB565ToRGBA red = %+v", rgba)
	}
	if WaterfallColor(-0.5) != ColBg {
		t.Fatalf("WaterfallColor(-0.5) != ColBg")
	}
	if WaterfallColor(1.5) != RGB565(0xff, 0xf5, 0xc0) {
		t.Fatalf("WaterfallColor(1.5) mismatch")
	}
	if WaterfallColor(0.5) == ColBg {
		t.Fatalf("WaterfallColor(0.5) should not equal background")
	}
}

func TestCanvasPrimitivesAndClipping(t *testing.T) {
	c, err := NewCanvas("")
	if err != nil {
		t.Fatalf("NewCanvas headless error: %v", err)
	}
	defer func() { _ = c.Close() }()
	if err := c.Flush(); err != nil {
		t.Fatalf("headless Flush error: %v", err)
	}

	c.Clear(ColBg)
	// Out-of-bounds operations must not panic.
	c.SetPixel(-5, -5, ColCyan)
	c.SetPixel(ScreenW+5, ScreenH+5, ColCyan)
	if c.PixelAt(-1, 0) != 0 || c.PixelAt(ScreenW, 0) != 0 {
		t.Fatal("out-of-bounds PixelAt should return 0")
	}

	c.FillRect(10, 10, 20, 15, ColSurface)
	if c.PixelAt(15, 15) != ColSurface {
		t.Fatal("FillRect pixel not set")
	}
	c.FillRect(10, 10, 0, 5, ColRed) // zero width no-op
	c.DrawRect(10, 10, 20, 15, ColCyan)
	if c.PixelAt(10, 10) != ColCyan || c.PixelAt(29, 24) != ColCyan {
		t.Fatal("DrawRect border missing")
	}
	c.DrawRect(0, 0, -1, 5, ColRed)
	c.HLine(0, -1, 10, ColRed)
	c.VLine(-1, 0, 10, ColRed)

	c.DrawLine(5, 5, 25, 12, ColEmerald)
	c.DrawLine(25, 12, 5, 5, ColEmerald)
	if c.PixelAt(5, 5) != ColEmerald || c.PixelAt(25, 12) != ColEmerald {
		t.Fatal("DrawLine endpoints missing")
	}

	c.DrawText(4, 4, "WiFi\nOK!", ColFg, 0) // scale 0 clamps to 1
	c.DrawTextCentered(160, 40, "STUDIO", ColAmber, 2)
	if Glyph5x7(0xFF) != Glyph5x7('?') {
		t.Fatal("unknown glyph must fallback to '?'")
	}
}

func TestWiFiWidgetsBellSparklineBadge(t *testing.T) {
	c, _ := NewCanvas("")
	c.Clear(ColBg)

	// Bell curve: peak at (cx, baseY-height), interior filled with fillDim.
	c.DrawBellCurve(100, 120, 30, 50, ColCyan, ColSurfaceAlt)
	if c.PixelAt(100, 70) != ColCyan {
		t.Errorf("bell peak (100,70) = %x, want ColCyan (%x)", c.PixelAt(100, 70), ColCyan)
	}
	if c.PixelAt(100, 100) != ColSurfaceAlt {
		t.Errorf("bell interior (100,100) = %x, want ColSurfaceAlt (%x)", c.PixelAt(100, 100), ColSurfaceAlt)
	}
	// Edge cases: zero width/height are safe no-ops.
	c.DrawBellCurve(100, 120, 0, 50, ColCyan, 0)
	c.DrawBellCurve(100, 120, 30, 0, ColCyan, 0)

	// Sparkline: normal series, single point, flat min==max, empty.
	c.DrawSparkline(10, 20, 100, 40, []float32{-80, -60, -40, -70}, -90, -30, ColEmerald)
	if c.PixelAt(10, 52) != ColEmerald {
		t.Errorf("expected sparkline start pixel (10,52) = ColEmerald, got %x", c.PixelAt(10, 52))
	}
	c.DrawSparkline(10, 20, 100, 40, []float32{5.0}, 0, 10, ColAmber)
	c.DrawSparkline(10, 20, 100, 40, []float32{5.0, 5.0}, 5, 5, ColMagenta)
	c.DrawSparkline(10, 20, 100, 40, nil, 0, 10, ColRed)

	// Badge: pill background + text foreground.
	c.DrawBadge(200, 10, "GRADE A", ColBg, ColEmerald)
	if c.PixelAt(200, 10) != ColEmerald {
		t.Errorf("badge corner = %x, want ColEmerald", c.PixelAt(200, 10))
	}
	c.DrawBadge(200, 10, "", ColFg, ColRed) // empty no-op
}

func TestCanvasFlushAndSavePNG(t *testing.T) {
	dir := t.TempDir()
	fbPath := filepath.Join(dir, "fake_fb0")
	if err := os.WriteFile(fbPath, make([]byte, ScreenW*ScreenH*2), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := NewCanvas(fbPath)
	if err != nil {
		t.Fatalf("NewCanvas fake fb error: %v", err)
	}
	c.Clear(ColCyan)
	if err := c.Flush(); err != nil {
		t.Fatalf("Flush error: %v", err)
	}
	if err := c.Close(); err != nil {
		t.Fatalf("Close error: %v", err)
	}

	if _, err := NewCanvas(filepath.Join(dir, "nonexistent")); err == nil {
		t.Fatal("expected error opening missing fb path")
	}

	pngPath := filepath.Join(dir, "shot.png")
	if err := c.SavePNG(pngPath, 1); err != nil {
		t.Fatalf("SavePNG error: %v", err)
	}
	f, err := os.Open(pngPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	img, err := png.Decode(f)
	if err != nil {
		t.Fatalf("png.Decode error: %v", err)
	}
	if img.Bounds().Dx() != ScreenW || img.Bounds().Dy() != ScreenH {
		t.Fatalf("PNG bounds = %v, want %dx%d", img.Bounds(), ScreenW, ScreenH)
	}
}
