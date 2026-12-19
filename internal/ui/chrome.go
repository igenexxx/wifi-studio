package ui

import (
	"fmt"

	"wifi-studio/internal/fb"
)

var navCentersX = [5]int{49, 105, 161, 217, 273}

func (a *App) drawHeader(c *fb.Canvas) {
	c.FillRect(0, 0, fb.ScreenW, 17, fb.ColNavBg)
	c.HLine(0, 17, fb.ScreenW, fb.ColBorder)

	x := 274
	hwLbl, hwCol := "WLAN0", fb.ColEmerald
	if a.Chrome.SimMode {
		hwLbl, hwCol = "SIM", fb.ColAmber
	}
	c.FillRect(x, 3, 42, 12, fb.ColSurfaceAlt)
	c.DrawRect(x, 3, 42, 12, hwCol)
	c.DrawTextCentered(x+21, 5, hwLbl, hwCol, 1)

	x -= 34
	c.FillRect(x, 3, 31, 12, fb.ColSurfaceAlt)
	c.DrawRect(x, 3, 31, 12, fb.ColCyan)
	c.DrawTextCentered(x+16, 5, "2.4G", fb.ColCyan, 1)

	if a.snap.Motion.Armed {
		x -= 28
		c.FillRect(x, 3, 25, 12, fb.ColSurfaceAlt)
		c.DrawRect(x, 3, 25, 12, fb.ColRed)
		c.DrawTextCentered(x+13, 5, "MOT", fb.ColRed, 1)
	}

	if a.Set.Settings.ExpertMode {
		x -= 28
		c.FillRect(x, 3, 25, 12, fb.ColSurfaceAlt)
		c.DrawRect(x, 3, 25, 12, fb.ColMagenta)
		c.DrawTextCentered(x+13, 5, "EXP", fb.ColMagenta, 1)
	}

	maxChars := max(12, (x-10)/6)
	c.DrawText(6, 5, truncate(a.Chrome.Tab.Title(), maxChars), fb.ColCyan, 1)
}

func (a *App) drawNavBar(c *fb.Canvas, labels [5]string) {
	a.drawNavBarStyled(c, labels, [5]uint16{})
}

func (a *App) drawNavBarStyled(c *fb.Canvas, labels [5]string, accents [5]uint16) {
	c.FillRect(0, 143, fb.ScreenW, 27, fb.ColNavBg)
	c.HLine(0, 143, fb.ScreenW, fb.ColBorder)
	for i, lbl := range labels {
		cx := navCentersX[i]
		x0 := cx - 26
		border := fb.ColBorder
		fg := fb.ColFg
		if accents[i] != 0 {
			border = accents[i]
			fg = accents[i]
		}
		c.FillRect(x0, 146, 52, 21, fb.ColSurface)
		c.DrawRect(x0, 146, 52, 21, border)
		c.FillRect(x0+1, 147, 9, 9, fb.ColNavActive)
		c.DrawText(x0+3, 148, fmt.Sprintf("%d", i+4), fb.ColCyan, 1)
		if lbl != "" {
			c.DrawTextCentered(cx+5, 154, truncate(lbl, 6), fg, 1)
		}
	}
}

func (a *App) drawToast(c *fb.Canvas) {
	if a.Chrome.ToastTicks <= 0 || a.Chrome.ToastText == "" {
		return
	}
	txt := truncate(asciiClean(a.Chrome.ToastText), 46)
	w := min(fb.ScreenW-16, len(txt)*6+14)
	x0 := (fb.ScreenW - w) / 2
	c.FillRect(x0, 20, w, 15, fb.ColSurfaceAlt)
	c.DrawRect(x0, 20, w, 15, a.Chrome.ToastCol)
	c.DrawTextCentered(fb.ScreenW/2, 24, txt, a.Chrome.ToastCol, 1)
}

func drawConfirmBanner(c *fb.Canvas, msg string) {
	c.FillRect(8, 124, fb.ScreenW-16, 16, fb.ColSurface)
	c.DrawRect(8, 124, fb.ScreenW-16, 16, fb.ColRed)
	c.DrawTextCentered(fb.ScreenW/2, 129, truncate(asciiClean(msg), 48), fb.ColRed, 1)
}

func (a *App) drawDisclaimerModal(c *fb.Canvas) {
	c.FillRect(10, 18, fb.ScreenW-20, 122, fb.ColSurface)
	c.DrawRect(10, 18, fb.ScreenW-20, 122, fb.ColAmber)
	c.FillRect(11, 19, fb.ScreenW-22, 14, fb.ColSurfaceAlt)
	c.DrawTextCentered(fb.ScreenW/2, 22, "AUTHORIZED RESEARCH DISCLAIMER", fb.ColAmber, 1)
	lines := []string{
		"Active LAN port audits, HTTP/TLS probes,",
		"DNS checks, and Wake-on-LAN tools are for",
		"authorized diagnostics on YOUR OWN networks",
		"and devices only. Never scan or probe",
		"third-party infrastructure without consent.",
	}
	y := 40
	for _, ln := range lines {
		c.DrawText(16, y, ln, fb.ColFg, 1)
		y += 13
	}
	c.HLine(14, 114, fb.ScreenW-28, fb.ColBorder)
	c.DrawTextCentered(fb.ScreenW/2, 122, "Enter / 4: I ACKNOWLEDGE   Esc: CANCEL", fb.ColEmerald, 1)
}

func truncate(s string, maxLen int) string {
	if maxLen <= 0 {
		return ""
	}
	if len(s) <= maxLen {
		return s
	}
	if maxLen <= 1 {
		return s[:maxLen]
	}
	return s[:maxLen-1] + "."
}
