package ui

import (
	"fmt"

	"wifi-studio/internal/fb"
	"wifi-studio/internal/input"
)

func (a *App) handleSavedBack() bool {
	if a.Saved.ConfirmDelete {
		a.Saved.ConfirmDelete = false
		return true
	}
	if a.Saved.Inspecting {
		a.Saved.Inspecting = false
		return true
	}
	if len(a.Saved.Selected) > 0 {
		clear(a.Saved.Selected)
		a.showToast("Selection cleared", fb.ColMuted)
		return true
	}
	return false
}

func (a *App) selectedSavedCount() int {
	cnt := 0
	for _, it := range a.Saved.Items {
		if a.Saved.Selected[it.Name] {
			cnt++
		}
	}
	return cnt
}

func (a *App) handleSavedKey(k input.KeyAction) {
	items := a.Saved.Items
	n := len(items)
	if a.Saved.Cursor >= n && n > 0 {
		a.Saved.Cursor = n - 1
	}
	if a.Saved.Inspecting {
		if k == input.KeyEnter || k == input.KeySoft8 {
			a.Saved.Inspecting = false
		}
		return
	}
	if a.Saved.ConfirmDelete {
		if k == input.KeyEnter || k == input.KeySoft7 {
			a.deleteSavedBatch()
		}
		a.Saved.ConfirmDelete = false
		return
	}
	switch k {
	case input.KeyUp:
		if n > 0 {
			a.Saved.Cursor = (a.Saved.Cursor + n - 1) % n
		}
	case input.KeyDown:
		if n > 0 {
			a.Saved.Cursor = (a.Saved.Cursor + 1) % n
		}
	case input.KeyEnter:
		if n > 0 {
			a.Saved.Inspecting = true
		}
	case input.KeySoft4:
		if a.engine != nil {
			if rec, err := a.engine.SaveCapture("", "Manual snapshot"); err != nil {
				a.showToast("Save err: "+truncate(err.Error(), 22), fb.ColRed)
			} else {
				a.reloadSaved()
				a.showToast("Saved "+truncate(rec.Name, 24), fb.ColEmerald)
			}
		}
	case input.KeySpace, input.KeySoft5:
		if n == 0 {
			return
		}
		if a.Saved.Selected == nil {
			a.Saved.Selected = make(map[string]bool)
		}
		nm := items[a.Saved.Cursor].Name
		if a.Saved.Selected[nm] {
			delete(a.Saved.Selected, nm)
		} else {
			a.Saved.Selected[nm] = true
			if a.Saved.Cursor+1 < n {
				a.Saved.Cursor++
			}
		}
	case input.KeySoft6:
		a.exportPCAPToast("", "")
	case input.KeySoft7, input.KeyDel:
		if n > 0 {
			a.Saved.ConfirmDelete = true
		}
	case input.KeySoft8:
		a.SetTab(TabHome)
	}
}

func (a *App) deleteSavedBatch() {
	if a.engine == nil {
		return
	}
	var targets []string
	for _, it := range a.Saved.Items {
		if a.Saved.Selected[it.Name] {
			targets = append(targets, it.Name)
		}
	}
	if len(targets) == 0 && len(a.Saved.Items) > 0 {
		targets = []string{a.Saved.Items[a.Saved.Cursor].Name}
	}
	deleted := 0
	for _, nm := range targets {
		if a.engine.DeleteCapture(nm) == nil {
			deleted++
		}
	}
	clear(a.Saved.Selected)
	a.reloadSaved()
	a.showToast(fmt.Sprintf("Deleted %d capture(s)", deleted), fb.ColAmber)
}

func (a *App) drawSaved(c *fb.Canvas) {
	items := a.Saved.Items
	if a.Saved.Inspecting && a.Saved.Cursor < len(items) {
		it := items[a.Saved.Cursor]
		c.FillRect(6, 19, 308, 121, fb.ColSurface)
		c.DrawRect(6, 19, 308, 121, fb.ColCyan)
		c.DrawText(10, 23, truncate(it.Name, 46), fb.ColCyan, 1)
		c.DrawText(10, 36, fmt.Sprintf("CREATED: %s  SCENE:%s", truncate(it.CreatedAt, 19), truncate(it.Scene, 12)), fb.ColMuted, 1)
		c.DrawText(10, 49, fmt.Sprintf("IFACE:%s  APs:%d  LAN HOSTS:%d", it.Adapter.Name, len(it.APs), len(it.Hosts)), fb.ColEmerald, 1)
		if it.Notes != "" {
			c.DrawText(10, 62, "NOTES: "+truncate(asciiClean(it.Notes), 42), fb.ColAmber, 1)
		}
		c.HLine(10, 75, 300, fb.ColBorder)
		for i := range min(4, len(it.APs)) {
			ap := it.APs[i]
			ssid := ap.SSID
			if ssid == "" {
				ssid = "<HIDDEN>"
			}
			line := fmt.Sprintf("%-16s Ch%02d %4ddBm %s", truncate(asciiClean(ssid), 16), ap.Channel, ap.RSSI, ap.IE.SecurityLabel)
			c.DrawText(10, 80+i*14, truncate(line, 48), fb.ColFg, 1)
		}
		a.drawNavBar(c, [5]string{"", "", "", "", "BACK"})
		return
	}

	c.FillRect(6, 19, 308, 13, fb.ColSurfaceAlt)
	c.DrawText(10, 22, fmt.Sprintf("CAPTURES: %d  (~/wifi-studio/captures/)", len(items)), fb.ColCyan, 1)

	if len(items) == 0 {
		c.FillRect(14, 52, 292, 58, fb.ColSurface)
		c.DrawRect(14, 52, 292, 58, fb.ColBorder)
		c.DrawTextCentered(160, 72, "No saved .wifijson captures yet", fb.ColMuted, 1)
		c.DrawTextCentered(160, 88, "Press 4 SAVE snapshot or 6 PCAP export", fb.ColCyan, 1)
		a.drawNavBarStyled(c, [5]string{"SAVE", "MARK", "PCAP", "DEL", "HOME"}, [5]uint16{fb.ColEmerald, 0, fb.ColCyan, 0, 0})
		return
	}

	const (
		vis   = 4
		rowH  = 25
		rowY0 = 35
	)
	selCnt := a.selectedSavedCount()
	start := 0
	if a.Saved.Cursor >= vis {
		start = a.Saved.Cursor - vis + 1
	}
	for i := range min(vis, len(items)-start) {
		idx := start + i
		it := items[idx]
		y := rowY0 + i*rowH
		marked := a.Saved.Selected[it.Name]
		bg, border, tCol := fb.ColSurface, fb.ColBorder, fb.ColFg
		if marked {
			border, tCol = fb.ColAmber, fb.ColAmber
		}
		if idx == a.Saved.Cursor {
			bg, border, tCol = fb.ColNavActive, fb.ColCyan, fb.ColCyan
		}
		c.FillRect(6, y, 308, rowH-2, bg)
		c.DrawRect(6, y, 308, rowH-2, border)
		box, boxCol := "[ ]", fb.ColMuted
		if marked {
			box, boxCol = "[x]", fb.ColAmber
		}
		c.DrawText(9, y+3, box, boxCol, 1)
		c.DrawText(30, y+3, truncate(it.Name, 30), tCol, 1)
		c.DrawText(224, y+3, fmt.Sprintf("AP:%2d L:%2d", len(it.APs), len(it.Hosts)), fb.ColEmerald, 1)
		c.DrawText(30, y+13, truncate(it.CreatedAt+" "+asciiClean(it.Notes), 45), fb.ColMuted, 1)
	}
	if a.Saved.ConfirmDelete {
		if selCnt > 0 {
			drawConfirmBanner(c, fmt.Sprintf("Delete %d marked captures? [Enter/7=YES]", selCnt))
		} else {
			drawConfirmBanner(c, "Delete selected capture? [Enter/7=YES]")
		}
	}
	delLbl, delCol := "DEL", uint16(0)
	if selCnt > 0 {
		delLbl = fmt.Sprintf("DEL%d", selCnt)
		delCol = fb.ColRed
	}
	a.drawNavBarStyled(c, [5]string{"SAVE", "MARK", "PCAP", delLbl, "HOME"}, [5]uint16{fb.ColEmerald, 0, fb.ColCyan, delCol, 0})
}
