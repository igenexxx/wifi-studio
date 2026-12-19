package ui

import (
	"context"
	"fmt"

	"wifi-studio/internal/fb"
	"wifi-studio/internal/input"
)

var roomPresets = []string{"Living", "Desk", "Bedroom", "Kitchen", "Hall", "Balcony"}

func (a *App) handleHeatmapKey(ctx context.Context, k input.KeyAction) {
	n := len(roomPresets)
	switch k {
	case input.KeyLeft:
		a.Heatmap.RoomIdx = (a.Heatmap.RoomIdx + n - 1) % n
	case input.KeyRight, input.KeySoft5:
		a.Heatmap.RoomIdx = (a.Heatmap.RoomIdx + 1) % n
	case input.KeyUp:
		if a.Heatmap.Scroll > 0 {
			a.Heatmap.Scroll--
		}
	case input.KeyDown:
		if a.Heatmap.Scroll+5 < len(a.snap.Heatmap.Rooms) {
			a.Heatmap.Scroll++
		}
	case input.KeyEnter, input.KeySoft4:
		if a.engine != nil {
			room := roomPresets[a.Heatmap.RoomIdx%n]
			sample := a.engine.RecordRoomSample(ctx, room)
			a.Heatmap.RoomIdx = (a.Heatmap.RoomIdx + 1) % n
			a.RefreshSnapshot()
			a.showToast(fmt.Sprintf("Sampled %s: %d dBm (%s)", sample.Room, sample.RSSI, sample.Quality), rssiCol(sample.RSSI))
		}
	case input.KeySoft6:
		if a.engine != nil {
			notes := fmt.Sprintf("Heatmap %d rooms, worst=%s, avg=%.0fdBm",
				len(a.snap.Heatmap.Rooms), a.snap.Heatmap.WorstRoom, a.snap.Heatmap.AvgRSSI)
			if rec, err := a.engine.SaveCapture("room_heatmap", notes); err != nil {
				a.showToast("Save err: "+truncate(err.Error(), 22), fb.ColRed)
			} else {
				a.reloadSaved()
				a.showToast("Saved "+truncate(rec.Name, 24), fb.ColEmerald)
			}
		}
	case input.KeySoft7:
		if a.engine != nil {
			a.engine.ResetHeatmap()
			a.Heatmap.Scroll = 0
			a.RefreshSnapshot()
			a.showToast("Room survey reset", fb.ColAmber)
		}
	case input.KeySoft8:
		a.SetTab(TabHome)
	}
}

func (a *App) drawHeatmap(c *fb.Canvas) {
	curRoom := roomPresets[a.Heatmap.RoomIdx%len(roomPresets)]
	hm := a.snap.Heatmap

	// Top room selector bar (y = 19..33).
	c.FillRect(6, 19, 308, 14, fb.ColSurfaceAlt)
	c.DrawRect(6, 19, 308, 14, fb.ColCyan)
	c.DrawText(10, 22, fmt.Sprintf("NEXT ROOM: %-8s (Z/C)", curRoom), fb.ColCyan, 1)
	c.DrawText(196, 22, fmt.Sprintf("LIVE:%ddBm %.0fM", a.snap.Link.RSSI, a.snap.Link.TxBitrateMbps), rssiCol(a.snap.Link.RSSI), 1)

	// Dead-zone horizontal bar chart (y = 36..121).
	c.FillRect(6, 36, 308, 85, fb.ColSurface)
	c.DrawRect(6, 36, 308, 85, fb.ColBorder)
	if len(hm.Rooms) == 0 {
		c.DrawTextCentered(160, 68, "No room samples recorded yet", fb.ColMuted, 1)
		c.DrawTextCentered(160, 84, "Walk to a room & press Enter / 4 SAMP", fb.ColEmerald, 1)
	} else {
		const vis = 5
		if a.Heatmap.Scroll+vis > len(hm.Rooms) {
			a.Heatmap.Scroll = max(0, len(hm.Rooms)-vis)
		}
		for i := range min(vis, len(hm.Rooms)-a.Heatmap.Scroll) {
			r := hm.Rooms[a.Heatmap.Scroll+i]
			y := 40 + i*16
			col := rssiCol(r.RSSI)
			c.DrawText(10, y+3, truncate(asciiClean(r.Room), 8), fb.ColFg, 1)

			// Horizontal RSSI bar (-95..-35 dBm) across x = 62..192 (w = 130).
			c.FillRect(62, y+2, 130, 10, fb.ColBg)
			c.DrawRect(62, y+2, 130, 10, fb.ColBorder)
			pct := max(4, min(100, (r.RSSI+95)*100/60))
			if fw := (126 * pct) / 100; fw > 0 {
				c.FillRect(64, y+4, fw, 6, col)
			}
			c.DrawText(196, y+3, fmt.Sprintf("%4ddB %3.0fM %2.0fms", r.RSSI, r.TxMbps, r.PingMs), col, 1)
		}
	}

	// Worst dead-zone callout footer (y = 124..140).
	callCol := fb.ColMuted
	callTxt := "Press 4 SAMP in each room -> 6 SAVE .wifijson"
	if hm.WorstRoom != "" {
		callCol = fb.ColAmber
		callTxt = fmt.Sprintf("DEAD ZONE:%s | BEST:%s | AVG:%.0fdBm", hm.WorstRoom, hm.BestRoom, hm.AvgRSSI)
	}
	c.FillRect(6, 124, 308, 16, fb.ColSurfaceAlt)
	c.DrawRect(6, 124, 308, 16, callCol)
	c.DrawText(10, 128, truncate(callTxt, 49), callCol, 1)

	a.drawNavBarStyled(c, [5]string{"SAMP", "ROOM", "SAVE", "RST", "HOME"}, [5]uint16{fb.ColEmerald, fb.ColCyan, 0, fb.ColAmber, 0})
}
