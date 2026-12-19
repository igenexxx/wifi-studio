package fb

import "math"

// DrawBellCurve renders a smooth parabolic 22 MHz Wi-Fi channel lobe centered at cx.
func (c *Canvas) DrawBellCurve(cx, baseY, halfW, height int, col uint16, fillDim uint16) {
	if halfW <= 0 || height <= 0 {
		return
	}
	invW := 1.0 / float64(halfW)
	prevX, prevY := cx-halfW, baseY
	for dx := -halfW; dx <= halfW; dx++ {
		u := float64(dx) * invW
		h := int(math.Round(float64(height) * (1.0 - u*u)))
		px, py := cx+dx, baseY-h
		if fillDim != 0 && h > 1 {
			c.VLine(px, py+1, h-1, fillDim)
		}
		if dx > -halfW {
			c.DrawLine(prevX, prevY, px, py, col)
		} else {
			c.SetPixel(px, py, col)
		}
		prevX, prevY = px, py
	}
}

// DrawSparkline plots vals scaled from [minV, maxV] into [x, x+w) x [y, y+h).
func (c *Canvas) DrawSparkline(x, y, w, h int, vals []float32, minV, maxV float32, col uint16) {
	n := len(vals)
	if n == 0 || w <= 0 || h <= 0 {
		return
	}
	span := maxV - minV
	mapY := func(v float32) int {
		if span <= 0 {
			return y + h/2
		}
		norm := max(float32(0), min(float32(1), (v-minV)/span))
		return y + h - 1 - int(math.Round(float64(norm)*float64(h-1)))
	}
	if n == 1 {
		c.SetPixel(x, mapY(vals[0]), col)
		return
	}
	prevX, prevY := x, mapY(vals[0])
	for i := 1; i < n; i++ {
		px := x + (i*(w-1))/(n-1)
		py := mapY(vals[i])
		c.DrawLine(prevX, prevY, px, py, col)
		prevX, prevY = px, py
	}
}

// DrawBadge draws a compact pill badge (e.g. GRADE A, [EVIL?], [CAM], [WPS!]) at (x, y).
func (c *Canvas) DrawBadge(x, y int, text string, fg, bg uint16) {
	if text == "" {
		return
	}
	w := len(text)*6 + 3
	c.FillRect(x, y, w, 11, bg)
	c.DrawText(x+2, y+2, text, fg, 1)
}
