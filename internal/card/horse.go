package card

import (
	"fmt"
	"strings"
)

// Rect is one pixel of the sprite, in grid units.
type Rect struct {
	X, Y  int
	Color string // CSS hex color
}

// horseGrid is the 16x16 Paddock mascot, facing right.
// B body, M mane, T tail, E eye, N nose, H hoof.
var horseGrid = [16]string{
	"..........MM....",
	".........MBBB...",
	"........MBBBBB..",
	"........MBBEBBB.",
	".......MBBBBBBBB",
	".......MBBBBBBNN",
	"......MBBBBBBBBN",
	".....MBBBBB.BBB.",
	"TBBBMBBBBBB.....",
	"TBBBBBBBBBBB....",
	"TBBBBBBBBBBB....",
	".BBBBBBBBBBB....",
	".BB.BB..BB.BB...",
	".BB.BB..BB.BB...",
	".BB.BB..BB.BB...",
	".HH.HH..HH.HH...",
}

var horsePalette = map[byte]string{
	'B': "#d9b98f",
	'M': "#e67350",
	'T': "#e67350",
	'E': "#12100e",
	'N': "#f0a79a",
	'H': "#5a5148",
}

// HorseRects returns the sprite as colored unit squares (16x16 grid).
func HorseRects() []Rect {
	var out []Rect
	for y, row := range horseGrid {
		for x := 0; x < len(row); x++ {
			if col, ok := horsePalette[row[x]]; ok {
				out = append(out, Rect{X: x, Y: y, Color: col})
			}
		}
	}
	return out
}

// HorseSVG returns a standalone SVG of the horse with each pixel px wide.
func HorseSVG(px int) string {
	if px < 1 {
		px = 1
	}
	var b strings.Builder
	fmt.Fprintf(&b, `<svg xmlns="http://www.w3.org/2000/svg" width="%d" height="%d" viewBox="0 0 %d %d" shape-rendering="crispEdges" role="img" aria-label="Paddock pixel horse">`, 16*px, 16*px, 16*px, 16*px)
	b.WriteString(horseRects(px))
	b.WriteString(`</svg>`)
	return b.String()
}

func horseRects(px int) string {
	var b strings.Builder
	for _, r := range HorseRects() {
		fmt.Fprintf(&b, `<rect x="%d" y="%d" width="%d" height="%d" fill="%s"/>`, r.X*px, r.Y*px, px, px, r.Color)
	}
	return b.String()
}
