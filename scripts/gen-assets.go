//go:build ignore

// gen-assets renders the Paddock mark (the site favicon: the cream one-bit
// Muybridge horse on a dark rounded tile) into every Windows asset: the
// .ico used by the installer, the exe and the widget window, and the
// installer's wizard art. Deterministic, stdlib only. Run from the repo root:
//
//	go run scripts/gen-assets.go
package main

import (
	"bytes"
	"encoding/binary"
	"image"
	"image/color"
	"image/png"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
)

// markPath is HORSE_MARK_PATH from web/src/brand/horseFrames.ts (32x19 cells),
// the same path site/favicon.svg draws.
const markPath = "M26 1h3v1h-3zM25 2h5v1h-5zM24 3h7v1h-7zM23 4h9v1h-9zM7 5h20v1h-20zM30 5h2v1h-2zM3 6h23v1h-23zM1 7h5v1h-5zM9 7h16v1h-16zM1 8h2v1h-2zM8 8h17v1h-17zM8 9h19v1h-19zM7 10h5v1h-5zM15 10h14v1h-14zM5 11h6v1h-6zM24 11h2v1h-2zM4 12h2v1h-2zM7 12h3v1h-3zM25 12h1v1h-1zM3 13h2v1h-2zM7 13h2v1h-2zM25 13h2v1h-2zM1 14h3v1h-3zM7 14h1v1h-1zM26 14h1v1h-1zM7 15h1v1h-1zM27 15h1v1h-1zM7 16h2v1h-2zM28 16h2v1h-2zM5 17h4v1h-4zM28 17h2v1h-2z"

const (
	markW, markH = 32, 19
	// site/favicon.svg: a 64-unit tile, rx 14, horse at translate(5.6 16.7) scale(1.65)
	tileUnits  = 64.0
	tileRadius = 14.0
	markX      = 5.6
	markY      = 16.7
	markScale  = 1.65
)

var (
	ink  = color.RGBA{0xec, 0xe6, 0xda, 255} // cream
	tile = color.RGBA{0x0e, 0x0c, 0x0a, 255} // warm near-black
)

// cells is the horse as a markH x markW bitmap.
var cells = func() [markH][markW]bool {
	var c [markH][markW]bool
	for _, m := range regexp.MustCompile(`M(\d+) (\d+)h(\d+)v1`).FindAllStringSubmatch(markPath, -1) {
		x, _ := strconv.Atoi(m[1])
		y, _ := strconv.Atoi(m[2])
		w, _ := strconv.Atoi(m[3])
		for i := 0; i < w; i++ {
			c[y][x+i] = true
		}
	}
	return c
}()

func inTile(x, y float64) bool {
	if x < 0 || y < 0 || x >= tileUnits || y >= tileUnits {
		return false
	}
	cx, cy := x, y
	if cx > tileUnits/2 {
		cx = tileUnits - cx
	}
	if cy > tileUnits/2 {
		cy = tileUnits - cy
	}
	if cx >= tileRadius || cy >= tileRadius {
		return true
	}
	dx, dy := tileRadius-cx, tileRadius-cy
	return dx*dx+dy*dy <= tileRadius*tileRadius
}

func inHorse(x, y float64) bool {
	c, r := (x-markX)/markScale, (y-markY)/markScale
	if c < 0 || r < 0 || c >= markW || r >= markH {
		return false
	}
	return cells[int(r)][int(c)]
}

// icon renders the favicon at size x size with a transparent background,
// supersampled so the small sizes stay clean.
func iconPNG(size int) *image.RGBA {
	const ss = 8
	img := image.NewRGBA(image.Rect(0, 0, size, size))
	k := tileUnits / float64(size*ss)
	for py := 0; py < size; py++ {
		for px := 0; px < size; px++ {
			var nt, nh int
			for sy := 0; sy < ss; sy++ {
				for sx := 0; sx < ss; sx++ {
					x, y := (float64(px*ss+sx)+.5)*k, (float64(py*ss+sy)+.5)*k
					if !inTile(x, y) {
						continue
					}
					nt++
					if inHorse(x, y) {
						nh++
					}
				}
			}
			if nt == 0 {
				continue
			}
			f := float64(nh) / float64(nt)
			mix := func(a, b uint8) uint8 { return uint8(float64(a) + (float64(b)-float64(a))*f + .5) }
			img.Set(px, py, color.NRGBA{mix(tile.R, ink.R), mix(tile.G, ink.G), mix(tile.B, ink.B), uint8(nt * 255 / (ss * ss))})
		}
	}
	return img
}

// over flattens img onto a solid background (BMPs carry no alpha).
func over(img *image.RGBA, bg color.RGBA) *image.RGBA {
	out := image.NewRGBA(img.Bounds())
	for i := 0; i < len(img.Pix); i += 4 {
		a := int(img.Pix[i+3]) // img is premultiplied
		out.Pix[i] = uint8(int(img.Pix[i]) + int(bg.R)*(255-a)/255)
		out.Pix[i+1] = uint8(int(img.Pix[i+1]) + int(bg.G)*(255-a)/255)
		out.Pix[i+2] = uint8(int(img.Pix[i+2]) + int(bg.B)*(255-a)/255)
		out.Pix[i+3] = 255
	}
	return out
}

// panel is the installer's tall side image: the dark tile colour edge to
// edge with the horse, crisp, a third of the way down.
func panel(w, h int) *image.RGBA {
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	for i := 0; i < len(img.Pix); i += 4 {
		img.Pix[i], img.Pix[i+1], img.Pix[i+2], img.Pix[i+3] = tile.R, tile.G, tile.B, 255
	}
	s := (w * 3 / 4) / markW // whole pixels per cell
	ox, oy := (w-s*markW)/2, h/3-s*markH/2
	for r := 0; r < markH; r++ {
		for c := 0; c < markW; c++ {
			if !cells[r][c] {
				continue
			}
			for dy := 0; dy < s; dy++ {
				for dx := 0; dx < s; dx++ {
					img.SetRGBA(ox+c*s+dx, oy+r*s+dy, ink)
				}
			}
		}
	}
	return img
}

// bmp24 encodes an image as an uncompressed 24-bit BMP.
func bmp24(img *image.RGBA) []byte {
	w, h := img.Bounds().Dx(), img.Bounds().Dy()
	stride := (w*3 + 3) &^ 3
	size := 54 + stride*h
	var b bytes.Buffer
	b.WriteString("BM")
	binary.Write(&b, binary.LittleEndian, []uint32{uint32(size), 0, 54, 40, uint32(w), uint32(h)})
	binary.Write(&b, binary.LittleEndian, []uint16{1, 24})
	binary.Write(&b, binary.LittleEndian, []uint32{0, uint32(stride * h), 2835, 2835, 0, 0})
	row := make([]byte, stride)
	for y := h - 1; y >= 0; y-- {
		for x := 0; x < w; x++ {
			c := img.RGBAAt(x, y)
			row[x*3], row[x*3+1], row[x*3+2] = c.B, c.G, c.R
		}
		b.Write(row)
	}
	return b.Bytes()
}

func pngBytes(img image.Image) []byte {
	var pb bytes.Buffer
	if err := png.Encode(&pb, img); err != nil {
		log.Fatal(err)
	}
	return pb.Bytes()
}

// ico packs PNG-encoded images (16..256) into a Windows icon.
func ico(sizes []int) []byte {
	var imgs [][]byte
	for _, s := range sizes {
		imgs = append(imgs, pngBytes(iconPNG(s)))
	}
	var b bytes.Buffer
	binary.Write(&b, binary.LittleEndian, []uint16{0, 1, uint16(len(sizes))})
	off := 6 + 16*len(sizes)
	for i, s := range sizes {
		d := byte(s)
		if s >= 256 {
			d = 0
		}
		b.Write([]byte{d, d, 0, 0})
		binary.Write(&b, binary.LittleEndian, []uint16{1, 32})
		binary.Write(&b, binary.LittleEndian, []uint32{uint32(len(imgs[i])), uint32(off)})
		off += len(imgs[i])
	}
	for _, p := range imgs {
		b.Write(p)
	}
	return b.Bytes()
}

func write(path string, data []byte) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		log.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		log.Fatal(err)
	}
	log.Printf("wrote %s (%d bytes)", path, len(data))
}

func main() {
	white := color.RGBA{255, 255, 255, 255}
	dir := filepath.Join("packaging", "windows")
	icon := ico([]int{16, 20, 24, 32, 40, 48, 64, 256})
	write(filepath.Join(dir, "paddock.ico"), icon)
	// the widget window and tray icon embed their own copy (go:embed cannot reach packaging/)
	write(filepath.Join("internal", "widget", "paddock.ico"), icon)
	// go-winres (see `make winres`) reads this for the exe's icon resource
	write(filepath.Join("cmd", "paddock", "winres", "icon.png"), pngBytes(iconPNG(256)))
	write(filepath.Join(dir, "wizard-large.bmp"), bmp24(panel(164, 314)))
	write(filepath.Join(dir, "wizard-large@2x.bmp"), bmp24(panel(328, 628)))
	write(filepath.Join(dir, "wizard-small.bmp"), bmp24(over(iconPNG(55), white)))
	write(filepath.Join(dir, "wizard-small@2x.bmp"), bmp24(over(iconPNG(110), white)))
}
