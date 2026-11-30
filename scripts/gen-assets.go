//go:build ignore

// gen-assets renders the pixel horse into the Windows installer art.
// Deterministic, stdlib only.  Run from the repo root:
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
)

// 16x16 horse. '.' transparent, 'k' outline, 'b' body, 'm' mane, 'w' white blaze.
var horse = []string{
	"................",
	"............kk..",
	"...........kbbk.",
	"..........kbbbbk",
	"..m......kbbwbbk",
	".mmk....kbbbbbk.",
	".mmmkkkkbbbbbk..",
	"..mmbbbbbbbbk...",
	"...kbbbbbbbbk...",
	"...kbbbbbbbbk...",
	"..kbbbbbbbbbk...",
	"..kbbbbbbbbk....",
	"..kbk..kbk......",
	"..kbk..kbk......",
	"..kkk..kkk......",
	"................",
}

var pal = map[byte]color.RGBA{
	'k': {0x2b, 0x1d, 0x14, 255},
	'b': {0xa8, 0x6a, 0x3a, 255},
	'm': {0x5a, 0x34, 0x1c, 255},
	'w': {0xf4, 0xee, 0xe2, 255},
}

var (
	grass = color.RGBA{0x4f, 0x8a, 0x3c, 255}
	sky   = color.RGBA{0xf4, 0xe9, 0xcf, 255}
)

// sprite renders the horse at the given integer scale with transparent background.
func sprite(scale int) *image.RGBA {
	img := image.NewRGBA(image.Rect(0, 0, 16*scale, 16*scale))
	for y, row := range horse {
		for x := 0; x < 16; x++ {
			c, ok := pal[row[x]]
			if !ok {
				continue
			}
			for dy := 0; dy < scale; dy++ {
				for dx := 0; dx < scale; dx++ {
					img.SetRGBA(x*scale+dx, y*scale+dy, c)
				}
			}
		}
	}
	return img
}

// scene draws a sky/grass card of w x h with the horse centred on the grass.
func scene(w, h, scale int) *image.RGBA {
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	horizon := h * 2 / 3
	for y := 0; y < h; y++ {
		c := sky
		if y >= horizon {
			c = grass
		}
		for x := 0; x < w; x++ {
			img.SetRGBA(x, y, c)
		}
	}
	// fence posts
	for x := 4; x < w; x += 14 {
		for y := horizon - 14; y < horizon; y++ {
			for dx := 0; dx < 3; dx++ {
				img.SetRGBA(x+dx, y, pal['m'])
			}
		}
	}
	s := sprite(scale)
	ox := (w - s.Bounds().Dx()) / 2
	oy := horizon - s.Bounds().Dy() + scale
	for y := 0; y < s.Bounds().Dy(); y++ {
		for x := 0; x < s.Bounds().Dx(); x++ {
			if c := s.RGBAAt(x, y); c.A != 0 {
				img.SetRGBA(ox+x, oy+y, c)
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

// ico packs PNG-encoded images (16..256) into a Windows icon.
func ico(sizes []int) []byte {
	var imgs [][]byte
	for _, s := range sizes {
		var pb bytes.Buffer
		if err := png.Encode(&pb, sprite(s/16)); err != nil {
			log.Fatal(err)
		}
		imgs = append(imgs, pb.Bytes())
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
	if err := os.WriteFile(path, data, 0o644); err != nil {
		log.Fatal(err)
	}
	log.Printf("wrote %s (%d bytes)", path, len(data))
}

func main() {
	dir := filepath.Join("packaging", "windows")
	write(filepath.Join(dir, "paddock.ico"), ico([]int{16, 32, 48, 256}))
	write(filepath.Join(dir, "wizard-large.bmp"), bmp24(scene(164, 314, 8)))
	write(filepath.Join(dir, "wizard-small.bmp"), bmp24(scene(55, 55, 3)))
}
