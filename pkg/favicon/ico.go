package favicon

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/png"
)

// icoMagic starts every ICO file: reserved 0, type 1 (icon).
var icoMagic = []byte{0, 0, 1, 0}

// decodeICO decodes the largest image of an ICO file. Its images are PNG or
// BMP without file header: 1, 4 or 8 bits with a palette, or 24 or 32 bits,
// followed by a 1-bit transparency mask. Self-hosted servers (Vaultwarden)
// pass sites' favicon.ico files on as they are.
func decodeICO(data []byte) (image.Image, error) {
	if len(data) < 6 || !bytes.HasPrefix(data, icoMagic) {
		return nil, errors.New("not an ICO file")
	}
	n := int(binary.LittleEndian.Uint16(data[4:]))
	best, bestArea, bestBits := []byte(nil), -1, -1
	for i := range n {
		e := data[min(6+16*i, len(data)):]
		if len(e) < 16 {
			return nil, errors.New("truncated ICO directory")
		}
		w, h := int(e[0]), int(e[1])
		if w == 0 {
			w = 256
		}
		if h == 0 {
			h = 256
		}
		bits := int(binary.LittleEndian.Uint16(e[6:]))
		size, off := binary.LittleEndian.Uint32(e[8:]), binary.LittleEndian.Uint32(e[12:])
		if uint64(off)+uint64(size) > uint64(len(data)) {
			continue
		}
		if a := w * h; a > bestArea || a == bestArea && bits > bestBits {
			best, bestArea, bestBits = data[off:off+size], a, bits
		}
	}
	if best == nil {
		return nil, errors.New("no image in the ICO file")
	}
	if bytes.HasPrefix(best, []byte("\x89PNG")) {
		return png.Decode(bytes.NewReader(best))
	}
	return decodeDIB(best)
}

// decodeDIB decodes the BMP image of an ICO entry: a BITMAPINFOHEADER (or a
// later version), the palette, the color rows, then the mask rows, bottom up.
// Its height counts both the color and the mask rows.
func decodeDIB(d []byte) (image.Image, error) {
	if len(d) < 40 {
		return nil, errors.New("truncated BMP header")
	}
	le := binary.LittleEndian
	hdr := int(le.Uint32(d))
	w, h2 := int(int32(le.Uint32(d[4:]))), int(int32(le.Uint32(d[8:])))
	bits, compression, used := int(le.Uint16(d[14:])), le.Uint32(d[16:]), int(le.Uint32(d[32:]))
	h := h2 / 2
	switch {
	case hdr < 40 || hdr > len(d):
		return nil, errors.New("bad BMP header size")
	case w <= 0 || w > 256 || h <= 0 || h > 256:
		return nil, fmt.Errorf("bad BMP size %dx%d", w, h2)
	case compression != 0 && !(compression == 3 && bits == 32): // BI_RGB; BI_BITFIELDS as BGRA
		return nil, fmt.Errorf("unsupported BMP compression %d", compression)
	}
	var palette []color.NRGBA
	switch bits {
	case 1, 4, 8:
		if used == 0 || used > 1<<bits {
			used = 1 << bits
		}
		p := d[hdr:]
		if len(p) < 4*used {
			return nil, errors.New("truncated BMP palette")
		}
		for i := range used {
			palette = append(palette, color.NRGBA{p[4*i+2], p[4*i+1], p[4*i], 0xff})
		}
	case 24, 32:
	default:
		return nil, fmt.Errorf("unsupported BMP depth %d", bits)
	}
	pixels := d[hdr+4*len(palette):]
	stride := (w*bits + 31) / 32 * 4
	if len(pixels) < stride*h {
		return nil, errors.New("truncated BMP pixels")
	}
	mask := pixels[stride*h:]
	maskStride := (w + 31) / 32 * 4
	hasMask := len(mask) >= maskStride*h

	img := image.NewNRGBA(image.Rect(0, 0, w, h))
	anyAlpha := false
	for y := range h {
		row := pixels[(h-1-y)*stride:]
		for x := range w {
			var c color.NRGBA
			switch bits {
			case 32:
				c = color.NRGBA{row[4*x+2], row[4*x+1], row[4*x], row[4*x+3]}
				anyAlpha = anyAlpha || c.A != 0
			case 24:
				c = color.NRGBA{row[3*x+2], row[3*x+1], row[3*x], 0xff}
			default:
				i := int(row[x*bits/8]>>(8-bits-x*bits%8)) & (1<<bits - 1)
				if i < len(palette) {
					c = palette[i]
				}
			}
			img.SetNRGBA(x, y, c)
		}
	}
	// The mask applies when the image has no alpha channel, or one that is
	// all zero (old 32-bit icons).
	if bits == 32 && anyAlpha {
		return img, nil
	}
	for y := range h {
		row := mask[min((h-1-y)*maskStride, len(mask)):]
		for x := range w {
			i := y*img.Stride + 4*x
			transparent := hasMask && row[x/8]>>(7-x%8)&1 == 1
			if transparent {
				img.Pix[i+3] = 0
			} else {
				img.Pix[i+3] = 0xff
			}
		}
	}
	return img, nil
}
