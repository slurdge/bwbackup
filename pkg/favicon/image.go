package favicon

import (
	"bytes"
	"fmt"
	"image"
	_ "image/gif"  // decoder
	_ "image/jpeg" // decoder
	"image/png"

	"golang.org/x/image/draw"
	_ "golang.org/x/image/webp" // decoder
)

// MaxSize is the largest width and height of an icon, in pixels. KeePass
// shows icons at 16 to 32 pixels; 64 is sharp on high density screens, and
// keeps a large favicon from weighing tens of kilobytes in the database.
const MaxSize = 64

// Normalize decodes an icon (PNG, ICO, JPEG, GIF or WebP; not SVG), scales it
// down to MaxSize if larger, keeping its aspect ratio, and encodes it as PNG,
// the format KeePass stores. A PNG that needs no scaling is returned as is:
// re-encoding would often make it larger.
func Normalize(data []byte) ([]byte, error) {
	var img image.Image
	var format string
	var err error
	if bytes.HasPrefix(data, icoMagic) {
		img, err = decodeICO(data)
	} else {
		img, format, err = image.Decode(bytes.NewReader(data))
	}
	if err != nil {
		return nil, err
	}
	b := img.Bounds()
	w, h := b.Dx(), b.Dy()
	if w <= 0 || h <= 0 {
		return nil, fmt.Errorf("empty image")
	}
	small := w <= MaxSize && h <= MaxSize
	if small && format == "png" {
		return data, nil
	}
	if !small {
		if w >= h {
			w, h = MaxSize, max(1, h*MaxSize/w)
		} else {
			w, h = max(1, w*MaxSize/h), MaxSize
		}
		dst := image.NewNRGBA(image.Rect(0, 0, w, h))
		draw.CatmullRom.Scale(dst, dst.Bounds(), img, b, draw.Src, nil)
		img = dst
	}
	var out bytes.Buffer
	enc := png.Encoder{CompressionLevel: png.BestCompression}
	if err := enc.Encode(&out, img); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}
