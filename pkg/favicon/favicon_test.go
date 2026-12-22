// Tests of website icons: which host an item's URI gives (and which are never
// asked for), ICO decoding, converting to PNG, and fetching from an httptest
// icon server.

package favicon

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"image"
	"image/color"
	"image/png"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestHost(t *testing.T) {
	for uri, want := range map[string]string{
		"https://github.com/login":         "github.com",
		"github.com":                       "github.com", // taken as http://
		"https://Accounts.Google.COM/x":    "accounts.google.com",
		"https://user:pw@x.example:8443/p": "x.example",
		"http://example.com./":             "example.com",
		"http://192.168.1.1/admin":         "192.168.1.1",
		"":                                 "",
		"localhost":                        "", // no dot
		"http://localhost:8080":            "", // no dot
		"androidapp://com.example.app":     "",
		"iosapp://com.example.app":         "",
		"ftp://files.example.com":          "", // not http
		"imap://mail.example.com":          "",
		"HTTPS://upper.example.com":        "", // Bitwarden's test is case sensitive
		"http://abc.onion":                 "",
		"http://abc.onion/path":            "", // Bitwarden would send this one
		"https://x.i2p":                    "",
		"http://exa mple.com":              "",
	} {
		if got := Host(uri); got != want {
			t.Errorf("Host(%q) = %q, want %q", uri, got, want)
		}
	}
}

// testImage has a distinct color per quarter and a transparent top-left
// pixel.
func testImage(w, h int) *image.NRGBA {
	img := image.NewNRGBA(image.Rect(0, 0, w, h))
	colors := []color.NRGBA{{255, 0, 0, 255}, {0, 255, 0, 255}, {0, 0, 255, 255}, {255, 255, 255, 255}}
	for y := range h {
		for x := range w {
			img.SetNRGBA(x, y, colors[2*(2*y/h)+2*x/w])
		}
	}
	img.SetNRGBA(0, 0, color.NRGBA{})
	return img
}

// encodeICO writes img as a one-image ICO file: a PNG when bits is 0, else a
// BMP of that depth with a mask. For 1, 4 and 8 bits, the palette holds
// testImage's four colors. zeroAlpha writes a 32-bit image whose alpha
// channel is all zero, as old icons do, leaving transparency to the mask.
func encodeICO(t testing.TB, img *image.NRGBA, bits int, zeroAlpha bool) []byte {
	t.Helper()
	w, h := img.Bounds().Dx(), img.Bounds().Dy()
	var body bytes.Buffer
	le := binary.LittleEndian
	if bits == 0 {
		if err := png.Encode(&body, img); err != nil {
			t.Fatal(err)
		}
	} else {
		palette := []color.NRGBA{{255, 0, 0, 255}, {0, 255, 0, 255}, {0, 0, 255, 255}, {255, 255, 255, 255}}
		if bits == 1 {
			palette = palette[:2]
		}
		hdr := make([]byte, 40)
		le.PutUint32(hdr, 40)
		le.PutUint32(hdr[4:], uint32(w))
		le.PutUint32(hdr[8:], uint32(2*h))
		le.PutUint16(hdr[12:], 1)
		le.PutUint16(hdr[14:], uint16(bits))
		if bits <= 8 {
			le.PutUint32(hdr[32:], uint32(len(palette)))
		}
		body.Write(hdr)
		if bits <= 8 {
			for _, c := range palette {
				body.Write([]byte{c.B, c.G, c.R, 0})
			}
		}
		stride := (w*bits + 31) / 32 * 4
		for y := h - 1; y >= 0; y-- {
			row := make([]byte, stride)
			for x := range w {
				c := img.NRGBAAt(x, y)
				switch bits {
				case 32:
					a := c.A
					if zeroAlpha {
						a = 0
					}
					copy(row[4*x:], []byte{c.B, c.G, c.R, a})
				case 24:
					copy(row[3*x:], []byte{c.B, c.G, c.R})
				default:
					i := 0
					for j, p := range palette {
						if p.R == c.R && p.G == c.G && p.B == c.B {
							i = j
						}
					}
					row[x*bits/8] |= byte(i) << (8 - bits - x*bits%8)
				}
			}
			body.Write(row)
		}
		maskStride := (w + 31) / 32 * 4
		for y := h - 1; y >= 0; y-- {
			row := make([]byte, maskStride)
			for x := range w {
				if img.NRGBAAt(x, y).A == 0 {
					row[x/8] |= 1 << (7 - x%8)
				}
			}
			body.Write(row)
		}
	}
	dir := make([]byte, 22)
	le.PutUint16(dir[2:], 1)
	le.PutUint16(dir[4:], 1)
	dir[6], dir[7] = byte(w), byte(h)
	le.PutUint16(dir[12:], uint16(bits))
	le.PutUint32(dir[14:], uint32(body.Len()))
	le.PutUint32(dir[18:], 22)
	return append(dir, body.Bytes()...)
}

// samePixels compares two images, ignoring the color of transparent pixels.
func samePixels(t *testing.T, got image.Image, want *image.NRGBA, palette bool) {
	t.Helper()
	if got.Bounds() != want.Bounds() {
		t.Fatalf("size %v, want %v", got.Bounds(), want.Bounds())
	}
	for y := range want.Bounds().Dy() {
		for x := range want.Bounds().Dx() {
			g := color.NRGBAModel.Convert(got.At(x, y)).(color.NRGBA)
			w := want.NRGBAAt(x, y)
			if palette && w.A != 0 && w != (color.NRGBA{255, 0, 0, 255}) && w != (color.NRGBA{0, 255, 0, 255}) {
				continue // a 1-bit palette has only red and green
			}
			if g.A != w.A || w.A != 0 && g != w {
				t.Fatalf("pixel (%d,%d) = %v, want %v", x, y, g, w)
			}
		}
	}
}

func TestDecodeICO(t *testing.T) {
	want := testImage(20, 12) // not a multiple of 8 or 32: rows are padded
	for _, tc := range []struct {
		name      string
		bits      int
		zeroAlpha bool
	}{{"png", 0, false}, {"32-bit", 32, false}, {"32-bit, mask", 32, true}, {"24-bit", 24, false},
		{"8-bit", 8, false}, {"4-bit", 4, false}, {"1-bit", 1, false}} {
		t.Run(tc.name, func(t *testing.T) {
			img, err := decodeICO(encodeICO(t, want, tc.bits, tc.zeroAlpha))
			if err != nil {
				t.Fatal(err)
			}
			samePixels(t, img, want, tc.bits == 1)
		})
	}
}

func TestDecodeICOPicksLargest(t *testing.T) {
	small, large := encodeICO(t, testImage(16, 16), 32, false), encodeICO(t, testImage(32, 32), 32, false)
	// Two directory entries, each pointing at its image.
	le := binary.LittleEndian
	data := make([]byte, 6+32)
	le.PutUint16(data[2:], 1)
	le.PutUint16(data[4:], 2)
	copy(data[6:], small[6:22])
	copy(data[22:], large[6:22])
	le.PutUint32(data[6+12:], uint32(len(data)))
	le.PutUint32(data[22+12:], uint32(len(data)+len(small)-22))
	data = append(append(data, small[22:]...), large[22:]...)
	img, err := decodeICO(data)
	if err != nil {
		t.Fatal(err)
	}
	if got := img.Bounds().Dx(); got != 32 {
		t.Errorf("decoded the %d px image, want the 32 px one", got)
	}
}

func TestDecodeICORejectsBadFiles(t *testing.T) {
	good := encodeICO(t, testImage(8, 8), 32, false)
	for name, data := range map[string][]byte{
		"empty":      nil,
		"directory":  good[:10],
		"offset":     append(append([]byte{}, good[:18]...), 0xff, 0xff, 0xff, 0x7f),
		"pixels":     good[:22+40+10],
		"huge width": func() []byte { b := bytes.Clone(good); binary.LittleEndian.PutUint32(b[22+4:], 100000); return b }(),
	} {
		if _, err := decodeICO(data); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func encodePNG(t *testing.T, img image.Image) []byte {
	t.Helper()
	var b bytes.Buffer
	if err := png.Encode(&b, img); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func TestNormalize(t *testing.T) {
	small := encodePNG(t, testImage(32, 32))
	for _, tc := range []struct {
		name string
		data []byte
		w, h int
	}{
		{"small PNG", small, 32, 32},
		{"large PNG", encodePNG(t, testImage(128, 128)), 64, 64},
		{"wide PNG", encodePNG(t, testImage(200, 100)), 64, 32},
		{"tall ICO", encodeICO(t, testImage(100, 200), 32, false), 32, 64},
		{"small ICO", encodeICO(t, testImage(16, 16), 8, false), 16, 16},
	} {
		out, err := Normalize(tc.data)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		img, err := png.Decode(bytes.NewReader(out))
		if err != nil {
			t.Fatalf("%s: not a PNG: %v", tc.name, err)
		}
		if s := img.Bounds().Size(); s.X != tc.w || s.Y != tc.h {
			t.Errorf("%s: %v, want %dx%d", tc.name, s, tc.w, tc.h)
		}
	}
	marker := []byte("trailing data must not survive normalization")
	tainted := append(bytes.Clone(small), marker...)
	out, err := Normalize(tainted)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(out, marker) {
		t.Error("trailing data survived normalization")
	}
	for name, data := range map[string][]byte{
		"SVG":     []byte(`<svg xmlns="http://www.w3.org/2000/svg"/>`),
		"HTML":    []byte("<html>not found</html>"),
		"garbage": {1, 2, 3},
	} {
		if _, err := Normalize(data); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestFetch(t *testing.T) {
	icon := encodePNG(t, testImage(16, 16))
	wantIcon, err := Normalize(icon)
	if err != nil {
		t.Fatal(err)
	}
	var agent atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		agent.Store(r.UserAgent())
		switch r.URL.Path {
		case "/icons/good.example/icon.png":
			w.Write(icon)
		case "/icons/svg.example/icon.png":
			w.Header().Set("Content-Type", "image/svg+xml")
			w.Write([]byte(`<svg xmlns="http://www.w3.org/2000/svg"/>`))
		case "/icons/huge.example/icon.png":
			w.Write(append(bytes.Clone(icon), make([]byte, maxBody)...))
		case "/icons/slow.example/icon.png":
			http.Error(w, "first byte timeout", http.StatusServiceUnavailable)
		case "/icons/busy.example/icon.png":
			http.Error(w, "slow down", http.StatusTooManyRequests)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	f := Fetcher{BaseURL: srv.URL + "/icons/", UserAgent: "bwbackup/test"}

	got := f.FetchAll(context.Background(), []string{"good.example", "svg.example", "huge.example", "slow.example", "missing.example", "busy.example"})
	if len(got) != 6 {
		t.Fatalf("%d results, want 6", len(got))
	}
	if r := got["good.example"]; r.Err != nil || !bytes.Equal(r.PNG, wantIcon) {
		t.Errorf("good: %v", r.Err)
	}
	for _, h := range []string{"svg.example", "huge.example", "slow.example", "missing.example"} {
		if err := got[h].Err; !errors.Is(err, ErrNoIcon) {
			t.Errorf("%s: %v, want ErrNoIcon", h, err)
		}
	}
	if err := got["busy.example"].Err; err == nil || errors.Is(err, ErrNoIcon) {
		t.Errorf("429: %v, want an error to retry", err)
	}
	if a := agent.Load(); a != "bwbackup/test" {
		t.Errorf("User-Agent %q", a)
	}

	srv.Close() // unreachable: an error to retry, not ErrNoIcon
	if _, err := f.Fetch(context.Background(), "good.example"); err == nil || errors.Is(err, ErrNoIcon) {
		t.Errorf("unreachable server: %v, want an error to retry", err)
	}
}

func TestNormalizeRejectsHugeDeclaredSize(t *testing.T) {
	// A 1x1 PNG whose header claims 100000x100000 pixels: decoding it would
	// allocate tens of gigabytes before failing.
	p := encodePNG(t, testImage(1, 1))
	binary.BigEndian.PutUint32(p[16:], 100000)
	binary.BigEndian.PutUint32(p[20:], 100000)
	binary.BigEndian.PutUint32(p[29:], crc32.ChecksumIEEE(p[12:29]))

	ico := append([]byte{0, 0, 1, 0, 1, 0, 0, 0, 0, 0, 1, 0, 32, 0}, make([]byte, 8)...)
	binary.LittleEndian.PutUint32(ico[14:], uint32(len(p)))
	binary.LittleEndian.PutUint32(ico[18:], uint32(len(ico)))
	ico = append(ico, p...)

	for name, data := range map[string][]byte{"PNG": p, "PNG in ICO": ico} {
		// On 32-bit platforms, image/png itself refuses such dimensions.
		if _, err := Normalize(data); err == nil || !strings.Contains(err.Error(), "too large") && !strings.Contains(err.Error(), "dimension overflow") {
			t.Errorf("%s: Normalize = %v, want too large", name, err)
		}
	}
}

// FuzzDecodeICO checks that no ICO file, however malformed, makes the decoder
// panic or return an image larger than maxPixels: it parses what
// websites send. Run with go test -fuzz=FuzzDecodeICO ./pkg/favicon.
func FuzzDecodeICO(f *testing.F) {
	for _, bits := range []int{0, 1, 4, 8, 24, 32} {
		f.Add(encodeICO(f, testImage(20, 12), bits, false))
	}
	f.Add(encodeICO(f, testImage(8, 8), 32, true))
	f.Fuzz(func(t *testing.T, data []byte) {
		img, err := decodeICO(data)
		if err != nil {
			return
		}
		if b := img.Bounds(); b.Dx()*b.Dy() > maxPixels {
			t.Fatalf("decoded a %dx%d image", b.Dx(), b.Dy())
		}
	})
}
