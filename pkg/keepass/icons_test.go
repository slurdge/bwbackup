// Tests of website icons in the mirror. iconServer stands in for the favicon
// fetcher, so no network is used.

package keepass

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"path/filepath"
	"reflect"
	"slices"
	"testing"

	"github.com/slurdge/bwbackup/internal/testvault"
	"github.com/slurdge/bwbackup/pkg/favicon"
	"github.com/slurdge/bwbackup/pkg/vault"
	kp "github.com/tobischo/gokeepasslib/v3"
)

const serverHost = "vault.example"

// pngOf returns a distinct 1×1 PNG per shade.
func pngOf(t *testing.T, shade uint8) []byte {
	t.Helper()
	img := image.NewNRGBA(image.Rect(0, 0, 1, 1))
	img.SetNRGBA(0, 0, color.NRGBA{shade, 0, 0, 255})
	var b bytes.Buffer
	if err := png.Encode(&b, img); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// iconServer answers with icons by host, and records what it was asked.
type iconServer struct {
	icons map[string][]byte // host → PNG; nil: ErrNoIcon
	down  map[string]bool   // hosts that cannot be asked
	asked [][]string
}

func (s *iconServer) fetch(hosts []string) map[string]favicon.Result {
	s.asked = append(s.asked, slices.Clone(hosts))
	out := map[string]favicon.Result{}
	for _, h := range hosts {
		switch png, ok := s.icons[h]; {
		case s.down[h]:
			out[h] = favicon.Result{Err: errors.New("connection refused")}
		case ok && png != nil:
			out[h] = favicon.Result{PNG: png}
		default:
			out[h] = favicon.Result{Err: fmt.Errorf("%s: 404: %w", h, favicon.ErrNoIcon)}
		}
	}
	return out
}

// lastAsked returns the hosts of the last fetch, or nil if the last run
// fetched nothing.
func (s *iconServer) lastAsked(before int) []string {
	if len(s.asked) == before {
		return nil
	}
	return s.asked[len(s.asked)-1]
}

func newIconServer(t *testing.T) *iconServer {
	return &iconServer{
		icons: map[string][]byte{
			"github.com": pngOf(t, 1), "mail.google.com": pngOf(t, 2), "accounts.google.com": pngOf(t, 2),
			serverHost: pngOf(t, 3), "example.com": nil,
		},
		down: map[string]bool{"down.example": true},
	}
}

func login(name, uri string) testvault.Item {
	content := map[string]any{"login": map[string]any{"username": "me"}}
	if uri != "" {
		content["login"].(map[string]any)["uris"] = []any{map[string]any{"uri": uri, "match": nil}}
	}
	return testvault.Item{Type: vault.Login, Name: name, Content: content}
}

// sites is a vault of logins whose icons are known, missing, unreachable or
// never asked for.
func sites() (*testvault.Vault, map[string]string) {
	v := testvault.New()
	ids := map[string]string{}
	for _, it := range []testvault.Item{
		login("GitHub", "https://github.com/login"),
		login("Gmail", "https://mail.google.com"),
		login("Google", "accounts.google.com"), // same image as Gmail
		login("Example", "https://example.com"),
		login("Down", "https://down.example"),
		login("App", "androidapp://com.example"),
		login("Onion", "http://abc.onion/"),
		login("No URI", ""),
		{Type: vault.Card, Name: "Card", Content: map[string]any{"card": map[string]any{"brand": "Visa"}}},
	} {
		ids[it.Name] = v.AddItem(it)
	}
	return v, ids
}

func mirrorIcons(t *testing.T, db *kp.Database, snap *vault.Snapshot, s *iconServer, refresh IconRefresh, group string) *Report {
	t.Helper()
	opts := Options{Group: group, Now: testNow, ServerHost: serverHost, IconRefresh: refresh}
	if s != nil {
		opts.Icons = s.fetch
	}
	r, err := Mirror(db, snap, opts)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// iconOf returns the PNG an entry or group shows, nil for a standard icon.
func iconOf(t *testing.T, db *kp.Database, u kp.UUID) []byte {
	t.Helper()
	if u.IsZero() {
		return nil
	}
	for _, ic := range db.Content.Meta.CustomIcons {
		if ic.UUID == u {
			png, err := base64.StdEncoding.DecodeString(ic.Data)
			if err != nil {
				t.Fatal(err)
			}
			return png
		}
	}
	t.Fatalf("icon %v is not in the database", u)
	return nil
}

func checkIcons(t *testing.T, db *kp.Database, want map[string][]byte) {
	t.Helper()
	for title, png := range want {
		if got := iconOf(t, db, entryTitled(t, db, title).CustomIconUUID); !bytes.Equal(got, png) {
			t.Errorf("%s: icon %x, want %x", title, got, png)
		}
	}
}

func mirrorGroupOf(db *kp.Database, snap *vault.Snapshot) *kp.Group {
	return findGroup(&db.Content.Root.Groups[0], (&mirror{account: snap.UserID}).uuid("root", ""))
}

func TestMirrorIcons(t *testing.T) {
	v, _ := sites()
	snap := unlockVault(t, v)
	s := newIconServer(t)
	db := New("pw", testCost)

	r := mirrorIcons(t, db, snap, s, IconsNew, "BW")
	checkCounts(t, r, map[Action]int{Created: 9})
	want := []string{"accounts.google.com", "down.example", "example.com", "github.com", "mail.google.com", serverHost}
	if len(s.asked) != 1 || !reflect.DeepEqual(s.asked[0], want) {
		t.Fatalf("asked %v, want one fetch of %v", s.asked, want)
	}
	if r.Icons.Fetched != 4 || r.Icons.None != 1 || len(r.Icons.Failed) != 1 {
		t.Errorf("icon report = %+v", r.Icons)
	}
	checkIcons(t, db, map[string][]byte{
		"GitHub": pngOf(t, 1), "Gmail": pngOf(t, 2), "Google": pngOf(t, 2),
		"Example": nil, "Down": nil, "App": nil, "Onion": nil, "No URI": nil, "Card": nil,
	})
	if n := len(db.Content.Meta.CustomIcons); n != 3 {
		t.Errorf("%d icons in the database, want 3 (GitHub, Google, server)", n)
	}
	if g := mirrorGroupOf(db, snap); !bytes.Equal(iconOf(t, db, g.CustomIconUUID), pngOf(t, 3)) || g.IconID != iconMirror {
		t.Errorf("the mirror's group does not show the server's icon")
	}
	for title, host := range map[string]string{"GitHub": "github.com", "Example": "example.com", "Down": "", "App": ""} {
		if got := customValue(entryTitled(t, db, title).CustomData, keyIcon); got != host {
			t.Errorf("%s: %s = %q, want %q", title, keyIcon, got, host)
		}
	}
	e := entryTitled(t, db, "GitHub")
	if !e.Times.LastModificationTime.Time.Equal(itemNamed(t, snap, "GitHub").RevisionDate) {
		t.Error("a new entry's modification time is not its item's")
	}

	// Only the host that could not be asked is asked again.
	n := len(s.asked)
	r = mirrorIcons(t, db, snap, s, IconsNew, "BW")
	if got := s.lastAsked(n); !reflect.DeepEqual(got, []string{"down.example"}) {
		t.Errorf("second run asked %v", got)
	}
	if r.Modified {
		t.Error("a second run modified the database")
	}
	checkCounts(t, r, map[Action]int{Unchanged: 9})

	// --fetch-missing: also the host that had no icon, which now has one.
	s.icons["example.com"] = pngOf(t, 4)
	n = len(s.asked)
	r = mirrorIcons(t, db, snap, s, IconsMissing, "BW")
	if got := s.lastAsked(n); !reflect.DeepEqual(got, []string{"down.example", "example.com"}) {
		t.Errorf("--fetch-missing asked %v", got)
	}
	checkIcons(t, db, map[string][]byte{"Example": pngOf(t, 4)})
	checkCounts(t, r, map[Action]int{Unchanged: 9})
	if e := entryTitled(t, db, "Example"); !e.Times.LastModificationTime.Time.Equal(testNow()) || len(e.Histories) > 0 {
		t.Error("an icon change does not update the modification time, or makes history")
	}

	// --refetch-all: every host; GitHub's new icon replaces the old one,
	// which no entry uses any more. The icons are bwbackup's whatever their
	// standard icon number: KeePassXC saves 0 with a custom icon.
	s.icons["github.com"], s.icons[serverHost] = pngOf(t, 5), pngOf(t, 8)
	delete(s.down, "down.example")
	mirrorGroupOf(db, snap).IconID = 0
	entryTitled(t, db, "GitHub").IconID = 7
	n = len(s.asked)
	r = mirrorIcons(t, db, snap, s, IconsAll, "BW")
	if got := s.lastAsked(n); !reflect.DeepEqual(got, want) {
		t.Errorf("--refetch-all asked %v, want %v", got, want)
	}
	checkIcons(t, db, map[string][]byte{"GitHub": pngOf(t, 5), "Down": nil})
	if g := mirrorGroupOf(db, snap); !bytes.Equal(iconOf(t, db, g.CustomIconUUID), pngOf(t, 8)) {
		t.Error("the mirror's group did not get the server's new icon")
	}
	for _, ic := range db.Content.Meta.CustomIcons {
		if ic.UUID == iconUUID(pngOf(t, 1)) {
			t.Error("GitHub's old icon is still in the database")
		}
	}
	checkCounts(t, r, map[Action]int{Unchanged: 9})
}

// TestMirrorIconsKeepUserChoice: an icon chosen in KeePass, standard or
// custom, is never replaced, and a custom icon bwbackup did not add is never
// removed.
func TestMirrorIconsKeepUserChoice(t *testing.T) {
	v, _ := sites()
	snap := unlockVault(t, v)
	s := newIconServer(t)
	db := New("pw", testCost)
	mirrorIcons(t, db, snap, s, IconsNew, "BW")

	mine := kp.CustomIcon{UUID: kp.NewUUID(), Data: "iVBORw0KGgo="}
	db.Content.Meta.CustomIcons = append(db.Content.Meta.CustomIcons, mine)
	gh := entryTitled(t, db, "GitHub")
	gh.CustomIconUUID = mine.UUID
	gm := entryTitled(t, db, "Gmail")
	gm.CustomIconUUID, gm.IconID = kp.UUID{}, 12
	unused := kp.CustomIcon{UUID: kp.NewUUID(), Data: "iVBORw0KGgo="}
	db.Content.Meta.CustomIcons = append(db.Content.Meta.CustomIcons, unused)

	s.icons["github.com"], s.icons["mail.google.com"] = pngOf(t, 6), pngOf(t, 7)
	r := mirrorIcons(t, db, snap, s, IconsAll, "BW")
	if gh := entryTitled(t, db, "GitHub"); gh.CustomIconUUID != mine.UUID {
		t.Error("the icon chosen for GitHub was replaced")
	}
	if gm := entryTitled(t, db, "Gmail"); !gm.CustomIconUUID.IsZero() || gm.IconID != 12 {
		t.Error("the standard icon chosen for Gmail was replaced")
	}
	if got := s.lastAsked(0); slices.Contains(got, "github.com") || slices.Contains(got, "mail.google.com") {
		t.Errorf("asked %v: hosts of user-chosen icons", got)
	}
	for _, u := range []kp.UUID{mine.UUID, unused.UUID} {
		if !slices.ContainsFunc(db.Content.Meta.CustomIcons, func(ic kp.CustomIcon) bool { return ic.UUID == u }) {
			t.Error("a custom icon bwbackup did not add was removed")
		}
	}
	checkCounts(t, r, map[Action]int{Unchanged: 9})
}

// TestMirrorIconsFollowURI: an item whose first URI changes gets the new
// host's icon; one that loses its URI goes back to the standard icon; an
// update keeps what was asked.
func TestMirrorIconsFollowURI(t *testing.T) {
	v, ids := sites()
	s := newIconServer(t)
	db := New("pw", testCost)
	mirrorIcons(t, db, unlockVault(t, v), s, IconsNew, "BW")

	v.Replace(ids["GitHub"], login("GitHub", "https://mail.google.com"))
	v.Replace(ids["Google"], login("Google", ""))
	example := login("Example", "https://example.com") // updated: still known to have no icon
	example.Content["login"].(map[string]any)["username"] = "someone else"
	v.Replace(ids["Example"], example)
	n := len(s.asked)
	r := mirrorIcons(t, db, unlockVault(t, v), s, IconsNew, "BW")
	if got := s.lastAsked(n); !reflect.DeepEqual(got, []string{"down.example"}) {
		t.Errorf("asked %v: mail.google.com's icon is already in the database", got)
	}
	checkIcons(t, db, map[string][]byte{"GitHub": pngOf(t, 2), "Google": nil})
	if got := customValue(entryTitled(t, db, "Google").CustomData, keyIcon); got != "" {
		t.Errorf("%s = %q on an entry without icon", keyIcon, got)
	}
	checkCounts(t, r, map[Action]int{Updated: 3, Unchanged: 6})
}

// TestMirrorIconsUpgrade: a file mirrored without icons gets them without any
// entry being updated, and keeps them when icons are turned off.
func TestMirrorIconsUpgrade(t *testing.T) {
	v, _ := sites()
	snap := unlockVault(t, v)
	db := New("pw", testCost)
	mirrorIcons(t, db, snap, nil, IconsNew, "")
	if len(db.Content.Meta.CustomIcons) != 0 {
		t.Fatal("icons without Options.Icons")
	}

	r := mirrorIcons(t, db, snap, newIconServer(t), IconsNew, "")
	checkCounts(t, r, map[Action]int{Unchanged: 9})
	gh := entryTitled(t, db, "GitHub")
	if !bytes.Equal(iconOf(t, db, gh.CustomIconUUID), pngOf(t, 1)) || len(gh.Histories) > 0 {
		t.Error("GitHub did not get its icon, or got a history")
	}
	if !gh.Times.LastModificationTime.Time.Equal(testNow()) {
		t.Error("the modification time did not change: a KeePass merge would not carry the icon")
	}
	if top := &db.Content.Root.Groups[0]; !bytes.Equal(iconOf(t, db, top.CustomIconUUID), pngOf(t, 3)) {
		t.Error("the new file's root group does not show the server's icon")
	}

	r = mirrorIcons(t, db, snap, nil, IconsNew, "")
	if r.Modified || gh.CustomIconUUID.IsZero() {
		t.Error("turning icons off changed the database")
	}
}

// TestMirrorIconsSparesRoot: the root group of a database bwbackup did not
// make keeps its icon.
func TestMirrorIconsSparesRoot(t *testing.T) {
	v, _ := sites()
	db := New("pw", testCost)
	top := &db.Content.Root.Groups[0]
	top.IconID = iconFolder
	mirrorIcons(t, db, unlockVault(t, v), newIconServer(t), IconsNew, "")
	if !top.CustomIconUUID.IsZero() || top.IconID != iconFolder {
		t.Error("the database's root group icon was changed")
	}
}

func TestMirrorIconsSaved(t *testing.T) {
	v, _ := sites()
	snap := unlockVault(t, v)
	s := newIconServer(t)
	db := New("pw", testCost)
	mirrorIcons(t, db, snap, s, IconsNew, "BW")
	path := filepath.Join(t.TempDir(), "v.kdbx")
	if err := Save(db, path); err != nil {
		t.Fatal(err)
	}
	db, err := Open(path, "pw")
	if err != nil {
		t.Fatal(err)
	}
	checkIcons(t, db, map[string][]byte{"GitHub": pngOf(t, 1), "Google": pngOf(t, 2)})
	n := len(s.asked)
	if r := mirrorIcons(t, db, snap, s, IconsNew, "BW"); r.Modified || !reflect.DeepEqual(s.lastAsked(n), []string{"down.example"}) {
		t.Errorf("after reopening: modified = %v, asked %v", r.Modified, s.lastAsked(n))
	}
}

// TestMirrorIconsVerifiesURI: a host is only asked for when the URI matches
// its checksum. A server can put another encrypted value, such as the
// password, in place of the URI: its "host" must not leave the machine. The
// entry keeps the icon it has.
func TestMirrorIconsVerifiesURI(t *testing.T) {
	v := testvault.New()
	id := v.AddItem(login("Swapped", "https://github.com"))
	v.AddItem(login("GitHub", "https://github.com"))
	s := newIconServer(t)
	db := New("pw", testCost)
	mirrorIcons(t, db, unlockVault(t, v), s, IconsNew, "")

	swapped := login("Swapped", "pass.word")
	other := sha256.Sum256([]byte("https://github.com"))
	for name, checksum := range map[string]any{"missing": nil, "of another URI": base64.StdEncoding.EncodeToString(other[:])} {
		swapped.Content["login"].(map[string]any)["uris"].([]any)[0].(map[string]any)["uriChecksum"] = checksum
		v.Replace(id, swapped)
		n := len(s.asked)
		r := mirrorIcons(t, db, unlockVault(t, v), s, IconsAll, "")
		if got := s.lastAsked(n); !reflect.DeepEqual(got, []string{"github.com", serverHost}) {
			t.Errorf("checksum %s: asked %v", name, got)
		}
		if r.Icons.Unverified != 1 {
			t.Errorf("checksum %s: icon report %+v", name, r.Icons)
		}
	}
	checkIcons(t, db, map[string][]byte{"Swapped": pngOf(t, 1), "GitHub": pngOf(t, 1)})
}
