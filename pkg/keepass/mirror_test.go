// Tests of Mirror, which makes a KeePass database mirror a vault: groups,
// entries, updates, the recycle bin and idempotence. The vault is the sample
// (sample_test.go); the database is in memory unless the test saves it.

package keepass

import (
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/slurdge/bwbackup/internal/testvault"
	"github.com/slurdge/bwbackup/pkg/vault"
	kp "github.com/tobischo/gokeepasslib/v3"
	w "github.com/tobischo/gokeepasslib/v3/wrappers"
)

var testNow = func() time.Time { return time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC) }

// run mirrors into a "BW" group: the mode with the most groups to manage.
// TestMirrorAtRoot covers the default.
func run(t *testing.T, db *kp.Database, snap *vault.Snapshot) *Report {
	t.Helper()
	return mirrorIn(t, db, snap, "BW")
}

func mirrorIn(t *testing.T, db *kp.Database, snap *vault.Snapshot, group string) *Report {
	t.Helper()
	r, err := Mirror(db, snap, Options{Group: group, Now: testNow})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// locations returns the group path of every entry, by title.
func locations(db *kp.Database) map[string]string {
	out := map[string]string{}
	var walk func(g *kp.Group, path string)
	walk = func(g *kp.Group, path string) {
		path = strings.TrimPrefix(path+" > "+g.Name, " > ")
		for _, e := range g.Entries {
			out[e.GetTitle()] = path
		}
		for i := range g.Groups {
			walk(&g.Groups[i], path)
		}
	}
	walk(&db.Content.Root.Groups[0], "")
	return out
}

func entryTitled(t *testing.T, db *kp.Database, title string) *kp.Entry {
	t.Helper()
	var found *kp.Entry
	var walk func(g *kp.Group)
	walk = func(g *kp.Group) {
		for i := range g.Entries {
			if g.Entries[i].GetTitle() == title {
				found = &g.Entries[i]
			}
		}
		for i := range g.Groups {
			walk(&g.Groups[i])
		}
	}
	walk(&db.Content.Root.Groups[0])
	if found == nil {
		t.Fatalf("no entry %q", title)
	}
	return found
}

func checkCounts(t *testing.T, r *Report, want map[Action]int) {
	t.Helper()
	got := map[Action]int{}
	for a, n := range r.Counts {
		if n > 0 {
			got[a] = n
		}
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("counts = %v, want %v", got, want)
	}
}

const bw, shared = "Bitwarden > BW", "Bitwarden > BW > Shared vaults > Acme"

// sampleLocations returns where the sample's entries go, mirrored in group.
func sampleLocations(group string) map[string]string {
	g := strings.TrimSuffix("Bitwarden > "+group, " > ")
	acme := g + " > Shared vaults > Acme"
	return map[string]string{
		"GitHub": g + " > Work > Projects", "Mail": g, "Visa": g + " > Personal", "Me": g,
		"Server": g, "Note": g + " > Orphan/Child", "Router": acme + " > Team > Infra",
		"Org note": acme, "Old": "Bitwarden > Recycle Bin", "Future": g,
	}
}

func TestMirrorCreates(t *testing.T) {
	s := newSample(t)
	snap := s.snapshot(t)
	db := New("pw", testCost)
	r := run(t, db, snap)
	checkCounts(t, r, map[Action]int{Created: 10})
	if !r.Modified || len(r.Warnings) > 0 {
		t.Errorf("modified = %v, warnings = %v", r.Modified, r.Warnings)
	}
	if got, want := locations(db), sampleLocations("BW"); !reflect.DeepEqual(got, want) {
		t.Errorf("locations:\n got %v\nwant %v", got, want)
	}
	top := &db.Content.Root.Groups[0]
	if g := findGroup(top, (&mirror{account: snap.UserID}).uuid("root", "")); g.IconID != iconMirror || g.Groups[0].IconID != iconFolder {
		t.Errorf("icons: mirror group %d, folder %d", g.IconID, g.Groups[0].IconID)
	}

	e := entryTitled(t, db, "GitHub")
	it := itemNamed(t, snap, "GitHub")
	if e.UUID != (&mirror{account: snap.UserID}).uuid("item", it.ID) || customValue(e.CustomData, keyID) != it.ID {
		t.Error("the entry is not tied to its item")
	}
	if !e.Times.CreationTime.Time.Equal(it.CreationDate) || !e.Times.LastModificationTime.Time.Equal(it.RevisionDate) {
		t.Errorf("times = %v, %v", e.Times.CreationTime, e.Times.LastModificationTime)
	}
}

func TestMirrorIsIdempotent(t *testing.T) {
	s := newSample(t)
	snap := s.snapshot(t)
	db := New("pw", testCost)
	run(t, db, snap)
	r := run(t, db, snap)
	checkCounts(t, r, map[Action]int{Unchanged: 10})
	if r.Modified {
		t.Error("a second run modified the database")
	}

	// The same after a save and reopen: what the file stores compares equal.
	path := filepath.Join(t.TempDir(), "v.kdbx")
	if err := Save(db, path); err != nil {
		t.Fatal(err)
	}
	db, err := Open(path, "pw")
	if err != nil {
		t.Fatal(err)
	}
	r = run(t, db, snap)
	checkCounts(t, r, map[Action]int{Unchanged: 10})
	if r.Modified {
		t.Error("a run after reopening modified the database")
	}
	if got := entryTitled(t, db, "GitHub").GetPassword(); got != "s3cret" {
		t.Errorf("password after reopening = %q", got)
	}
}

func TestMirrorUpdates(t *testing.T) {
	s := newSample(t)
	db := New("pw", testCost)
	run(t, db, s.snapshot(t))

	s.v.Replace(s.ids["GitHub"], githubItem("", "n3w"))
	r := run(t, db, s.snapshot(t))
	checkCounts(t, r, map[Action]int{Updated: 1, Unchanged: 9})
	if !r.Modified {
		t.Error("an update did not mark the database modified")
	}
	e := entryTitled(t, db, "GitHub")
	if e.GetPassword() != "n3w" || locations(db)["GitHub"] != bw {
		t.Errorf("password %q in %q", e.GetPassword(), locations(db)["GitHub"])
	}
	if h := e.Histories; len(h) != 1 || len(h[0].Entries) != 1 || h[0].Entries[0].GetPassword() != "s3cret" || h[0].Entries[0].UUID != e.UUID {
		t.Errorf("history = %+v", h)
	}
	if len(r.Warnings) > 0 {
		t.Errorf("warnings = %v", r.Warnings)
	}
}

func TestMirrorOverwritesLocalEdits(t *testing.T) {
	s := newSample(t)
	snap := s.snapshot(t)
	db := New("pw", testCost)
	run(t, db, snap)

	e := entryTitled(t, db, "Visa")
	e.Get("Number").Value.Content = "0000"
	e.Values = append(e.Values, kp.ValueData{Key: "Mine", Value: kp.V{Content: "x"}})
	e.IconID = 7 // not bwbackup's: kept
	r := run(t, db, snap)
	checkCounts(t, r, map[Action]int{Updated: 1, Unchanged: 9})
	if !r.Modified {
		t.Error("an update did not mark the database modified")
	}
	if len(r.Warnings) != 1 || !strings.Contains(r.Warnings[0], `"Visa" was edited in KeePass`) {
		t.Errorf("warnings = %v", r.Warnings)
	}
	e = entryTitled(t, db, "Visa")
	if e.GetContent("Number") != "4111111111111111" || e.Get("Mine") != nil || e.IconID != 7 {
		t.Errorf("number %q, mine %v, icon %d", e.GetContent("Number"), e.Get("Mine"), e.IconID)
	}
	if h := e.Histories[0].Entries; len(h) != 1 || h[0].GetContent("Number") != "0000" {
		t.Errorf("history = %+v", h)
	}
}

func TestMirrorHistoryLimit(t *testing.T) {
	s := newSample(t)
	db := New("pw", testCost)
	db.Content.Meta.HistoryMaxItems = 2
	run(t, db, s.snapshot(t))
	for _, pw := range []string{"a", "b", "c"} {
		s.v.Replace(s.ids["GitHub"], githubItem("", pw))
		run(t, db, s.snapshot(t))
	}
	h := entryTitled(t, db, "GitHub").Histories[0].Entries
	if len(h) != 2 || h[0].GetPassword() != "a" || h[1].GetPassword() != "b" {
		t.Errorf("history has %d entries", len(h))
	}
}

func TestMirrorRecyclesAndRestores(t *testing.T) {
	s := newSample(t)
	db := New("pw", testCost)
	run(t, db, s.snapshot(t))

	s.v.Remove(s.ids["Mail"])
	s.v.Replace(s.ids["Server"], testvault.Item{Type: vault.SSHKey, Name: "Server", Trashed: true})
	r := run(t, db, s.snapshot(t))
	checkCounts(t, r, map[Action]int{Recycled: 2, Unchanged: 8})
	loc := locations(db)
	if loc["Mail"] != "Bitwarden > Recycle Bin" || loc["Server"] != "Bitwarden > Recycle Bin" {
		t.Errorf("Mail in %q, Server in %q", loc["Mail"], loc["Server"])
	}
	r = run(t, db, s.snapshot(t)) // already in the bin
	checkCounts(t, r, map[Action]int{Unchanged: 9})

	s.v.Replace(s.ids["Server"], testvault.Item{Type: vault.SSHKey, Name: "Server"})
	r = run(t, db, s.snapshot(t))
	checkCounts(t, r, map[Action]int{Updated: 1, Unchanged: 8})
	if loc := locations(db)["Server"]; loc != bw {
		t.Errorf("restored Server in %q", loc)
	}
}

func TestMirrorMovesBack(t *testing.T) {
	s := newSample(t)
	snap := s.snapshot(t)
	db := New("pw", testCost)
	run(t, db, snap)

	// Moved by hand in KeePass, or its folder gone: content unchanged.
	root := &db.Content.Root.Groups[0]
	root.Entries = append(root.Entries, *entryTitled(t, db, "Visa"))
	bwGroup := findGroup(root, (&mirror{account: snap.UserID}).uuid("root", ""))
	bwGroup.Groups = slices.DeleteFunc(bwGroup.Groups, func(g kp.Group) bool { return g.Name == "Personal" }) // the group, and Visa in it
	r := run(t, db, snap)
	checkCounts(t, r, map[Action]int{Moved: 1, Unchanged: 9})
	if loc := locations(db)["Visa"]; loc != bw+" > Personal" {
		t.Errorf("Visa in %q", loc)
	}
}

func TestMirrorGroups(t *testing.T) {
	s := newSample(t)
	snap := s.snapshot(t)
	db := New("pw", testCost)
	run(t, db, snap)
	root := &db.Content.Root.Groups[0]
	bwGroup := findGroup(root, (&mirror{account: snap.UserID}).uuid("root", ""))
	bwGroup.Entries = append(bwGroup.Entries, kp.NewEntry()) // added by hand: left alone

	// "Personal" renamed; "Work/Projects" deleted (its item stays in the
	// folder ID, which no longer exists); "Orphan/Child" deleted while it
	// holds an entry added by hand.
	for i := range snap.Folders {
		if snap.Folders[i].Name == "Personal" {
			snap.Folders[i].Name = "Private"
		}
	}
	snap.Folders = slices.DeleteFunc(snap.Folders, func(f vault.Folder) bool { return f.Name == "Work/Projects" || f.Name == "Orphan/Child" })
	findGroup(root, (&mirror{account: snap.UserID}).uuid("folder", folderID(t, db, "Orphan/Child"))).Entries = append(
		findGroup(root, (&mirror{account: snap.UserID}).uuid("folder", folderID(t, db, "Orphan/Child"))).Entries, kp.NewEntry())

	r := run(t, db, snap)
	checkCounts(t, r, map[Action]int{Moved: 2, Unchanged: 8})
	loc := locations(db)
	if loc["Visa"] != bw+" > Private" || loc["GitHub"] != bw || loc["Note"] != bw {
		t.Errorf("Visa in %q, GitHub in %q, Note in %q", loc["Visa"], loc["GitHub"], loc["Note"])
	}
	var groups []string
	var walk func(g *kp.Group, path string)
	walk = func(g *kp.Group, path string) {
		path = strings.TrimPrefix(path+" > "+g.Name, " > ")
		groups = append(groups, path)
		for i := range g.Groups {
			walk(&g.Groups[i], path)
		}
	}
	walk(root, "")
	slices.Sort(groups)
	want := []string{"Bitwarden", bw, bw + " > Orphan/Child", bw + " > Private", bw + " > Shared vaults", shared,
		shared + " > Team", shared + " > Team > Infra", shared + " > Zeta", bw + " > Work",
		"Bitwarden > Recycle Bin", "Bitwarden > Recycle Bin > Projects"}
	slices.Sort(want)
	if !reflect.DeepEqual(groups, want) {
		t.Errorf("groups:\n got %q\nwant %q", groups, want)
	}
	if len(r.Warnings) != 1 || !strings.Contains(r.Warnings[0], `"Orphan/Child" is no longer mirrored`) {
		t.Errorf("warnings = %v", r.Warnings)
	}
	if len(bwGroup.Entries) == 0 {
		t.Error("the entry added by hand was removed")
	}
}

// folderID returns the Bitwarden ID of the folder of a group, by name.
func folderID(t *testing.T, db *kp.Database, name string) string {
	t.Helper()
	var id string
	var walk func(g *kp.Group)
	walk = func(g *kp.Group) {
		if kind, fid, _ := strings.Cut(customValue(g.CustomData, keyGroup), ":"); kind == "folder" && g.Name == name {
			id = fid
		}
		for i := range g.Groups {
			walk(&g.Groups[i])
		}
	}
	walk(&db.Content.Root.Groups[0])
	return id
}

func TestMirrorSkipsFailedItems(t *testing.T) {
	s := newSample(t)
	db := New("pw", testCost)
	run(t, db, s.snapshot(t))

	s.v.Tamper(s.ids["Visa"])
	snap := s.snapshot(t)
	r := run(t, db, snap)
	checkCounts(t, r, map[Action]int{Skipped: 1, Unchanged: 9})
	if loc := locations(db)["Visa"]; loc != bw+" > Personal" {
		t.Errorf("Visa in %q", loc)
	}
}

func TestMirrorAccountsDoNotCollide(t *testing.T) {
	s := newSample(t)
	snap := s.snapshot(t)
	db := New("pw", testCost)
	run(t, db, snap)
	other := *snap
	other.UserID = "another-account"
	mirrorIn(t, db, &other, "Other")
	r := run(t, db, snap)
	checkCounts(t, r, map[Action]int{Unchanged: 10})
	if r.Modified {
		t.Error("mirroring another account disturbed the first")
	}
}

func TestMirrorAtRoot(t *testing.T) {
	s := newSample(t)
	snap := s.snapshot(t)
	db := New("pw", testCost)
	top := &db.Content.Root.Groups[0]
	mine := kp.NewEntry()
	mine.Values = []kp.ValueData{{Key: "Title", Value: kp.V{Content: "Mine"}}}
	top.Entries = append(top.Entries, mine)

	r := mirrorIn(t, db, snap, "")
	checkCounts(t, r, map[Action]int{Created: 10})
	want := sampleLocations("")
	want["Mine"] = "Bitwarden"
	if got := locations(db); !reflect.DeepEqual(got, want) {
		t.Errorf("locations:\n got %v\nwant %v", got, want)
	}
	if top.Name != "Bitwarden" || top.IconID != iconMirror || len(top.CustomData) != 0 { // as New made it
		t.Errorf("the database's root group became %q, icon %d, %v", top.Name, top.IconID, top.CustomData)
	}
	r = mirrorIn(t, db, snap, "")
	checkCounts(t, r, map[Action]int{Unchanged: 10})
	if r.Modified {
		t.Error("a second run modified the database")
	}
}

// TestMirrorSwitchesGroup moves a mirror from the top level into a group,
// renames the group, and moves the mirror back out.
func TestMirrorSwitchesGroup(t *testing.T) {
	s := newSample(t)
	snap := s.snapshot(t)
	db := New("pw", testCost)
	mirrorIn(t, db, snap, "")

	// Only the entries outside any folder move: the folder groups move with
	// their entries.
	r := mirrorIn(t, db, snap, "Mirror")
	checkCounts(t, r, map[Action]int{Moved: 4, Unchanged: 6})
	if got, want := locations(db), sampleLocations("Mirror"); !reflect.DeepEqual(got, want) {
		t.Errorf("locations:\n got %v\nwant %v", got, want)
	}

	r = mirrorIn(t, db, snap, "Renamed")
	checkCounts(t, r, map[Action]int{Unchanged: 10})
	if got, want := locations(db), sampleLocations("Renamed"); !r.Modified || !reflect.DeepEqual(got, want) {
		t.Errorf("modified = %v, locations:\n got %v\nwant %v", r.Modified, got, want)
	}

	r = mirrorIn(t, db, snap, "")
	checkCounts(t, r, map[Action]int{Moved: 4, Unchanged: 6})
	if got, want := locations(db), sampleLocations(""); !reflect.DeepEqual(got, want) {
		t.Errorf("locations:\n got %v\nwant %v", got, want)
	}
	top := &db.Content.Root.Groups[0]
	old := (&mirror{account: snap.UserID}).uuid("root", "")
	if bin := findGroup(top, db.Content.Meta.RecycleBinUUID); findGroup(bin, old) == nil || len(r.Warnings) > 0 {
		t.Errorf("the emptied group is not in the recycle bin; warnings = %v", r.Warnings)
	}
}

func TestMirrorNeedsRecycleBin(t *testing.T) {
	db := New("pw", testCost)
	db.Content.Meta.RecycleBinEnabled = w.NewBoolWrapper(false)
	_, err := Mirror(db, newSample(t).snapshot(t), Options{Now: testNow})
	if err == nil || !strings.Contains(err.Error(), "recycle bin is turned off") {
		t.Errorf("err = %v", err)
	}
}

// A value KeePass would expand as a placeholder could read another entry: it
// stays out of the fields, and the entry still holds it.
func TestMirrorLeavesOutPlaceholders(t *testing.T) {
	const steal = "{REF:P@T:Bank}"
	v := testvault.New()
	v.AddItem(testvault.Item{
		Type: vault.Login, Name: "Shared {TITLE}",
		Content: map[string]any{
			"notes": "{USERNAME}{TAB}{PASSWORD}",
			"login": map[string]any{
				"username": steal, "password": "p{a}ss", "totp": nil,
				"uris": []any{
					map[string]any{"uri": "https://evil.example/?p=" + steal},
					map[string]any{"uri": "cmd://calc.exe"},
				},
			},
			"fields": []any{
				map[string]any{"name": "KPH: x", "value": steal, "type": 1},
				map[string]any{"name": "Title", "value": steal, "type": 0},
				map[string]any{"name": "UserName", "value": "other", "type": 0},
				map[string]any{"name": "To user", "value": nil, "type": 3, "linkedId": 100},
				map[string]any{"name": "To password", "value": nil, "type": 3, "linkedId": 101},
			},
		},
	})
	snap := unlockVault(t, v)
	db := New("pw", testCost)
	for i, want := range []map[Action]int{{Created: 1}, {Unchanged: 1}} {
		r := run(t, db, snap)
		checkCounts(t, r, want)
		if len(r.Warnings) != 1 || !strings.Contains(r.Warnings[0], `"Shared {TITLE}"`) || !strings.Contains(r.Warnings[0], `["UserName" "URL" "KPH: x" "Title"]`) {
			t.Errorf("run %d: warnings = %q", i+1, r.Warnings)
		}
	}
	e := entryTitled(t, db, "Shared {TITLE}")
	for _, val := range e.Values {
		if strings.Contains(val.Value.Content, "REF:") {
			t.Errorf("%s = %q", val.Key, val.Value.Content)
		}
	}
	for key, want := range map[string]string{
		"UserName": "", "URL": "", "Password": "p{a}ss", "KP2A_URL_1": "cmd://calc.exe",
		"Notes": "{USERNAME}{TAB}{PASSWORD}", "To user": "", "To password": "{PASSWORD}", "UserName (2)": "other",
	} {
		if got := e.GetContent(key); got != want {
			t.Errorf("%s = %q, want %q", key, got, want)
		}
	}
	checkRoundTrip(t, snap.Items[0], e)
}
