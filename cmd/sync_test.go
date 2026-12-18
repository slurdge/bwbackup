package cmd

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/slurdge/bwbackup/internal/testvault"
	"github.com/slurdge/bwbackup/pkg/bwclient"
	"github.com/slurdge/bwbackup/pkg/keepass"
	"github.com/slurdge/bwbackup/pkg/vault"
	kp "github.com/tobischo/gokeepasslib/v3"
)

func syncArchive(t *testing.T) (*source, *testvault.Vault) {
	t.Helper()
	v := testvault.New("me@example.com", "master")
	folder := v.AddFolder("Work")
	v.AddItem(testvault.Item{Type: vault.Login, Name: "Site", FolderID: folder, Content: map[string]any{
		"login": map[string]any{"username": "me", "password": "pw", "uris": []any{map[string]any{"uri": "https://site.example", "match": nil}}},
	}, Attachments: []testvault.Attachment{{FileName: "recovery.txt", Content: []byte("codes")}}})
	v.AddItem(testvault.Item{Type: vault.SecureNote, Name: "Old", Trashed: true})
	return openArchive(t, v), v
}

// openArchive writes v as an archive and opens it, until the test ends.
func openArchive(t *testing.T, v *testvault.Vault) *source {
	t.Helper()
	path := filepath.Join(t.TempDir(), "a"+".bwbak.zip")
	if err := v.WriteArchive(path); err != nil {
		t.Fatal(err)
	}
	src, err := archiveSource(path, func(email string) (string, error) {
		if email != v.Email {
			t.Errorf("asked for the password of %q", email)
		}
		return v.Password, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { src.close() })
	return src
}

// checkFiles checks that the entries in the KeePass file hold the content of
// every attachment of src, and returns how many there are.
func checkFiles(t *testing.T, kdbx, password string, src *source) int {
	t.Helper()
	db, err := keepass.Open(kdbx, password)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string][]string{} // item ID → contents, sorted
	var walk func(g *kp.Group)
	walk = func(g *kp.Group) {
		for _, e := range g.Entries {
			for _, d := range e.CustomData {
				if d.Key != "bwbackup.id" {
					continue
				}
				for _, b := range e.Binaries {
					got[d.Value] = append(got[d.Value], string(db.FindBinary(b.Value.ID).Content))
				}
				slices.Sort(got[d.Value])
			}
		}
		for i := range g.Groups {
			walk(&g.Groups[i])
		}
	}
	walk(&db.Content.Root.Groups[0])
	n := 0
	for _, it := range src.snap.Items {
		var want []string
		for _, a := range it.Attachments {
			data, err := src.file(it.ID, a)
			if err != nil {
				t.Fatalf("attachment %s/%s: %v", it.ID, a.ID, err)
			}
			want = append(want, string(data))
			n++
		}
		slices.Sort(want)
		if !slices.Equal(got[it.ID], want) {
			t.Errorf("item %s: the entry holds %d file(s) that differ from its %d attachment(s)", it.ID, len(got[it.ID]), len(want))
		}
	}
	return n
}

func TestSyncFromArchive(t *testing.T) {
	src, _ := syncArchive(t)
	kdbx := filepath.Join(t.TempDir(), "v.kdbx")
	reuse := func(bool) (string, error) { return "", nil }

	var out strings.Builder
	if err := mirrorInto(kdbx, src, syncOptions{}, reuse, &out); err != nil {
		t.Fatal(err)
	}
	want := "KeePass file written: " + kdbx + "\n  2 created, 0 updated, 0 moved, 0 recycled, 0 unchanged\n"
	if out.String() != want {
		t.Errorf("output:\n%s\nwant:\n%s", out.String(), want)
	}
	db, err := keepass.Open(kdbx, "master") // the master password, reused
	if err != nil {
		t.Fatal(err)
	}
	if name := db.Content.Root.Groups[0].Groups[0].Name; name != "Work" { // at the top level
		t.Errorf("first group is %q", name)
	}
	if n := checkFiles(t, kdbx, "master", src); n != 1 {
		t.Errorf("%d attachment(s)", n)
	}

	before, _ := os.ReadFile(kdbx)
	out.Reset()
	if err := mirrorInto(kdbx, src, syncOptions{}, reuse, &out); err != nil {
		t.Fatal(err)
	}
	if after, _ := os.ReadFile(kdbx); !bytes.Equal(before, after) || !strings.HasPrefix(out.String(), "KeePass file already up to date") {
		t.Errorf("a run without changes rewrote the file:\n%s", out.String())
	}

	wrong := func(bool) (string, error) { return "wrong", nil }
	if err := mirrorInto(kdbx, src, syncOptions{}, wrong, &out); err == nil {
		t.Error("a wrong KeePass password was accepted")
	}
}

func TestSyncOwnPassword(t *testing.T) {
	src, _ := syncArchive(t)
	kdbx := filepath.Join(t.TempDir(), "v.kdbx")
	var asked []bool
	own := func(newFile bool) (string, error) { asked = append(asked, newFile); return "other", nil }
	for range 2 {
		if err := mirrorInto(kdbx, src, syncOptions{Group: "BW"}, own, &strings.Builder{}); err != nil {
			t.Fatal(err)
		}
	}
	if len(asked) != 2 || !asked[0] || asked[1] {
		t.Errorf("asked for a new file: %v", asked)
	}
	db, err := keepass.Open(kdbx, "other")
	if err != nil {
		t.Fatal(err)
	}
	if name := db.Content.Root.Groups[0].Groups[0].Name; name != "BW" {
		t.Errorf("mirror group %q", name)
	}
}

func TestSyncDefaultFile(t *testing.T) {
	src, _ := syncArchive(t)
	if got := filepath.Base(src.kdbx); got != "a.kdbx" {
		t.Errorf("default file of a.bwbak.zip: %q", src.kdbx)
	}
	for archive, want := range map[string]string{
		filepath.Join("d", "me@example.com@eu-20261218-170000.bwbak.zip"): filepath.Join("d", "me@example.com@eu-20261218-170000.kdbx"),
		"renamed.zip": "renamed.kdbx",
		"bare":        "bare.kdbx",
	} {
		if got := besideArchive(archive); got != want {
			t.Errorf("besideArchive(%q) = %q, want %q", archive, got, want)
		}
	}
}

func TestSyncDryRun(t *testing.T) {
	src, _ := syncArchive(t)
	kdbx := filepath.Join(t.TempDir(), "v.kdbx")
	never := func(bool) (string, error) { return "", errors.New("no password needed for a dry run") }
	var out strings.Builder
	opts := syncOptions{DryRun: true, Icons: iconFetcher(context.Background(), bwclient.CloudUS, true)} // fetches nothing
	if err := mirrorInto(kdbx, src, opts, never, &out); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(kdbx); err == nil {
		t.Error("a dry run wrote the file")
	}
	for _, want := range []string{"Dry run, nothing written", "  created   Site\n", "  created   Old\n", "2 created", "1 website icon(s) to fetch"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, out.String())
		}
	}
}

func TestSyncReportsFailures(t *testing.T) {
	v := testvault.New("me@example.com", "master")
	v.Tamper(v.AddItem(testvault.Item{Type: vault.SecureNote, Name: "Bad"}))
	src := openArchive(t, v)
	var out strings.Builder
	err := mirrorInto(filepath.Join(t.TempDir(), "v.kdbx"), src, syncOptions{}, func(bool) (string, error) { return "", nil }, &out)
	var e *exitError
	if !errors.As(err, &e) || e.code != exitPartial || !strings.Contains(out.String(), "1 skipped") {
		t.Errorf("err = %v, output:\n%s", err, out.String())
	}
}

func TestSyncMissingAttachments(t *testing.T) {
	reuse := func(bool) (string, error) { return "", nil }
	// Left out at backup time (--no-attachments): not a failure.
	v := testvault.New("me@example.com", "master")
	v.AddItem(testvault.Item{Type: vault.SecureNote, Name: "Docs", Attachments: []testvault.Attachment{{FileName: "a", Content: []byte("a"), Skipped: true}}})
	var out strings.Builder
	if err := mirrorInto(filepath.Join(t.TempDir(), "v.kdbx"), openArchive(t, v), syncOptions{}, reuse, &out); err != nil {
		t.Errorf("err = %v", err)
	}

	// Failed to download at backup time: a failure, the rest is written.
	v = testvault.New("me@example.com", "master")
	v.AddItem(testvault.Item{Type: vault.SecureNote, Name: "Docs", Attachments: []testvault.Attachment{
		{FileName: "a", Content: []byte("a"), NotDownloaded: true}, {FileName: "b", Content: []byte("b")},
	}})
	kdbx := filepath.Join(t.TempDir(), "v.kdbx")
	err := mirrorInto(kdbx, openArchive(t, v), syncOptions{}, reuse, &out)
	var e *exitError
	if !errors.As(err, &e) || e.code != exitPartial || !strings.Contains(err.Error(), "1 item(s)") {
		t.Errorf("err = %v", err)
	}
	if db, err := keepass.Open(kdbx, "master"); err != nil || len(db.Content.Root.Groups[0].Entries[0].Binaries) != 1 {
		t.Errorf("the entry lacks the attachment that was backed up (err %v)", err)
	}
}
