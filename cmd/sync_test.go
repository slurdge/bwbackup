package cmd

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/slurdge/bwbackup/internal/testvault"
	"github.com/slurdge/bwbackup/pkg/keepass"
	"github.com/slurdge/bwbackup/pkg/vault"
)

func syncArchive(t *testing.T) (*source, *testvault.Vault) {
	t.Helper()
	v := testvault.New("me@example.com", "master")
	folder := v.AddFolder("Work")
	v.AddItem(testvault.Item{Type: vault.Login, Name: "Site", FolderID: folder, Content: map[string]any{
		"login": map[string]any{"username": "me", "password": "pw"},
	}})
	v.AddItem(testvault.Item{Type: vault.SecureNote, Name: "Old", Trashed: true})
	path := filepath.Join(t.TempDir(), "a"+".bwbak.zip")
	if err := v.WriteArchive(path); err != nil {
		t.Fatal(err)
	}
	src, err := archiveSource(path, func(email string) (string, error) {
		if email != "me@example.com" {
			t.Errorf("asked for the password of %q", email)
		}
		return "master", nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return src, v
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
	if err := mirrorInto(kdbx, src, syncOptions{DryRun: true}, never, &out); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(kdbx); err == nil {
		t.Error("a dry run wrote the file")
	}
	for _, want := range []string{"Dry run, nothing written", "  created   Site\n", "  created   Old\n", "2 created"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, out.String())
		}
	}
}

func TestSyncReportsFailures(t *testing.T) {
	v := testvault.New("me@example.com", "master")
	v.Tamper(v.AddItem(testvault.Item{Type: vault.SecureNote, Name: "Bad"}))
	path := filepath.Join(t.TempDir(), "a.bwbak.zip")
	if err := v.WriteArchive(path); err != nil {
		t.Fatal(err)
	}
	src, err := archiveSource(path, func(string) (string, error) { return "master", nil })
	if err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	err = mirrorInto(filepath.Join(t.TempDir(), "v.kdbx"), src, syncOptions{}, func(bool) (string, error) { return "", nil }, &out)
	var e *exitError
	if !errors.As(err, &e) || e.code != exitPartial || !strings.Contains(out.String(), "1 skipped") {
		t.Errorf("err = %v, output:\n%s", err, out.String())
	}
}
