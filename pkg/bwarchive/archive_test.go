// Tests of the archive format: file names, safe attachment paths, writing an
// archive and reading it back, never overwriting a file, leaving nothing
// behind when aborted, and detecting corrupted or unknown files. The archives
// are built directly: their content is opaque here.

package bwarchive

import (
	"archive/zip"
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestFileName(t *testing.T) {
	ts := time.Date(2026, 12, 18, 14, 30, 5, 0, time.FixedZone("CET", 3600))
	tests := []struct{ email, server, want string }{
		{"Me@Example.com", "bitwarden.eu", "me@example.com@bitwarden.eu-20261218-133005" + Extension},
		{" me@example.com ", "vault.example.com_8443", "me@example.com@vault.example.com_8443-20261218-133005" + Extension},
		{`a/b\c:d*e?f"g<h>i|j@x`, "srv", "a_b_c_d_e_f_g_h_i_j@x@srv-20261218-133005" + Extension},
	}
	for _, tt := range tests {
		if got := FileName(tt.email, tt.server, ts); got != tt.want {
			t.Errorf("FileName(%q, %q) = %q, want %q", tt.email, tt.server, got, tt.want)
		}
	}
}

func TestAttachmentPathRejectsUnsafeIDs(t *testing.T) {
	for _, id := range []string{"", "..", "../x", "a/b", `a\b`, "a b"} {
		if _, err := AttachmentPath(id, "ok"); err == nil {
			t.Errorf("cipher id %q accepted", id)
		}
		if _, err := AttachmentPath("ok", id); err == nil {
			t.Errorf("attachment id %q accepted", id)
		}
	}
	if p, err := AttachmentPath("6f1c2d3e-0000-4000-8000-000000000001", "x1y2z3"); err != nil || p != "attachments/6f1c2d3e-0000-4000-8000-000000000001/x1y2z3.bin" {
		t.Errorf("AttachmentPath = %q, %v", p, err)
	}
}

func writeSample(t *testing.T, path string) Manifest {
	t.Helper()
	w, err := Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.AddFile(SyncFile, []byte(`{"ciphers":[]}`)); err != nil {
		t.Fatal(err)
	}
	if err := w.AddFile("identity.json", []byte(`{"Key":"2.x|y|z"}`)); err != nil { // as older versions wrote
		t.Fatal(err)
	}
	if _, err := w.AddAttachment("c1", "a1", bytes.NewReader([]byte{2, 0, 1, 2, 3})); err != nil {
		t.Fatal(err)
	}
	mem := 64
	m := Manifest{
		CreatedAt: time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC),
		Email:     "me@example.com",
		KDF:       KDF{Type: 1, Iterations: 3, Memory: &mem},
		Counts:    Counts{Attachments: 1, AttachmentsSaved: 1},
	}
	if err := w.Commit(&m); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x"+Extension)
	want := writeSample(t, path)

	a, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	if err := a.Verify(); err != nil {
		t.Fatal(err)
	}
	if a.Manifest.Format != FormatVersion || a.Manifest.Email != want.Email || *a.Manifest.KDF.Memory != 64 {
		t.Errorf("manifest = %+v", a.Manifest)
	}
	if len(a.Manifest.Files) != 3 {
		t.Errorf("manifest lists %d files, want 3", len(a.Manifest.Files))
	}
	if got, err := a.ReadFile(SyncFile); err != nil || string(got) != `{"ciphers":[]}` {
		t.Errorf("ReadFile(sync) = %q, %v", got, err)
	}
	if got, err := a.ReadAttachment("c1", "a1"); err != nil || !bytes.Equal(got, []byte{2, 0, 1, 2, 3}) {
		t.Errorf("ReadAttachment = %v, %v", got, err)
	}
	if !a.HasFile("identity.json") || a.HasFile("nope") {
		t.Error("HasFile is wrong")
	}

	// No temporary file is left behind.
	entries, _ := os.ReadDir(filepath.Dir(path))
	if len(entries) != 1 {
		t.Errorf("directory holds %d entries, want only the archive", len(entries))
	}
}

func TestCreateRefusesToOverwrite(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x"+Extension)
	writeSample(t, path)
	if _, err := Create(path); err == nil {
		t.Fatal("Create overwrote an existing archive")
	}
}

func TestAbortLeavesNothing(t *testing.T) {
	dir := t.TempDir()
	w, err := Create(filepath.Join(dir, "x"+Extension))
	if err != nil {
		t.Fatal(err)
	}
	_ = w.AddFile(SyncFile, []byte("{}"))
	w.Abort()
	w.Abort() // safe twice
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Errorf("Abort left %d entries", len(entries))
	}
}

// rewrite copies an archive, replacing the content of one entry.
func rewrite(t *testing.T, src, dst, name string, content []byte) {
	t.Helper()
	zr, err := zip.OpenReader(src)
	if err != nil {
		t.Fatal(err)
	}
	defer zr.Close()
	out, err := os.Create(dst)
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	zw := zip.NewWriter(out)
	for _, f := range zr.File {
		w, _ := zw.Create(f.Name)
		if f.Name == name {
			w.Write(content)
			continue
		}
		r, _ := f.Open()
		io.Copy(w, r)
		r.Close()
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestDetectsCorruption(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "good"+Extension)
	writeSample(t, good)
	bad := filepath.Join(dir, "bad"+Extension)
	rewrite(t, good, bad, SyncFile, []byte(`{"ciphers":[{}]}`))

	a, err := Open(bad)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	if err := a.Verify(); err == nil || !strings.Contains(err.Error(), "corrupted") {
		t.Errorf("Verify = %v, want corruption error", err)
	}
	if _, err := a.ReadFile(SyncFile); err == nil {
		t.Error("ReadFile returned corrupted data")
	}
	if _, err := a.ReadFile("identity.json"); err != nil {
		t.Errorf("intact file rejected: %v", err)
	}
}

func TestOpenRejectsUnknownFormat(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "good"+Extension)
	writeSample(t, good)
	future := filepath.Join(dir, "future"+Extension)
	rewrite(t, good, future, ManifestFile, []byte(`{"format": 99}`))
	if _, err := Open(future); err == nil || !strings.Contains(err.Error(), "unsupported archive format") {
		t.Errorf("Open = %v, want unsupported format", err)
	}
}

func TestCommitRefusesToOverwrite(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "x"+Extension)
	w, err := Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.AddFile(SyncFile, []byte("{}")); err != nil {
		t.Fatal(err)
	}
	// Another process creates the file between Create and Commit.
	if err := os.WriteFile(path, []byte("theirs"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := w.Commit(&Manifest{}); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Errorf("Commit = %v, want already exists", err)
	}
	if got, _ := os.ReadFile(path); string(got) != "theirs" {
		t.Errorf("the existing file was overwritten: %q", got)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 1 {
		t.Errorf("directory holds %d entries, want only the existing file", len(entries))
	}
}

func TestOpenRejectsOversizedContent(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "good"+Extension)
	writeSample(t, good)

	huge := filepath.Join(dir, "huge-file"+Extension)
	rewrite(t, good, huge, ManifestFile, []byte(`{"format":1,"files":[{"path":"sync.json","size":1099511627776}]}`))
	if _, err := Open(huge); err == nil || !strings.Contains(err.Error(), "more than the") {
		t.Errorf("Open = %v, want a declared size error", err)
	}

	big := filepath.Join(dir, "huge-manifest"+Extension)
	rewrite(t, good, big, ManifestFile, append([]byte(`{"format":1}`), bytes.Repeat([]byte(" "), maxManifestSize)...))
	if _, err := Open(big); err == nil || !strings.Contains(err.Error(), "holds more than") {
		t.Errorf("Open = %v, want a manifest size error", err)
	}
}

// TestCommitRefusesOversizedManifest checks that Commit does not write an
// archive whose manifest Open would refuse.
func TestCommitRefusesOversizedManifest(t *testing.T) {
	dir := t.TempDir()
	w, err := Create(filepath.Join(dir, "a"+Extension))
	if err != nil {
		t.Fatal(err)
	}
	m := &Manifest{Attachments: []Attachment{{CipherID: "c", AttachmentID: "a", Error: strings.Repeat("x", maxManifestSize)}}}
	if err := w.Commit(m); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Errorf("Commit = %v, want a manifest size error", err)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Errorf("directory holds %d entries, want none", len(entries))
	}
}
