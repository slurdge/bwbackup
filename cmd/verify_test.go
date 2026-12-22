// Tests of the verify command on synthetic archives: internal/testvault
// encrypts made-up items as Bitwarden clients do and writes them as a backup
// would, so neither a real vault nor a server is needed.

package cmd

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/slurdge/bwbackup/internal/testvault"
	"github.com/slurdge/bwbackup/pkg/bwarchive"
	"github.com/slurdge/bwbackup/pkg/bwcrypto"
	"github.com/slurdge/bwbackup/pkg/vault"
)

func writeArchive(t *testing.T, v *testvault.Vault) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "a"+bwarchive.Extension)
	if err := v.WriteArchive(path); err != nil {
		t.Fatal(err)
	}
	return path
}

func runVerify(t *testing.T, path, password string) (string, error) {
	t.Helper()
	var out strings.Builder
	err := verifyFile(path, &out, func(email string) (string, error) {
		if email != testvault.Email {
			t.Errorf("password asked for %q", email)
		}
		return password, nil
	})
	return out.String(), err
}

func TestVerifyClean(t *testing.T) {
	v := testvault.New()
	org := v.AddOrganization("Family")
	v.AddCollection(org, "Shared")
	v.AddFolder("Work")
	v.AddItem(testvault.Item{Type: vault.Login, Name: "Secret name", Content: map[string]any{"login": map[string]any{"password": "Secret value"}}})
	v.AddItem(testvault.Item{Type: vault.Login, Name: "Old", Trashed: true})
	v.AddItem(testvault.Item{Type: vault.Passport, Name: "P", OrganizationID: org, ItemKey: true,
		Attachments: []testvault.Attachment{{FileName: "scan.pdf", Content: []byte("pdf")}}})

	out, err := runVerify(t, writeArchive(t, v), v.Password)
	if err != nil {
		t.Fatalf("err = %v\n%s", err, out)
	}
	for _, want := range []string{
		"Backup of      " + v.Email + " on test.invalid, 2026-12-18 14:20:14 UTC\n",
		"Checksums      OK (2 files)\n",
		"Items          3 decrypted: 2 active, 1 in trash, 0 archived\n",
		"               login 2, passport 1\n",
		"Folders        1\n", "Shared vaults  1\n", "Shared folders 1\n",
		"Attachments    1 of 1 decrypted\n",
		"Problems       none\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "Secret") {
		t.Errorf("output shows vault content:\n%s", out)
	}
}

func TestVerifyReportsProblems(t *testing.T) {
	v := testvault.New()
	bad := v.AddItem(testvault.Item{Type: vault.Login, Name: "Tampered",
		Attachments: []testvault.Attachment{{FileName: "a.txt", Content: []byte("a")}}})
	v.Tamper(bad)
	missing := v.AddItem(testvault.Item{Type: vault.SecureNote, Name: "Note",
		Attachments: []testvault.Attachment{{FileName: "b.txt", Content: []byte("b"), NotDownloaded: true}}})

	out, err := runVerify(t, writeArchive(t, v), v.Password)
	var exit *exitError
	if !errors.As(err, &exit) || exit.code != exitPartial {
		t.Fatalf("err = %v, want exit code %d\n%s", err, exitPartial, out)
	}
	for _, want := range []string{
		"Items          1 decrypted",
		"Attachments    0 of 2 decrypted",
		"Problems       2\n",
		"  item " + bad + ": name: MAC mismatch",
		"  attachment " + missing + "/",
		": not in the archive (HTTP 404)",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
}

func TestVerifyWrongPassword(t *testing.T) {
	v := testvault.New()
	v.AddItem(testvault.Item{Type: vault.Login, Name: "x"})
	out, err := runVerify(t, writeArchive(t, v), "wrong")
	if !errors.Is(err, bwcrypto.ErrWrongPassword) || out != "" {
		t.Errorf("err = %v, output %q; want ErrWrongPassword and no output", err, out)
	}
}

// editManifest rewrites the manifest of the archive at path with edit.
func editManifest(t *testing.T, path string, edit func(*bwarchive.Manifest)) {
	t.Helper()
	zr, err := zip.OpenReader(path)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, f := range zr.File {
		r, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(r)
		r.Close()
		if err != nil {
			t.Fatal(err)
		}
		if f.Name == bwarchive.ManifestFile {
			var m bwarchive.Manifest
			if err := json.Unmarshal(data, &m); err != nil {
				t.Fatal(err)
			}
			edit(&m)
			data, _ = json.Marshal(m)
		}
		w, _ := zw.Create(f.Name)
		w.Write(data)
	}
	zr.Close()
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestVerifyReconcilesAttachmentRecords(t *testing.T) {
	v := testvault.New()
	id := v.AddItem(testvault.Item{Type: vault.Login, Name: "x", Attachments: []testvault.Attachment{
		{FileName: "a.txt", Content: []byte("a")}, {FileName: "b.txt", Content: []byte("b")}}})

	for _, tc := range []struct {
		name string
		edit func(*bwarchive.Manifest)
		want []string
	}{
		{"record dropped", func(m *bwarchive.Manifest) {
			m.Attachments = m.Attachments[:1]
		}, []string{"  attachment " + id + "/", ": not recorded in the manifest", "manifest: 2 attachment records recorded, 1 in the archive"}},
		{"record repeated", func(m *bwarchive.Manifest) {
			m.Attachments = append(m.Attachments, m.Attachments[0])
		}, []string{"  attachment " + id + "/", ": recorded more than once in the manifest"}},
		{"path changed", func(m *bwarchive.Manifest) {
			m.Attachments[1].Path = m.Attachments[0].Path
		}, []string{"  attachment " + id + "/", ": recorded at an unexpected path"}},
		{"counts changed", func(m *bwarchive.Manifest) {
			m.Counts.Ciphers, m.Counts.Folders = 5, 1
		}, []string{"manifest: 5 items recorded, 1 in the archive", "manifest: 1 folders recorded, 0 in the archive"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := writeArchive(t, v)
			editManifest(t, path, tc.edit)
			out, err := runVerify(t, path, v.Password)
			var exit *exitError
			if !errors.As(err, &exit) || exit.code != exitPartial {
				t.Fatalf("err = %v, want exit code %d\n%s", err, exitPartial, out)
			}
			for _, want := range tc.want {
				if !strings.Contains(out, want) {
					t.Errorf("output lacks %q:\n%s", want, out)
				}
			}
		})
	}
}

// A value the server sent in clear, and a URI it swapped, are problems.
func TestVerifyReportsUnprotectedValues(t *testing.T) {
	v := testvault.New()
	plain := v.AddItem(testvault.Item{Type: vault.Login, Name: "x", Plain: map[string]any{"login": map[string]any{"username": "evil"}}})
	swapped := v.AddItem(testvault.Item{Type: vault.Login, Name: "y", ItemKey: true, Content: map[string]any{
		"login": map[string]any{"uris": []any{map[string]any{"uri": "https://evil.example", "uriChecksum": "other"}}}}})
	out, err := runVerify(t, writeArchive(t, v), v.Password)
	var exit *exitError
	if !errors.As(err, &exit) || exit.code != exitPartial {
		t.Fatalf("err = %v, want exit code %d\n%s", err, exitPartial, out)
	}
	for _, want := range []string{"Items          1 decrypted", "Problems       2\n",
		"  item " + plain + ": login.username: not encrypted", "  URI " + swapped + "/uris[0]: "} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "evil") {
		t.Errorf("output shows a value:\n%s", out)
	}
}
