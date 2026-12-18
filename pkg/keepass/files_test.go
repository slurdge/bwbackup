// Tests of attachments in the mirror: added as entry files, removed when the
// item drops them, and failures to load them. A loader stands in for the archive.

package keepass

import (
	"errors"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/slurdge/bwbackup/internal/testvault"
	"github.com/slurdge/bwbackup/pkg/bwcrypto"
	"github.com/slurdge/bwbackup/pkg/vault"
	kp "github.com/tobischo/gokeepasslib/v3"
)

// loader serves the test vault's attachments, decrypted, counting calls.
type loader struct {
	v     *testvault.Vault
	calls int
	fail  func(a vault.Attachment) error // nil: never fails
}

func (l *loader) file(itemID string, a vault.Attachment) ([]byte, error) {
	l.calls++
	if l.fail != nil {
		if err := l.fail(a); err != nil {
			return nil, err
		}
	}
	k, err := bwcrypto.NewSymmetricKey(a.Key)
	if err != nil {
		return nil, err
	}
	return bwcrypto.DecryptBuffer(l.v.Blob(itemID, a.ID), k)
}

func mirrorFiles(t *testing.T, db *kp.Database, snap *vault.Snapshot, l *loader) *Report {
	t.Helper()
	r, err := Mirror(db, snap, Options{File: l.file, Now: testNow})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// docs is an item with two attachments of the same name, one valid base64
// (stored as is, never decoded), and one encrypted with the item key.
func docs() (*testvault.Vault, string) {
	v := testvault.New()
	id := v.AddItem(testvault.Item{Type: vault.SecureNote, Name: "Docs", Attachments: []testvault.Attachment{
		{FileName: "a.txt", Content: []byte("SGVsbG8=")},
		{FileName: "a.txt", Content: []byte("second")},
		{FileName: "legacy.bin", Content: []byte{0, 1, 2}, NoKey: true},
	}})
	return v, id
}

var docsFiles = map[string]string{"a.txt": "SGVsbG8=", "a (2).txt": "second", "legacy.bin": "\x00\x01\x02"}

func unlockVault(t *testing.T, v *testvault.Vault) *vault.Snapshot {
	t.Helper()
	snap, err := bwcrypto.Unlock(v.SyncJSON(), v.KDF, v.Email, v.Password)
	if err != nil {
		t.Fatal(err)
	}
	return snap
}

// files returns an entry's attachments: name → content.
func files(t *testing.T, db *kp.Database, e *kp.Entry) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, b := range e.Binaries {
		bin := db.FindBinary(b.Value.ID)
		if bin == nil {
			t.Fatalf("%q: no binary %d", b.Name, b.Value.ID)
		}
		out[b.Name] = string(bin.Content)
	}
	return out
}

func TestMirrorFiles(t *testing.T) {
	v, _ := docs()
	snap := unlockVault(t, v)
	l := &loader{v: v}
	db := New("pw", testCost)
	r := mirrorFiles(t, db, snap, l)
	checkCounts(t, r, map[Action]int{Created: 1})
	e := entryTitled(t, db, "Docs")
	if got := files(t, db, e); !reflect.DeepEqual(got, docsFiles) || l.calls != 3 {
		t.Errorf("files = %q after %d loads", got, l.calls)
	}
	for _, b := range db.Content.InnerHeader.Binaries {
		if b.MemoryProtection != 1 {
			t.Errorf("binary %d is not flagged protected", b.ID)
		}
	}
	checkRoundTrip(t, snap.Items[0], e)

	// Unchanged: nothing is loaded again, before or after a save.
	r = mirrorFiles(t, db, snap, l)
	checkCounts(t, r, map[Action]int{Unchanged: 1})
	path := filepath.Join(t.TempDir(), "v.kdbx")
	if err := Save(db, path); err != nil {
		t.Fatal(err)
	}
	db, err := Open(path, "pw")
	if err != nil {
		t.Fatal(err)
	}
	r = mirrorFiles(t, db, snap, l)
	checkCounts(t, r, map[Action]int{Unchanged: 1})
	if r.Modified || l.calls != 3 {
		t.Errorf("modified = %v after %d loads", r.Modified, l.calls)
	}
	if got := files(t, db, entryTitled(t, db, "Docs")); !reflect.DeepEqual(got, docsFiles) {
		t.Errorf("files after reopening = %q", got)
	}

	// Edited in KeePass: a file replaced, another added. Both are undone.
	e = entryTitled(t, db, "Docs")
	for i := range e.Binaries {
		if e.Binaries[i].Name == "a (2).txt" {
			e.Binaries[i].Value.ID = db.AddBinary([]byte("edited")).ID
		}
	}
	e.Binaries = append(e.Binaries, kp.NewBinaryReference("mine.txt", db.AddBinary([]byte("mine")).ID))
	r = mirrorFiles(t, db, snap, l)
	checkCounts(t, r, map[Action]int{Updated: 1})
	e = entryTitled(t, db, "Docs")
	if got := files(t, db, e); !reflect.DeepEqual(got, docsFiles) || len(r.Warnings) != 1 {
		t.Errorf("files = %q, warnings = %v", got, r.Warnings)
	}
	if h := files(t, db, &e.Histories[0].Entries[0]); h["a (2).txt"] != "edited" || h["mine.txt"] != "mine" {
		t.Errorf("history files = %q", h)
	}
}

func TestMirrorRemovesFiles(t *testing.T) {
	v, id := docs()
	l := &loader{v: v}
	db := New("pw", testCost)
	mirrorFiles(t, db, unlockVault(t, v), l)

	v.Replace(id, testvault.Item{Type: vault.SecureNote, Name: "Docs"}) // attachments deleted
	r := mirrorFiles(t, db, unlockVault(t, v), l)
	checkCounts(t, r, map[Action]int{Updated: 1})
	path := filepath.Join(t.TempDir(), "v.kdbx")
	if err := Save(db, path); err != nil {
		t.Fatal(err)
	}
	db, err := Open(path, "pw")
	if err != nil {
		t.Fatal(err)
	}
	e := entryTitled(t, db, "Docs")
	if len(e.Binaries) != 0 || customValue(e.CustomData, keyFiles) != "" {
		t.Errorf("files left: %v", e.Binaries)
	}
	if h := files(t, db, &e.Histories[0].Entries[0]); !reflect.DeepEqual(h, docsFiles) { // kept by the history
		t.Errorf("history files = %q", h)
	}
}

func TestMirrorFileFailures(t *testing.T) {
	v, id := docs()
	snap := unlockVault(t, v)
	second := snap.Items[0].Attachments[1].ID
	broken := &loader{v: v, fail: func(a vault.Attachment) error {
		if a.ID == second {
			return errors.New("HTTP 500")
		}
		return nil
	}}
	db := New("pw", testCost)
	r := mirrorFiles(t, db, snap, broken)
	checkCounts(t, r, map[Action]int{Created: 1})
	want := map[string]string{"a.txt": "SGVsbG8=", "legacy.bin": "\x00\x01\x02"}
	if got := files(t, db, entryTitled(t, db, "Docs")); !reflect.DeepEqual(got, want) {
		t.Errorf("files = %q", got)
	}
	if len(r.Failed) != 1 || r.Failed[0].ID != id+"/"+second || r.Failed[0].Kind != vault.FailedAttachment || !strings.Contains(r.Failed[0].Reason, "HTTP 500") {
		t.Errorf("failed = %+v", r.Failed)
	}

	// Loadable again: added, under the name it would have had.
	r = mirrorFiles(t, db, snap, &loader{v: v})
	checkCounts(t, r, map[Action]int{Updated: 1})
	if got := files(t, db, entryTitled(t, db, "Docs")); !reflect.DeepEqual(got, docsFiles) || len(r.Failed) > 0 {
		t.Errorf("files = %q, failed = %+v", got, r.Failed)
	}

	// Nothing loadable any more, as from a backup without attachments: the
	// entry keeps its files.
	r, err := Mirror(db, snap, Options{Now: testNow})
	if err != nil {
		t.Fatal(err)
	}
	checkCounts(t, r, map[Action]int{Unchanged: 1})
	if r.Modified || len(r.Failed) > 0 || r.MissingFiles > 0 {
		t.Errorf("modified = %v, failed = %+v, missing = %d", r.Modified, r.Failed, r.MissingFiles)
	}
}

func TestMirrorMissingFiles(t *testing.T) {
	v, _ := docs()
	snap := unlockVault(t, v)
	// The first attachment's key did not decrypt: the snapshot lists it as a
	// failure and leaves it out of the item's attachments.
	snap.Items[0].Attachments = snap.Items[0].Attachments[1:]
	none := &loader{v: v, fail: func(vault.Attachment) error { return ErrNoFile }}
	db := New("pw", testCost)
	r := mirrorFiles(t, db, snap, none)
	checkCounts(t, r, map[Action]int{Created: 1})
	if e := entryTitled(t, db, "Docs"); len(e.Binaries) != 0 || r.MissingFiles != 2 || len(r.Failed) > 0 || none.calls != 2 {
		t.Errorf("files %v, missing %d, failed %+v, loads %d", e.Binaries, r.MissingFiles, r.Failed, none.calls)
	}
}
