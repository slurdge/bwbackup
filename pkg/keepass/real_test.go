// Tests of the mirror on a real archive, kept out of the repository: skipped
// unless BWBACKUP_TEST_ARCHIVE and BWBACKUP_TEST_PASSWORD are set.

package keepass

import (
	"path/filepath"
	"testing"

	"github.com/slurdge/bwbackup/internal/testvault"
	"github.com/slurdge/bwbackup/pkg/bwarchive"
	"github.com/slurdge/bwbackup/pkg/bwcrypto"
)

// TestRealArchiveMirror checks, on a real vault, that every entry holds its
// whole item and that a mirror saved and reopened needs no change.
func TestRealArchiveMirror(t *testing.T) {
	path, password := testvault.RealArchive(t)
	a, err := bwarchive.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	snap, err := bwcrypto.UnlockArchive(a, password)
	if err != nil {
		t.Fatal(err)
	}
	for _, it := range snap.Items {
		checkRoundTrip(t, it, entryOf(t, it))
	}

	kdbx := filepath.Join(t.TempDir(), "real.kdbx")
	db := New("pw", testCost)
	r := run(t, db, snap)
	t.Logf("first run: %v", r.Counts)
	if err := Save(db, kdbx); err != nil {
		t.Fatal(err)
	}
	if db, err = Open(kdbx, "pw"); err != nil {
		t.Fatal(err)
	}
	if r = run(t, db, snap); r.Modified || len(r.Warnings) > 0 {
		t.Errorf("second run: %v, warnings %v", r.Counts, r.Warnings)
	}
}
