package cmd

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/slurdge/bwbackup/internal/testvault"
)

func TestRealArchiveVerify(t *testing.T) {
	path, password := testvault.RealArchive(t)
	var out strings.Builder
	err := verifyFile(path, &out, func(string) (string, error) { return password, nil })
	t.Log("\n" + out.String()) // counts only, never content
	if err != nil {
		t.Fatal(err)
	}
}

func TestRealArchiveSync(t *testing.T) {
	path, password := testvault.RealArchive(t)
	src, err := archiveSource(path, func(string) (string, error) { return password, nil })
	if err != nil {
		t.Fatal(err)
	}
	defer src.close()
	kdbx := filepath.Join(t.TempDir(), "real.kdbx")
	reuse := func(bool) (string, error) { return "", nil }
	for _, want := range []string{"KeePass file written", "already up to date"} {
		var out strings.Builder
		if err := mirrorInto(kdbx, src, syncOptions{}, reuse, &out); err != nil {
			t.Fatal(err)
		}
		t.Log("\n" + out.String()) // counts only
		if !strings.Contains(out.String(), want) {
			t.Errorf("want %q", want)
		}
	}
	n := checkFiles(t, kdbx, password, src)
	t.Logf("%d attachment(s) checked", n)
}
