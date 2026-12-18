package testvault

import (
	"os"
	"testing"
)

// RealArchive returns a real archive and its master password, kept out of
// the repository, from BWBACKUP_TEST_ARCHIVE and BWBACKUP_TEST_PASSWORD. The
// test is skipped when they are not set. Only tests read these variables:
// the program itself never reads a master password from anywhere.
func RealArchive(t testing.TB) (path, password string) {
	t.Helper()
	path, password = os.Getenv("BWBACKUP_TEST_ARCHIVE"), os.Getenv("BWBACKUP_TEST_PASSWORD")
	if path == "" || password == "" {
		t.Skip("set BWBACKUP_TEST_ARCHIVE and BWBACKUP_TEST_PASSWORD to check a real archive")
	}
	return path, password
}
