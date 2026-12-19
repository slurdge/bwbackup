package config

import (
	"testing"

	"github.com/spf13/pflag"
)

func newFlags(t *testing.T, args ...string) *pflag.FlagSet {
	t.Helper()
	fs := pflag.NewFlagSet("test", pflag.ContinueOnError)
	fs.Bool("dry-run", false, "")
	fs.String("client-id", "", "")
	if err := fs.Parse(args); err != nil {
		t.Fatal(err)
	}
	return fs
}

func TestLoad(t *testing.T) {
	t.Setenv("BWBACKUP_DRY_RUN", "true")
	t.Setenv("BWBACKUP_CLIENT_ID", "user.env")
	t.Setenv("BWBACKUP_CLIENT_SECRET", "secret")
	if err := Load(newFlags(t)); err != nil {
		t.Fatal(err)
	}
	if !Bool("dry-run") || String("client-id") != "user.env" || String("client-secret") != "secret" {
		t.Errorf("environment not used: dry-run %v, client-id %q, client-secret %q",
			Bool("dry-run"), String("client-id"), String("client-secret"))
	}
}

func TestLoadFlagWins(t *testing.T) {
	t.Setenv("BWBACKUP_DRY_RUN", "true")
	t.Setenv("BWBACKUP_CLIENT_ID", "user.env")
	if err := Load(newFlags(t, "--dry-run=false", "--client-id=user.flag")); err != nil {
		t.Fatal(err)
	}
	if Bool("dry-run") || String("client-id") != "user.flag" {
		t.Errorf("flag overridden: dry-run %v, client-id %q", Bool("dry-run"), String("client-id"))
	}
}

// A malformed boolean must fail, not silently become false: BWBACKUP_DRY_RUN=yes
// read as false would write the file the user meant to leave alone.
func TestLoadRejectsBadBool(t *testing.T) {
	t.Setenv("BWBACKUP_DRY_RUN", "yes")
	if err := Load(newFlags(t)); err == nil {
		t.Fatal("no error for BWBACKUP_DRY_RUN=yes")
	}
}
