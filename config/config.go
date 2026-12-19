// Package config holds bwbackup's settings: command-line flags, with
// BWBACKUP_* environment variables as fallback (e.g. --client-id or
// BWBACKUP_CLIENT_ID).
package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/pflag"
)

// flags are the running command's flags, set by Load.
var flags *pflag.FlagSet

// envName returns the environment variable read for a key: "client-id" is
// BWBACKUP_CLIENT_ID.
func envName(key string) string {
	return "BWBACKUP_" + strings.ToUpper(strings.ReplaceAll(key, "-", "_"))
}

// Load makes fs the settings: each flag not given on the command line takes
// the value of its environment variable, if set and not empty. A value the
// flag cannot parse, such as BWBACKUP_DRY_RUN=yes, is an error rather than
// the flag's default.
func Load(fs *pflag.FlagSet) error {
	var err error
	fs.VisitAll(func(f *pflag.Flag) {
		if err != nil || f.Changed || f.Name == "help" {
			return
		}
		name := envName(f.Name)
		if val := os.Getenv(name); val != "" {
			if setErr := f.Value.Set(val); setErr != nil {
				err = fmt.Errorf("%s: %w", name, setErr)
			}
		}
	})
	flags = fs
	return err
}

// String returns the value of the flag key, else, for a key without a flag
// (client-secret, config-dir), its environment variable.
func String(key string) string {
	if flags != nil {
		if f := flags.Lookup(key); f != nil {
			return f.Value.String()
		}
	}
	return os.Getenv(envName(key))
}

// Bool returns the value of the boolean flag key. A key that is not a boolean
// flag of the running command is a programming error.
func Bool(key string) bool {
	b, err := flags.GetBool(key)
	if err != nil {
		panic("config: " + err.Error())
	}
	return b
}

// Dir returns bwbackup's per-user configuration directory, where state such as
// the device identifier is kept. BWBACKUP_CONFIG_DIR overrides it.
func Dir() (string, error) {
	if d := String("config-dir"); d != "" {
		return d, nil
	}
	base, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(base, "bwbackup"), nil
}
