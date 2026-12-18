// Package config holds bwbackup's settings: command-line flags, with
// BWBACKUP_* environment variables as fallback (e.g. --client-id or
// BWBACKUP_CLIENT_ID).
package config

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/viper"
)

var v = newViper()

func newViper() *viper.Viper {
	v := viper.New()
	v.SetEnvPrefix("bwbackup")
	v.SetEnvKeyReplacer(strings.NewReplacer("-", "_"))
	v.AutomaticEnv()
	return v
}

// Get returns the settings. A key such as "client-id" reads the flag bound to
// it, else the BWBACKUP_CLIENT_ID environment variable.
func Get() *viper.Viper { return v }

// Dir returns bwbackup's per-user configuration directory, where state such as
// the device identifier is kept. BWBACKUP_CONFIG_DIR overrides it.
func Dir() (string, error) {
	if d := v.GetString("config-dir"); d != "" {
		return d, nil
	}
	base, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(base, "bwbackup"), nil
}
