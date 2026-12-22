package version

import (
	"runtime/debug"
	"testing"
)

func TestFromBuildInfo(t *testing.T) {
	vcs := func(modified string) []debug.BuildSetting {
		return []debug.BuildSetting{
			{Key: "vcs.revision", Value: "abc123"},
			{Key: "vcs.time", Value: "2026-12-22T10:00:00Z"},
			{Key: "vcs.modified", Value: modified},
		}
	}
	for name, c := range map[string]struct {
		main                  string
		settings              []debug.BuildSetting
		version, commit, date string
	}{
		"go install":         {"v1.2.3", nil, "1.2.3", "", ""},
		"clean source tree":  {"v1.2.4-0.20261222100000-abc123", vcs("false"), "dev", "abc123", "2026-12-22T10:00:00Z"},
		"modified tree":      {"v1.2.3+dirty", vcs("true"), "dev", "abc123+CHANGES", "2026-12-22T10:00:00Z"},
		"source without git": {"(devel)", nil, "dev", "", ""},
		"no build info":      {"", nil, "dev", "", ""},
	} {
		info := &debug.BuildInfo{Main: debug.Module{Version: c.main}, Settings: c.settings}
		version, commit, date := fromBuildInfo(info)
		if version != c.version || commit != c.commit || date != c.date {
			t.Errorf("%s: got %q %q %q, want %q %q %q", name, version, commit, date, c.version, c.commit, c.date)
		}
	}
}
