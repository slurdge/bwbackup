// Package version tells which build of bwbackup is running.
package version

import (
	"fmt"
	"runtime"
	"runtime/debug"
	"strings"
)

// Version is the version number, without the leading "v" of the git tag.
// Releases set it from the tag at build time (see .goreleaser.yaml); other
// builds get it from fromBuildInfo.
var Version string

// GitCommit is the git commit that was compiled, followed by "+CHANGES" if
// the source had uncommitted changes. It is empty when git did not provide it.
var GitCommit string

// CommitDate is the date of GitCommit, rather than that of the build, so that
// building the same commit twice gives the same binary.
var CommitDate string

// GoVersion returns the version of the go runtime used to compile the binary
var GoVersion = runtime.Version()

// OsArch returns the os and arch used to build the binary
var OsArch = fmt.Sprintf("%s %s", runtime.GOOS, runtime.GOARCH)

func init() {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		info = &debug.BuildInfo{}
	}
	var v string
	v, GitCommit, CommitDate = fromBuildInfo(info)
	if Version == "" {
		Version = v
	}
}

// fromBuildInfo returns the version, commit and commit date Go recorded in the
// binary. The version is that of the module for "go install module@version",
// and "dev" for a build from a source tree.
func fromBuildInfo(info *debug.BuildInfo) (version, commit, date string) {
	modified := false
	for _, s := range info.Settings {
		switch s.Key {
		case "vcs.revision":
			commit = s.Value
		case "vcs.time":
			date = s.Value
		case "vcs.modified":
			modified = s.Value == "true"
		}
	}
	version = "dev"
	if commit == "" && strings.HasPrefix(info.Main.Version, "v") {
		version = strings.TrimPrefix(info.Main.Version, "v")
	}
	if modified {
		commit += "+CHANGES"
	}
	return version, commit, date
}
