// Tests that clientVersion is recent enough for the server to return every
// item type. The one that asks GitHub only runs when BWBACKUP_TEST_UPSTREAM is
// set, as CI does on every pull request, every week and before every release.

package bwclient

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

const (
	upstreamConstants = "https://raw.githubusercontent.com/bitwarden/server/main/src/Core/Constants.cs"
	upstreamCLITags   = "https://api.github.com/repos/bitwarden/clients/git/matching-refs/tags/cli-v"
)

var minimumVersionRE = regexp.MustCompile(`const\s+string\s+(\w+MinimumVersion)\s*=\s*"([^"]*)"`)

// parseVersion parses a dotted version such as 2026.11.2.
func parseVersion(s string) ([]int, error) {
	var v []int
	for part := range strings.SplitSeq(s, ".") {
		n, err := strconv.Atoi(part)
		if err != nil {
			return nil, fmt.Errorf("version %q: %w", s, err)
		}
		v = append(v, n)
	}
	return v, nil
}

// checkMinimumVersions returns an error for each *MinimumVersion constant in
// the server's Constants.cs that is above client. It also fails if a constant
// known to exist is missing: the file has changed, and nothing was checked.
func checkMinimumVersions(constants, client string) (errs []error) {
	have, err := parseVersion(client)
	if err != nil {
		return []error{err}
	}
	const known = "SSHKeyCipherMinimumVersion"
	found := false
	for _, m := range minimumVersionRE.FindAllStringSubmatch(constants, -1) {
		found = found || m[1] == known
		if minimum, err := parseVersion(m[2]); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", m[1], err))
		} else if slices.Compare(have, minimum) < 0 {
			errs = append(errs, fmt.Errorf("%s is %s, above clientVersion %s: the server may leave items out of backups", m[1], m[2], client))
		}
	}
	if !found {
		errs = append(errs, fmt.Errorf("%s not found: the server's constants have moved or changed format; update this check", known))
	}
	return errs
}

func TestCheckMinimumVersions(t *testing.T) {
	const constants = `
    public const string SSHKeyCipherMinimumVersion = "2024.12.0";
    public const string NewItemMinimumVersion = "2026.11.0";
    public const string SecretsVersioning = "sm-1587-secrets-versioning";`
	for _, c := range []struct {
		constants, client string
		want              []string // a part of each error
	}{
		{constants, "2026.11.0", nil},
		{constants, "2026.11.2", nil},
		{constants, "2027.1.0", nil},
		{constants, "2026.9.0", []string{"NewItemMinimumVersion"}}, // 9 < 11, though "9" > "11"
		{constants, "2023.1.0", []string{"SSHKeyCipherMinimumVersion", "NewItemMinimumVersion"}},
		{constants, "v2026", []string{"v2026"}},
		{strings.ReplaceAll(constants, "2026.11.0", "soon"), "2026.11.0", []string{"soon"}},
		{"404: Not Found", "2026.11.0", []string{"not found"}},
	} {
		errs := checkMinimumVersions(c.constants, c.client)
		if len(errs) != len(c.want) {
			t.Errorf("%s: got %v, want %q", c.client, errs, c.want)
			continue
		}
		for i, err := range errs {
			if !strings.Contains(err.Error(), c.want[i]) {
				t.Errorf("%s: got %v, want %q", c.client, err, c.want[i])
			}
		}
	}
}

func TestClientVersionUpstream(t *testing.T) {
	if os.Getenv("BWBACKUP_TEST_UPSTREAM") == "" {
		t.Skip("set BWBACKUP_TEST_UPSTREAM=1 to check clientVersion against Bitwarden's repositories")
	}
	for _, err := range checkMinimumVersions(string(fetchUpstream(t, upstreamConstants)), clientVersion) {
		t.Error(err)
	}

	// The version must be one Bitwarden has released.
	year, _, _ := strings.Cut(clientVersion, ".")
	var tags []struct{ Ref string }
	if err := json.Unmarshal(fetchUpstream(t, upstreamCLITags+year+"."), &tags); err != nil {
		t.Fatal(err)
	}
	have, err := parseVersion(clientVersion)
	if err != nil {
		t.Fatal(err)
	}
	released, latest := false, have
	for _, tag := range tags {
		v, err := parseVersion(strings.TrimPrefix(tag.Ref, "refs/tags/cli-v"))
		if err != nil {
			continue // a pre-release
		}
		released = released || slices.Equal(v, have)
		if slices.Compare(v, latest) > 0 {
			latest = v
		}
	}
	if !released {
		t.Errorf("Bitwarden has no CLI release %s", clientVersion)
	}
	if slices.Compare(latest, have) > 0 {
		t.Logf("note: a newer CLI exists, %v; review its data formats before raising clientVersion %s", latest, clientVersion)
	}
}

// fetchUpstream downloads a public file. GITHUB_TOKEN, if set, is only sent to
// GitHub's API, whose anonymous rate limit is shared by all CI runners.
func fetchUpstream(t *testing.T, url string) []byte {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	if token := os.Getenv("GITHUB_TOKEN"); token != "" && strings.HasPrefix(url, "https://api.github.com/") {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := (&http.Client{Timeout: 30 * time.Second}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("%s: %s", url, resp.Status)
	}
	return body
}
