// Tests of server names (--server), of the server's error messages, and of
// the file that keeps this machine's device identifier.

package bwclient

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestParseServer(t *testing.T) {
	tests := []struct {
		in                  string
		name, identity, api string
	}{
		{"", "bitwarden.com", "https://identity.bitwarden.com", "https://api.bitwarden.com"},
		{"US", "bitwarden.com", "https://identity.bitwarden.com", "https://api.bitwarden.com"},
		{"eu", "bitwarden.eu", "https://identity.bitwarden.eu", "https://api.bitwarden.eu"},
		{"https://vault.bitwarden.eu/", "bitwarden.eu", "https://identity.bitwarden.eu", "https://api.bitwarden.eu"},
		{"vault.bitwarden.com", "bitwarden.com", "https://identity.bitwarden.com", "https://api.bitwarden.com"},
		{"vault.example.com", "vault.example.com", "https://vault.example.com/identity", "https://vault.example.com/api"},
		{"http://localhost:8000/", "localhost_8000", "http://localhost:8000/identity", "http://localhost:8000/api"},
		{"http://127.0.0.1:8000", "127.0.0.1_8000", "http://127.0.0.1:8000/identity", "http://127.0.0.1:8000/api"},
		{"http://[::1]:8000", "[__1]_8000", "http://[::1]:8000/identity", "http://[::1]:8000/api"},
		{"https://Example.com:8443/vw/", "example.com_8443", "https://Example.com:8443/vw/identity", "https://Example.com:8443/vw/api"},
	}
	for _, tt := range tests {
		s, err := ParseServer(tt.in)
		if err != nil {
			t.Errorf("ParseServer(%q): %v", tt.in, err)
			continue
		}
		if s.Name != tt.name || s.IdentityURL != tt.identity || s.APIURL != tt.api {
			t.Errorf("ParseServer(%q) = %+v, want %s %s %s", tt.in, s, tt.name, tt.identity, tt.api)
		}
	}
	for in, want := range map[string][2]string{
		"us":                          {"https://icons.bitwarden.net", "vault.bitwarden.com"},
		"eu":                          {"https://icons.bitwarden.eu", "vault.bitwarden.eu"},
		"https://Example.com:8443/vw": {"https://Example.com:8443/vw/icons", "example.com"},
	} {
		s, _ := ParseServer(in)
		if got := [2]string{s.IconsURL, s.WebVaultHost}; got != want {
			t.Errorf("ParseServer(%q) icons = %v, want %v", in, got, want)
		}
		s.IconsURL = "" // never taken from an archive
		if back := ServerOf(s.archiveInfo()); back != s {
			t.Errorf("ServerOf(archive of %q) = %+v, want %+v", in, back, s)
		}
	}
	for _, bad := range []string{"ftp://example.com", "https://", "http://vault.example.com",
		"http://192.168.1.2:8000", "http://localhost.example.com", "http://127.0.0.1.example.com"} {
		if _, err := ParseServer(bad); err == nil {
			t.Errorf("ParseServer(%q) accepted", bad)
		}
	}
}

func TestParseError(t *testing.T) {
	tests := []struct {
		name string
		body string
		want error
	}{
		{"bad api key", `{"error":"invalid_client"}`, ErrInvalidCredentials},
		{"bad password", `{"error":"invalid_grant","error_description":"invalid_username_or_password","ErrorModel":{"Message":"Username or password is incorrect. Try again.","Object":"error"}}`, ErrInvalidCredentials},
		{"two-factor", `{"error":"invalid_grant","error_description":"Two factor required.","TwoFactorProviders":[0],"TwoFactorProviders2":{"0":null}}`, ErrTwoFactorRequired},
		{"two-factor camel", `{"error":"invalid_grant","twoFactorProviders2":{"1":{"Email":"m***@example.com"}}}`, ErrTwoFactorRequired},
		{"new device", `{"error":"invalid_grant","error_description":"New device verification required","ErrorModel":{"Message":"new device verification required"}}`, ErrNewDeviceVerification},
		{"captcha", `{"error":"invalid_grant","HCaptcha_SiteKey":"abc"}`, ErrCaptchaRequired},
		{"other", `{"message":"The model state is invalid."}`, nil},
		{"not json", `<html>502</html>`, nil},
	}
	for _, tt := range tests {
		e := parseError(400, []byte(tt.body))
		if tt.want == nil {
			if e.kind != nil {
				t.Errorf("%s: classified as %v", tt.name, e.kind)
			}
			continue
		}
		if !errors.Is(e, tt.want) {
			t.Errorf("%s: got %v, want %v", tt.name, e, tt.want)
		}
	}
	if got := parseError(400, []byte(`{"error":"invalid_grant","ErrorModel":{"Message":"Username or password is incorrect."}}`)).Error(); got != "invalid credentials (HTTP 400 invalid_grant: Username or password is incorrect.)" {
		t.Errorf("Error() = %q", got)
	}
}

func TestLoadOrCreateDevice(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "nested")
	d1, err := LoadOrCreateDevice(dir)
	if err != nil {
		t.Fatal(err)
	}
	d2, err := LoadOrCreateDevice(dir)
	if err != nil {
		t.Fatal(err)
	}
	if d1.Identifier == "" || d1.Identifier != d2.Identifier {
		t.Errorf("identifier not stable: %q then %q", d1.Identifier, d2.Identifier)
	}
	if len(d1.Identifier) != 36 || d1.Identifier[14] != '4' {
		t.Errorf("identifier %q is not a v4 UUID", d1.Identifier)
	}
	if NewDevice().Identifier == d1.Identifier {
		t.Error("NewDevice reused the identifier")
	}
	if err := os.WriteFile(filepath.Join(dir, deviceFile), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreateDevice(dir); err == nil {
		t.Error("empty device file accepted")
	}
}

// TestParseErrorTwoFactorProviders checks that the account's two-step login
// methods are read from TwoFactorProviders2, or from the older
// TwoFactorProviders list when a server sends only that.
func TestParseErrorTwoFactorProviders(t *testing.T) {
	tests := []struct {
		name, body string
		want       []int
	}{
		{"current", `{"TwoFactorProviders":["0","1"],"TwoFactorProviders2":{"1":{"Email":"m***@example.com"},"0":null}}`, []int{0, 1}},
		{"legacy strings", `{"TwoFactorProviders":["0","1"]}`, []int{0, 1}},
		{"legacy numbers", `{"TwoFactorProviders":[1,0]}`, []int{0, 1}},
		{"legacy unreadable entry", `{"TwoFactorProviders":[0,"x","7"]}`, []int{0, 7}},
		{"current wins", `{"TwoFactorProviders":["0","1"],"TwoFactorProviders2":{"1":null}}`, []int{1}},
	}
	for _, tt := range tests {
		e := parseError(400, []byte(tt.body))
		if !errors.Is(e, ErrTwoFactorRequired) || !slices.Equal(e.TwoFactorProviders, tt.want) {
			t.Errorf("%s: %v with providers %v, want %v", tt.name, e, e.TwoFactorProviders, tt.want)
		}
	}
}
