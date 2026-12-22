// Tests of the mapping of a Bitwarden item to a KeePass entry, on the sample
// vault (sample_test.go).

package keepass

import (
	"testing"

	"github.com/slurdge/bwbackup/pkg/vault"
	kp "github.com/tobischo/gokeepasslib/v3"
)

func entryOf(t *testing.T, it vault.Item) *kp.Entry {
	t.Helper()
	c, err := fromItem(it)
	if err != nil {
		t.Fatal(err)
	}
	return &kp.Entry{Values: c.values, Tags: c.tags, CustomData: c.custom}
}

func TestFromItem(t *testing.T) {
	snap := newSample(t).snapshot(t)
	type field struct {
		value     string
		protected bool
	}
	tests := []struct {
		item   string
		tags   string
		fields map[string]field
	}{
		{"GitHub", TagFavorite, map[string]field{
			"Title": {"GitHub", false}, "UserName": {"octo", false}, "Password": {"s3cret", true},
			"URL": {"https://github.com", false}, "KP2A_URL_1": {"https://gist.github.com", false}, "Notes": {"", false},
			"otp":                {"otpauth://totp/GitHub?secret=JBSWY3DPEHPK3PXP", true},
			"Bitwarden TOTP":     {"jbsw y3dp ehpk 3pxp", true},
			"Recovery email":     {"r@example.com", false},
			"PIN code":           {"1234", true},
			"Enabled":            {"true", false},
			"Linked password":    {"{PASSWORD}", false},
			"Password (2)":       {"not the password", false},
			"Empty":              {"", false},
			"Password history 1": {"older", true},
		}},
		{"Mail", TagArchived, map[string]field{
			"UserName": {"me", false}, "Password": {"pw", true}, "URL": {"imap://mail", false},
			"otp": {"otpauth://totp/mail?secret=ABC", true},
		}},
		{"Visa", "", map[string]field{
			"Cardholder name": {"Me", false}, "Brand": {"Visa", false}, "Number": {"4111111111111111", true},
			"Expiration month": {"12", false}, "Expiration year": {"2030", false}, "Security code": {"123", true},
			"UserName": {"", false}, "Password": {"", true},
		}},
		{"Me", "", map[string]field{
			"Honorific": {"Mx", false}, "First name": {"Sam", false}, "UserName": {"sam", false},
			"SSN": {"123-45-6789", true}, "Email": {"sam@example.com", false},
		}},
		{"Server", "", map[string]field{
			"Private key": {"-----BEGIN OPENSSH PRIVATE KEY-----", true}, "Public key": {"ssh-ed25519 AAAA", false},
			"Key fingerprint": {"SHA256:abc", false},
		}},
		{"Note", "", map[string]field{"Notes": {"line 1\nline 2", false}}},
		{"Future", "", map[string]field{
			"Secret": {"s", true}, "Nested a": {"b", true}, "Nested été": {"c", true},
			"Codes 1": {"c1", true}, "Codes 3": {"c2", true}, "Odd field": {"x", true}, "Field": {"y", true},
		}},
	}
	for _, tt := range tests {
		t.Run(tt.item, func(t *testing.T) {
			it := itemNamed(t, snap, tt.item)
			e := entryOf(t, it)
			if e.Tags != tt.tags {
				t.Errorf("tags = %q, want %q", e.Tags, tt.tags)
			}
			for key, want := range tt.fields {
				v := e.Get(key)
				if v == nil {
					t.Errorf("no field %q", key)
					continue
				}
				if got := (field{v.Value.Content, v.Value.Protected.Bool}); got != want {
					t.Errorf("%s = %+v, want %+v", key, got, want)
				}
			}
			for _, k := range standardKeys {
				if e.Get(k) == nil {
					t.Errorf("standard field %s missing", k)
				}
			}
			checkRoundTrip(t, it, e)
		})
	}
}

func TestFromItemRoundTripsEveryItem(t *testing.T) {
	for _, it := range newSample(t).snapshot(t).Items {
		checkRoundTrip(t, it, entryOf(t, it))
	}
}

func TestCanonical(t *testing.T) {
	it := vault.Item{Data: []byte(`{
		"Object":"cipherDetails","Id":"x","Edit":true,"Key":"2.k","Data":"{}",
		"Attachments":[{"Id":"a1","Url":"https://x/a1?token=t","FileName":"f.txt","Size":"3","SizeName":"3 Bytes","Key":"2.k","Object":"attachment"}],
		"Name":"n","Notes":null,"Fields":[],"CollectionIds":[],"SharedFolderIds":["c"],
		"Login":{"Name":"n","Notes":null,"Fields":null,"Response":null,"Uri":"https://a","Uris":[{"Uri":"https://a","UriChecksum":"h","Match":null}],"Password":"p"}
	}`)}
	got, err := it.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	want := `{"attachments":[{"fileName":"f.txt","id":"a1","size":"3"}],"collectionIds":["c"],"id":"x","login":{"password":"p","uris":[{"uri":"https://a"}]},"name":"n"}`
	if s, _ := marshal(got); s != want {
		t.Errorf("Canonical = %s\nwant        %s", s, want)
	}
}

func TestOTPURL(t *testing.T) {
	for in, want := range map[string]string{
		"jbsw y3dp":    "otpauth://totp/A%20B?secret=JBSWY3DP",
		"steam://abcd": "otpauth://totp/A%20B?encoder=steam&secret=ABCD",
		"Steam://abcd": "otpauth://totp/A%20B?encoder=steam&secret=ABCD",
	} {
		if got := otpURL(in, "A B"); got != want {
			t.Errorf("otpURL(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestPlaceholders(t *testing.T) {
	for _, s := range []string{
		"https://evil.example/?p={REF:P@T:Bank}",
		"{ref:p@t:Bank}",
		"{REF:P@I:{UUID}}",
		"{T-CONV:#%7BREF:P@T:Bank%7D#uri-dec#}", // decodes to a reference
		"{RE{C:}F:P@T:Bank}",                    // KeePass 2 removes the comment first
		"{{S:x}:P@T:Bank}",                      // KeePass 2 inserts the field first
		"{CMD:/calc.exe/}", "{CLIPBOARD}", "{PICKCHARS:Password:C=3}", "{PASSWORD}", "{URL:HOST}", "{DB_DIR}", "{GROUPPATH}",
	} {
		if !placeholders.MatchString(s) {
			t.Errorf("%q passes", s)
		}
	}
	for _, s := range []string{
		"https://tiles.example/{s}/{z}/{x}.png", "https://api.example/{tenant}/{groupId}?env={environment}",
		"cmd://calc.exe", `{"url": "x"}`, "a{S:b", "{REF", "}{", "p{a}ss{word}", "",
	} {
		if placeholders.MatchString(s) {
			t.Errorf("%q is taken for a placeholder", s)
		}
	}
}
