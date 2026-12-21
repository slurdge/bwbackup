// The sample vault shared by this package's tests: a synthetic vault, built by
// internal/testvault, with every kind of item, folder and shared folder. Also
// toItem, the test oracle that rebuilds an item from its entry.

package keepass

import (
	"encoding/json"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/slurdge/bwbackup/internal/testvault"
	"github.com/slurdge/bwbackup/pkg/bwcrypto"
	"github.com/slurdge/bwbackup/pkg/vault"
	kp "github.com/tobischo/gokeepasslib/v3"
)

// testCost keeps the key derivation fast in tests.
var testCost = Argon2{MemoryMiB: 1, Iterations: 1, Parallelism: 1}

// sample is a vault with every kind of item and group.
type sample struct {
	v   *testvault.Vault
	ids map[string]string // item name → ID
}

func (s *sample) add(it testvault.Item) {
	s.ids[it.Name] = s.v.AddItem(it)
}

func githubItem(folder, password string) testvault.Item {
	return testvault.Item{
		Type: vault.Login, Name: "GitHub", FolderID: folder, Favorite: true,
		Content: map[string]any{
			"login": map[string]any{
				"username": "octo", "password": password, "totp": "jbsw y3dp ehpk 3pxp",
				"uris": []any{map[string]any{"uri": "https://github.com", "match": nil}, map[string]any{"uri": "https://gist.github.com", "match": 3}},
			},
			"fields": []any{
				map[string]any{"name": "Recovery email", "value": "r@example.com", "type": 0, "linkedId": nil},
				map[string]any{"name": "PIN code", "value": "1234", "type": 1, "linkedId": nil},
				map[string]any{"name": "Enabled", "value": "true", "type": 2, "linkedId": nil},
				map[string]any{"name": "Linked password", "value": nil, "type": 3, "linkedId": 101},
				map[string]any{"name": "Password", "value": "not the password", "type": 0, "linkedId": nil},
				map[string]any{"name": "Empty", "value": nil, "type": 0, "linkedId": nil},
			},
			"passwordHistory": []any{map[string]any{"password": "older", "lastUsedDate": "2025-01-01T00:00:00Z"}},
		},
	}
}

func newSample(t *testing.T) *sample {
	t.Helper()
	s := &sample{v: testvault.New(), ids: map[string]string{}}
	v := s.v
	work := v.AddFolder("Work")
	projects := v.AddFolder("Work/Projects")
	orphan := v.AddFolder("Orphan/Child") // no "Orphan" folder: not nested
	personal := v.AddFolder("Personal")
	org := v.AddOrganization("Acme")
	v.AddCollection(org, "Team")
	infra := v.AddCollection(org, "Team/Infra")
	zeta := v.AddCollection(org, "Zeta")
	_ = work

	s.add(githubItem(projects, "s3cret"))
	s.add(testvault.Item{Type: vault.Login, Name: "Mail", Archived: true, Content: map[string]any{
		"login": map[string]any{"username": "me", "password": "pw", "totp": "otpauth://totp/mail?secret=ABC",
			"uris": []any{map[string]any{"uri": "imap://mail", "match": nil}}},
	}})
	s.add(testvault.Item{Type: vault.Card, Name: "Visa", FolderID: personal, Content: map[string]any{
		"card": map[string]any{"cardholderName": "Me", "brand": "Visa", "number": "4111111111111111", "expMonth": "12", "expYear": "2030", "code": "123"},
	}})
	s.add(testvault.Item{Type: vault.Identity, Name: "Me", Content: map[string]any{
		"identity": map[string]any{"title": "Mx", "firstName": "Sam", "username": "sam", "ssn": "123-45-6789", "email": "sam@example.com"},
	}})
	s.add(testvault.Item{Type: vault.SSHKey, Name: "Server", Content: map[string]any{
		"sshKey": map[string]any{"privateKey": "-----BEGIN OPENSSH PRIVATE KEY-----", "publicKey": "ssh-ed25519 AAAA", "keyFingerprint": "SHA256:abc"},
	}})
	s.add(testvault.Item{Type: vault.SecureNote, Name: "Note", Notes: "line 1\nline 2", FolderID: orphan, Content: map[string]any{
		"secureNote": map[string]any{"type": 0},
	}})
	s.add(testvault.Item{Type: vault.Login, Name: "Router", OrganizationID: org, CollectionIDs: []string{zeta, infra}, Content: map[string]any{
		"login": map[string]any{"username": "admin", "password": "router"},
	}})
	s.add(testvault.Item{Type: vault.SecureNote, Name: "Org note", OrganizationID: org, Content: map[string]any{"secureNote": map[string]any{"type": 0}}})
	s.add(testvault.Item{Type: vault.Login, Name: "Old", Trashed: true, Content: map[string]any{"login": map[string]any{"password": "gone"}}})
	s.add(testvault.Item{Type: 99, Name: "Future", Content: map[string]any{
		"future": map[string]any{"secret": "s", "nested": map[string]any{"a": "b", "Été": "c"}, "n": 3,
			"codes": []any{"c1", 4, "c2"}, "odd": map[string]any{"": "x"}, "": "y"},
	}})
	return s
}

func (s *sample) snapshot(t *testing.T) *vault.Snapshot {
	t.Helper()
	snap, err := bwcrypto.Unlock(s.v.SyncJSON(), s.v.KDF, s.v.Email, s.v.Password)
	if err != nil {
		t.Fatal(err)
	}
	return snap
}

func itemNamed(t *testing.T, snap *vault.Snapshot, name string) vault.Item {
	t.Helper()
	for _, it := range snap.Items {
		if it.Name == name {
			return it
		}
	}
	t.Fatalf("no item %q", name)
	return vault.Item{}
}

// toItem rebuilds an item from its entry, as a reader of the file would:
// the extra data, with each mapped field put back at its JSON pointer.
func toItem(t *testing.T, e *kp.Entry) map[string]any {
	t.Helper()
	dec := json.NewDecoder(strings.NewReader(customValue(e.CustomData, keyExtra)))
	dec.UseNumber()
	var tree map[string]any
	if err := dec.Decode(&tree); err != nil {
		t.Fatal(err)
	}
	var fields map[string]string
	if err := json.Unmarshal([]byte(customValue(e.CustomData, keyFields)), &fields); err != nil {
		t.Fatal(err)
	}
	for key, pointer := range fields {
		parts := strings.Split(pointer, "/")[1:]
		var cur any = tree
		for i, p := range parts {
			p = strings.NewReplacer("~1", "/", "~0", "~").Replace(p)
			obj, isObj := cur.(map[string]any)
			switch {
			case i == len(parts)-1 && isObj:
				obj[p] = e.GetContent(key)
			case i == len(parts)-1: // a list, holding null in place of the value
				n, _ := strconv.Atoi(p)
				cur.([]any)[n] = e.GetContent(key)
			case isObj:
				if obj[p] == nil {
					obj[p] = map[string]any{}
				}
				cur = obj[p]
			default:
				n, _ := strconv.Atoi(p)
				cur = cur.([]any)[n]
			}
		}
	}
	return tree
}

// checkRoundTrip checks that the entry holds the whole item.
func checkRoundTrip(t *testing.T, it vault.Item, e *kp.Entry) {
	t.Helper()
	want, err := it.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	if got := toItem(t, e); !reflect.DeepEqual(got, want) {
		g, _ := json.Marshal(got)
		w, _ := json.Marshal(want)
		t.Errorf("%q does not round-trip:\n got %s\nwant %s", it.Name, g, w)
	}
}
