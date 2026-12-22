// Tests of Unlock, which decrypts a whole vault, on synthetic vaults:
// internal/testvault encrypts made-up items as Bitwarden clients do, with known
// keys, so the result can be compared to the plaintext.

package bwcrypto_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/slurdge/bwbackup/internal/testvault"
	"github.com/slurdge/bwbackup/pkg/bwarchive"
	"github.com/slurdge/bwbackup/pkg/bwcrypto"
	"github.com/slurdge/bwbackup/pkg/vault"
)

const password = "correct horse battery staple"

type ids struct{ folder, org, coll, login, card, passport, future, orgNote, trashed string }

// sampleVault has one item of each kind of key handling.
func sampleVault() (*testvault.Vault, ids) {
	v := testvault.NewAccount(" Test@Example.com", password) // unnormalized on purpose
	var id ids
	id.folder = v.AddFolder("Work/Servers")
	id.org = v.AddOrganization("Family")
	id.coll = v.AddCollection(id.org, "Shared")
	id.login = v.AddItem(testvault.Item{
		Type: vault.Login, Name: "Bank <&>", Notes: "a note", FolderID: id.folder,
		Content: map[string]any{
			"login": map[string]any{"username": "me", "password": "pw", "totp": nil,
				"uris": []any{map[string]any{"uri": "https://bank.example", "match": nil}}},
			"fields": []any{map[string]any{"name": "PIN", "value": "1234", "type": 1, "linkedId": nil}},
		},
	})
	id.card = v.AddItem(testvault.Item{
		Type: vault.Card, Name: "Visa", ItemKey: true,
		Content:     map[string]any{"card": map[string]any{"number": "4111111111111111", "code": "123"}},
		Attachments: []testvault.Attachment{{FileName: "scan.pdf", Content: []byte("%PDF scan")}},
	})
	id.passport = v.AddItem(testvault.Item{
		Type: vault.Passport, Name: "Passport",
		Content: map[string]any{"passport": map[string]any{"surname": "Doe", "number": "X123"}},
	})
	id.future = v.AddItem(testvault.Item{
		Type: 99, Name: "From the future",
		Content: map[string]any{"hologram": map[string]any{"secret": "s3", "level": 7}},
	})
	id.orgNote = v.AddItem(testvault.Item{
		Type: vault.SecureNote, Name: "Wifi", OrganizationID: id.org, CollectionIDs: []string{id.coll}, ItemKey: true,
		Content:     map[string]any{"secureNote": map[string]any{"type": 0}},
		Attachments: []testvault.Attachment{{FileName: "old.txt", Content: []byte("legacy"), NoKey: true}},
	})
	id.trashed = v.AddItem(testvault.Item{
		Type: vault.Login, Name: "Old", Trashed: true,
		Content: map[string]any{"login": map[string]any{"username": "x"}},
	})
	return v, id
}

func unlock(t *testing.T, v *testvault.Vault, syncJSON []byte) *vault.Snapshot {
	t.Helper()
	snap, err := bwcrypto.Unlock(syncJSON, v.KDF, v.Email, v.Password)
	if err != nil {
		t.Fatal(err)
	}
	return snap
}

func item(t *testing.T, snap *vault.Snapshot, id string) vault.Item {
	t.Helper()
	i := slices.IndexFunc(snap.Items, func(it vault.Item) bool { return it.ID == id })
	if i < 0 {
		t.Fatalf("item %s missing; failures: %+v", id, snap.Failed)
	}
	return snap.Items[i]
}

// field reads a value from an item's decrypted data by a dotted path.
func field(t *testing.T, it vault.Item, path string) any {
	t.Helper()
	var v any
	if err := json.Unmarshal(it.Data, &v); err != nil {
		t.Fatal(err)
	}
	for _, p := range strings.Split(path, ".") {
		if list, ok := v.([]any); ok {
			v = list[0] // paths only ever take the first element
		}
		v = v.(map[string]any)[p]
	}
	return v
}

func TestUnlock(t *testing.T) {
	v, id := sampleVault()
	snap := unlock(t, v, v.SyncJSON())

	if len(snap.Failed) != 0 {
		t.Fatalf("failures: %+v", snap.Failed)
	}
	if len(snap.Folders) != 1 || snap.Folders[0].Name != "Work/Servers" {
		t.Errorf("folders = %+v", snap.Folders)
	}
	if len(snap.Organizations) != 1 || snap.Organizations[0].Name != "Family" {
		t.Errorf("organizations = %+v", snap.Organizations)
	}
	if len(snap.Collections) != 1 || snap.Collections[0].Name != "Shared" || snap.Collections[0].OrganizationID != id.org {
		t.Errorf("collections = %+v", snap.Collections)
	}
	if len(snap.Items) != 6 {
		t.Fatalf("%d items, want 6", len(snap.Items))
	}

	login := item(t, snap, id.login)
	if login.Type != vault.Login || login.Name != "Bank <&>" || login.Notes != "a note" || login.FolderID != id.folder || login.Trashed() {
		t.Errorf("login = %+v", login)
	}
	if !bytes.Contains(login.Data, []byte(`"Bank <&>"`)) {
		t.Errorf("Data escapes or alters text: %s", login.Data)
	}
	for path, want := range map[string]any{
		"login.username": "me", "login.password": "pw", "login.uris.uri": "https://bank.example",
		"fields.value": "1234", "fields.type": 1.0, "creationDate": "2026-01-02T03:04:05.123456Z",
	} {
		if got := field(t, login, path); got != want {
			t.Errorf("login %s = %v, want %v", path, got, want)
		}
	}
	if got := field(t, item(t, snap, id.card), "card.code"); got != "123" {
		t.Errorf("card with its own key: code = %v", got)
	}
	if got := field(t, item(t, snap, id.passport), "passport.surname"); got != "Doe" {
		t.Errorf("passport: surname = %v", got)
	}
	future := item(t, snap, id.future)
	if future.Type.String() != "type 99" || field(t, future, "hologram.secret") != "s3" || field(t, future, "hologram.level") != 7.0 {
		t.Errorf("unknown type: %s %s", future.Type, future.Data)
	}
	note := item(t, snap, id.orgNote)
	if note.Name != "Wifi" || note.OrganizationID != id.org || !slices.Equal(note.CollectionIDs, []string{id.coll}) {
		t.Errorf("org item = %+v", note)
	}
	if !item(t, snap, id.trashed).Trashed() {
		t.Error("trashed item not flagged")
	}
}

func TestUnlockArchiveAndAttachments(t *testing.T) {
	v, id := sampleVault()
	path := filepath.Join(t.TempDir(), "test"+bwarchive.Extension)
	if err := v.WriteArchive(path); err != nil {
		t.Fatal(err)
	}
	a, err := bwarchive.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	snap, err := bwcrypto.UnlockArchive(a, password)
	if err != nil {
		t.Fatal(err)
	}
	for itemID, want := range map[string]struct{ name, content string }{
		id.card:    {"scan.pdf", "%PDF scan"}, // attachment with its own key
		id.orgNote: {"old.txt", "legacy"},     // legacy: the item's key
	} {
		it := item(t, snap, itemID)
		if len(it.Attachments) != 1 || it.Attachments[0].FileName != want.name {
			t.Fatalf("attachments = %+v", it.Attachments)
		}
		att := it.Attachments[0]
		enc, err := a.ReadAttachment(it.ID, att.ID)
		if err != nil {
			t.Fatal(err)
		}
		k, err := bwcrypto.NewSymmetricKey(att.Key)
		if err != nil {
			t.Fatal(err)
		}
		got, err := bwcrypto.DecryptBuffer(enc, k)
		if err != nil || string(got) != want.content {
			t.Errorf("%s = %q, %v", want.name, got, err)
		}
		enc[len(enc)-1] ^= 1
		if _, err := bwcrypto.DecryptBuffer(enc, k); !errors.Is(err, bwcrypto.ErrMACMismatch) {
			t.Errorf("altered %s: err = %v", want.name, err)
		}
	}
}

func TestUnlockWrongPassword(t *testing.T) {
	v, _ := sampleVault()
	if _, err := bwcrypto.Unlock(v.SyncJSON(), v.KDF, v.Email, "wrong"); !errors.Is(err, bwcrypto.ErrWrongPassword) {
		t.Errorf("err = %v, want ErrWrongPassword", err)
	}
}

// edit changes a sync response through its decoded JSON.
func edit(t *testing.T, syncJSON []byte, f func(s map[string]any)) []byte {
	t.Helper()
	var s map[string]any
	if err := json.Unmarshal(syncJSON, &s); err != nil {
		t.Fatal(err)
	}
	f(s)
	out, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func cipherByID(s map[string]any, id string) map[string]any {
	for _, c := range s["ciphers"].([]any) {
		if c := c.(map[string]any); c["id"] == id {
			return c
		}
	}
	panic("no cipher " + id)
}

// One bad item, an unusable organization key or an unsupported format is
// reported and leaves everything else decrypted.
func TestUnlockIsolatesFailures(t *testing.T) {
	v, id := sampleVault()
	v.Tamper(id.login)
	data := edit(t, v.SyncJSON(), func(s map[string]any) {
		org := s["profile"].(map[string]any)["organizations"].([]any)[0].(map[string]any)
		org["key"] = nil // not yet confirmed in the organization
		cipherByID(s, id.passport)["notes"] = "7.AAECAwQ="
	})
	snap := unlock(t, v, data)

	want := map[string]string{
		vault.FailedItem + " " + id.login:      "name: MAC mismatch",
		vault.FailedItem + " " + id.orgNote:    "has not shared its key",
		vault.FailedCollection + " " + id.coll: "has not shared its key",
		vault.FailedItem + " " + id.passport:   "notes: unsupported encryption type 7",
	}
	for _, f := range snap.Failed {
		key := f.Kind + " " + f.ID
		if w, ok := want[key]; !ok || !strings.Contains(f.Reason, w) {
			t.Errorf("unexpected failure %s: %s", key, f.Reason)
		}
		delete(want, key)
	}
	for k, w := range want {
		t.Errorf("missing failure %s (%s)", k, w)
	}
	if len(snap.Items) != 3 || len(snap.Organizations) != 1 {
		t.Errorf("%d items, %d organizations; want 3 and 1", len(snap.Items), len(snap.Organizations))
	}
	item(t, snap, id.card)
}

// Items whose content the server left out must fail rather than come out
// empty: a KeePass mirror would otherwise replace them with blank entries.
func TestUnlockRejectsIncompleteItems(t *testing.T) {
	v := testvault.New()
	sealedID := v.AddItem(testvault.Item{Type: vault.Login, Name: "x", Plain: map[string]any{
		"name": nil, "data": `{"format_version":1,"wrapped_cek":"2.x","envelope":"y"}`}})
	partialID := v.AddItem(testvault.Item{Type: vault.Login, Name: "y", Plain: map[string]any{
		"partialData": `{"name":"2.x"}`}})
	plainID := v.AddItem(testvault.Item{Type: vault.Login, Name: "z", Plain: map[string]any{
		"data": `{"name":"2.x"}`, "partialData": nil, "sharedFolderIds": []any{"c1"}}})

	snap := unlock(t, v, v.SyncJSON())
	reasons := map[string]string{}
	for _, f := range snap.Failed {
		reasons[f.ID] = f.Reason
	}
	if !strings.Contains(reasons[sealedID], "sealed format") || !strings.Contains(reasons[partialID], "withheld") || len(reasons) != 2 {
		t.Errorf("failures = %v", reasons)
	}
	if it := item(t, snap, plainID); len(it.CollectionIDs) != 1 || it.CollectionIDs[0] != "c1" {
		t.Errorf("collection IDs = %v, want the shared folder IDs", it.CollectionIDs)
	}
}

// A server that wants the vault's secrets can send anything. It cannot make
// encrypted values, but it can send plain ones in their place, and move
// encrypted ones around.

// hostile adds an item, alters it as the server could, and unlocks the vault.
func hostile(t *testing.T, it testvault.Item, alter func(c map[string]any)) (*vault.Snapshot, string) {
	t.Helper()
	v := testvault.New()
	id := v.AddItem(it)
	return unlock(t, v, edit(t, v.SyncJSON(), func(s map[string]any) { alter(cipherByID(s, id)) })), id
}

func bankItem(itemKey bool) testvault.Item {
	return testvault.Item{Type: vault.Login, Name: "Bank", ItemKey: itemKey, Content: map[string]any{
		"login": map[string]any{"username": "me", "password": "pass.word", "passwordRevisionDate": "2025-01-01T00:00:00Z",
			"uris":             []any{map[string]any{"uri": "https://bank.example", "match": nil}, map[string]any{"uri": "https://two.example", "match": nil}},
			"fido2Credentials": []any{map[string]any{"keyValue": "k", "creationDate": "2025-01-01T00:00:00Z"}}},
		"fields":          []any{map[string]any{"name": "PIN", "value": "1234", "type": 1}},
		"passwordHistory": []any{map[string]any{"password": "older", "lastUsedDate": "2025-01-01T00:00:00Z"}},
	}, Attachments: []testvault.Attachment{{FileName: "a.txt", Content: []byte("a")}}}
}

func TestUnlockRejectsPlainValues(t *testing.T) {
	at := func(v any, path ...any) map[string]any {
		for _, p := range path {
			if i, ok := p.(int); ok {
				v = v.([]any)[i]
			} else {
				v = v.(map[string]any)[p.(string)]
			}
		}
		return v.(map[string]any)
	}
	for path, alter := range map[string]func(c map[string]any){
		"name":                               func(c map[string]any) { c["name"] = "evil" },
		"notes":                              func(c map[string]any) { c["notes"] = "evil" },
		"login.username":                     func(c map[string]any) { at(c, "login")["username"] = "evil" },
		"login.uris[0].uri":                  func(c map[string]any) { at(c, "login", "uris", 0)["uri"] = "https://evil.example" },
		"login.uris[0].uriChecksum":          func(c map[string]any) { at(c, "login", "uris", 0)["uriChecksum"] = "evil" },
		"login.uri":                          func(c map[string]any) { at(c, "login")["uri"] = "https://evil.example" },
		"fields[0].value":                    func(c map[string]any) { at(c, "fields", 0)["value"] = "evil" },
		"passwordHistory[0].password":        func(c map[string]any) { at(c, "passwordHistory", 0)["password"] = "evil" },
		"attachments[0].fileName":            func(c map[string]any) { at(c, "attachments", 0)["fileName"] = "evil" },
		"card.brand":                         func(c map[string]any) { c["card"] = map[string]any{"brand": "evil"} },
		"hologram.x":                         func(c map[string]any) { c["hologram"] = map[string]any{"x": "evil"} },
		"login.key":                          func(c map[string]any) { at(c, "login")["key"] = "evil" },
		"login.passwordHistory.lastUsedDate": func(c map[string]any) { at(c, "login")["passwordHistory.lastUsedDate"] = "evil" },
	} {
		snap, id := hostile(t, bankItem(false), alter)
		if len(snap.Items) != 0 || len(snap.Failed) != 1 || snap.Failed[0].ID != id || !strings.HasPrefix(snap.Failed[0].Reason, path+": not encrypted") {
			t.Errorf("%s: %d items, failures %+v", path, len(snap.Items), snap.Failed)
		}
		if len(snap.Failed) > 0 && strings.Contains(snap.Failed[0].Reason, "evil") {
			t.Errorf("%s: the reason shows the value", path)
		}
	}
}

// What the server says in clear about an item is not content: new fields of
// that kind must not make every item fail.
func TestUnlockAcceptsServerFields(t *testing.T) {
	snap, id := hostile(t, bankItem(true), func(c map[string]any) {
		c["leasedUntilDate"], c["tags"], c["notes"] = "2027-01-01T00:00:00Z", []any{"x"}, ""
		c["data"] = map[string]any{"passwordRevisionDate": "2025-01-01T00:00:00Z", "uri": nil} // old Vaultwarden
	})
	if it := item(t, snap, id); len(snap.Failed) != 0 || field(t, it, "login.password") != "pass.word" || field(t, it, "leasedUntilDate") != "2027-01-01T00:00:00Z" {
		t.Errorf("failures %+v, item %s", snap.Failed, it.Data)
	}
}

// The item's ID is part of the attachments' download address: an encrypted
// value sent as the ID must not come back to the server decrypted.
func TestUnlockNeverDecryptsIDs(t *testing.T) {
	v := testvault.New()
	v.AddItem(bankItem(false))
	snap := unlock(t, v, edit(t, v.SyncJSON(), func(s map[string]any) {
		c := s["ciphers"].([]any)[0].(map[string]any)
		secret := c["login"].(map[string]any)["password"]
		c["id"], c["folderId"], c["collectionIds"] = secret, secret, []any{secret}
		c["attachments"].([]any)[0].(map[string]any)["id"] = secret
	}))
	if len(snap.Items) != 1 {
		t.Fatalf("failures: %+v", snap.Failed)
	}
	it := snap.Items[0]
	for what, got := range map[string]string{"ID": it.ID, "folder": it.FolderID, "collection": it.CollectionIDs[0],
		"attachment": it.Attachments[0].ID, "ID in Data": field(t, it, "id").(string)} {
		if strings.Contains(got, "pass.word") {
			t.Errorf("%s was decrypted: %q", what, got)
		}
	}
}

func TestUnlockRejectsRepeatedFields(t *testing.T) {
	snap, _ := hostile(t, bankItem(true), func(c map[string]any) {
		l := c["login"].(map[string]any)
		u := l["uris"].([]any)[0].(map[string]any)
		u["Uri"] = l["password"]
	})
	if len(snap.Items) != 0 || len(snap.Failed) != 1 || !strings.Contains(snap.Failed[0].Reason, "more than once") {
		t.Errorf("%d items, failures %+v", len(snap.Items), snap.Failed)
	}
}

// As in Bitwarden's clients, a URI must match its checksum when the item has
// its own key; older items have no checksum to rely on.
func TestUnlockChecksURIs(t *testing.T) {
	swap := func(c map[string]any) {
		l := c["login"].(map[string]any)
		l["uris"].([]any)[0].(map[string]any)["uri"] = l["password"]
		l["uri"] = l["password"] // Vaultwarden repeats the first URI
	}
	uris := func(it vault.Item) string {
		var d struct {
			Login struct {
				URI  string `json:"uri"`
				URIs []struct {
					URI string `json:"uri"`
				} `json:"uris"`
			} `json:"login"`
		}
		if err := json.Unmarshal(it.Data, &d); err != nil {
			t.Fatal(err)
		}
		out := d.Login.URI
		for _, u := range d.Login.URIs {
			out += "|" + u.URI
		}
		return out
	}

	snap, id := hostile(t, bankItem(true), swap)
	if got := uris(item(t, snap, id)); got != "|https://two.example" {
		t.Errorf("swapped URI, own key: URIs %q", got)
	}
	if len(snap.Failed) != 1 || snap.Failed[0].Kind != vault.FailedURI || snap.Failed[0].ID != id+"/uris[0]" || strings.Contains(snap.Failed[0].Reason, "pass.word") {
		t.Errorf("failures %+v", snap.Failed)
	}

	snap, id = hostile(t, bankItem(true), func(c map[string]any) {
		delete(c["login"].(map[string]any)["uris"].([]any)[1].(map[string]any), "uriChecksum")
	})
	if got := uris(item(t, snap, id)); got != "|https://bank.example" || len(snap.Failed) != 1 {
		t.Errorf("no checksum, own key: URIs %q, failures %+v", got, snap.Failed)
	}

	// Only the legacy "uri": it has no checksum.
	snap, id = hostile(t, bankItem(true), func(c map[string]any) {
		l := c["login"].(map[string]any)
		l["uri"], l["uris"] = l["password"], nil
	})
	if got := uris(item(t, snap, id)); got != "" || len(snap.Failed) != 1 || snap.Failed[0].ID != id+"/uri" {
		t.Errorf("legacy URI, own key: URIs %q, failures %+v", got, snap.Failed)
	}

	snap, id = hostile(t, bankItem(false), func(c map[string]any) {
		delete(c["login"].(map[string]any)["uris"].([]any)[1].(map[string]any), "uriChecksum")
	})
	if got := uris(item(t, snap, id)); got != "|https://bank.example|https://two.example" || len(snap.Failed) != 0 {
		t.Errorf("no own key: URIs %q, failures %+v", got, snap.Failed)
	}
}
