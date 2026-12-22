package vault

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"reflect"
	"unicode"
	"unicode/utf8"
)

// serverKeys are top-level keys that describe the server's view of an item
// rather than its content: permissions, the encrypted item key, and "data",
// which repeats the item still encrypted.
var serverKeys = []string{
	"object", "edit", "viewPassword", "permissions", "organizationUseTotp",
	"key", "data",
}

// attachmentServerKeys are the keys of an attachment that the server adds or
// derives: the encrypted attachment key, the size as text, and the download
// URL, which carries a token that changes at every sync.
var attachmentServerKeys = []string{"object", "key", "sizeName", "url"}

// repeatedKeys are keys that Vaultwarden repeats inside the type object
// (login, card...) from the top level.
var repeatedKeys = []string{"name", "notes", "fields", "passwordHistory", "response"}

// Canonical returns the item's content as a JSON tree: Data without what the
// server adds or derives, so that two syncs of an unchanged item give the same
// tree. Keys start with a lowercase letter (old Vaultwarden versions send
// PascalCase). Null values and empty lists are left out: Bitwarden treats them
// as absent. Numbers are json.Number, kept as sent.
func (it Item) Canonical() (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(it.Data))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	c, _ := lowerKeys(v).(map[string]any)
	if c == nil {
		c = map[string]any{}
	}

	for _, k := range serverKeys {
		delete(c, k)
	}
	atts, _ := c["attachments"].([]any)
	for _, a := range atts {
		if a, ok := a.(map[string]any); ok {
			for _, k := range attachmentServerKeys {
				delete(a, k)
			}
		}
	}
	if ids, ok := c["sharedFolderIds"]; ok { // the newer name of collectionIds
		if l, _ := c["collectionIds"].([]any); len(l) == 0 {
			c["collectionIds"] = ids
		}
		delete(c, "sharedFolderIds")
	}
	for _, t := range c {
		obj, ok := t.(map[string]any)
		if !ok {
			continue
		}
		for _, k := range repeatedKeys {
			if obj[k] == nil || reflect.DeepEqual(obj[k], c[k]) {
				delete(obj, k)
			}
		}
	}
	if login, ok := c["login"].(map[string]any); ok {
		uris, _ := login["uris"].([]any)
		var first any
		if len(uris) > 0 {
			if u, ok := uris[0].(map[string]any); ok {
				first = u["uri"]
			}
		}
		if login["uri"] == nil || login["uri"] == first { // repeats the first URI
			delete(login, "uri")
		}
		for _, u := range uris {
			if u, ok := u.(map[string]any); ok {
				delete(u, "uriChecksum") // derived from the URI (see ValidURIChecksum)
			}
		}
	}
	dropEmpty(c)
	return c, nil
}

// ValidURIChecksum reports whether checksum, as Bitwarden's clients store it
// encrypted next to a login's URI, is that of uri.
func ValidURIChecksum(uri, checksum string) bool {
	sum := sha256.Sum256([]byte(uri))
	return checksum == base64.StdEncoding.EncodeToString(sum[:])
}

func lowerKeys(v any) any {
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, child := range x {
			if r, n := utf8.DecodeRuneInString(k); n > 0 { // "" stays ""
				k = string(unicode.ToLower(r)) + k[n:]
			}
			out[k] = lowerKeys(child)
		}
		return out
	case []any:
		for i, child := range x {
			x[i] = lowerKeys(child)
		}
	}
	return v
}

// dropEmpty removes null values and empty lists from objects, recursively.
func dropEmpty(v any) {
	switch x := v.(type) {
	case map[string]any:
		for k, child := range x {
			if l, ok := child.([]any); child == nil || ok && len(l) == 0 {
				delete(x, k)
				continue
			}
			dropEmpty(child)
		}
	case []any:
		for _, child := range x {
			dropEmpty(child)
		}
	}
}
