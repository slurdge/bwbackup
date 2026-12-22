// Package keepass mirrors a decrypted Bitwarden vault into a KeePass (KDBX 4)
// database.
//
// Each item becomes one entry. Its text values become KeePass fields and its
// attachments KeePass attachments; the rest of the item (IDs, dates, field
// types, URI match rules...) is kept as JSON in the entry's custom data, so
// the entry holds the whole item.
package keepass

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/slurdge/bwbackup/pkg/vault"
	kp "github.com/tobischo/gokeepasslib/v3"
	w "github.com/tobischo/gokeepasslib/v3/wrappers"
)

// Custom data keys of the entries and groups bwbackup manages.
const (
	keyID      = "bwbackup.id"      // the item's Bitwarden ID
	keyMapping = "bwbackup.mapping" // version of the mapping from items to entries
	keyFields  = "bwbackup.fields"  // KeePass field → JSON pointer into the item
	keyExtra   = "bwbackup.extra"   // the rest of the item, as JSON
	keyFiles   = "bwbackup.files"   // the attachments: name, Bitwarden ID, SHA-256
	keyHash    = "bwbackup.hash"    // hash of the entry as bwbackup last wrote it
	keyGroup   = "bwbackup.group"   // on groups: what the group stands for
	keyIcon    = "bwbackup.icon"    // the host whose icon was asked for; not hashed
	prefix     = "bwbackup."

	mappingVersion = "1"
)

// Tags bwbackup sets.
const (
	TagFavorite = "Favorite"
	TagArchived = "Archived"
)

// content is the part of an entry that bwbackup owns: everything else (icon,
// colors, auto-type, other custom data) is left alone by updates. The icon
// has its own pass (applyIcons).
type content struct {
	values []kp.ValueData
	tags   string
	custom []kp.CustomData // bwbackup.* except the hash
	files  []file

	leftOut []string // the fields left out for their placeholder; not hashed
}

// file is an attachment of an entry.
type file struct {
	name string // its name in the entry, unique there
	id   string // the Bitwarden attachment ID; "" when read from an entry
	sum  string // SHA-256 of the content, hex
	data []byte // the content, once loaded
}

// fileRecord describes an attachment in the bwbackup.files custom data. Its
// sum lets later runs skip downloading an attachment the entry already
// holds: Bitwarden never changes an attachment's content, only adds and
// deletes attachments.
type fileRecord struct {
	Name   string `json:"name"`
	ID     string `json:"id"`
	SHA256 string `json:"sha256"`
}

// standardKeys are KeePass's own fields. They are always written, even empty,
// as KeePass and KeePassXC do, so that saving the file in either does not
// look like an edit.
var standardKeys = []string{"Title", "UserName", "Password", "URL", "Notes"}

// public lists, per item type object, the values shown in clear. All others,
// including those of types this version does not know, are protected.
var public = map[string][]string{
	"login":          {"username", "uri"},
	"card":           {"cardholderName", "brand", "expMonth", "expYear"},
	"identity":       {"title", "firstName", "middleName", "lastName", "address1", "address2", "address3", "city", "state", "postalCode", "country", "company", "email", "phone", "username"},
	"sshKey":         {"publicKey", "keyFingerprint"},
	"bankAccount":    {"bankName", "nameOnAccount", "accountType", "routingNumber", "branchNumber", "swiftCode", "bankContactPhone"},
	"driversLicense": {"firstName", "middleName", "lastName", "dateOfBirth", "issuingCountry", "issuingState", "issueDate", "issuingAuthority", "expirationDate", "licenseClass"},
	"passport":       {"surname", "givenName", "dateOfBirth", "sex", "birthPlace", "nationality", "passportType", "issuingCountry", "issuingAuthority", "issueDate", "expirationDate"},
}

// labels names the values whose key does not read well as is.
var labels = map[string]string{
	"username": "UserName", "title": "Honorific", "code": "Security code",
	"expMonth": "Expiration month", "expYear": "Expiration year",
	"address1": "Address 1", "address2": "Address 2", "address3": "Address 3",
	"ssn": "SSN", "pin": "PIN", "iban": "IBAN", "swiftCode": "SWIFT code",
}

// linked maps Bitwarden's linked custom fields (LinkedIdType in
// bitwarden/clients) to the value they show.
var linked = map[int]string{
	100: "/login/username", 101: "/login/password",
	300: "/card/cardholderName", 301: "/card/expMonth", 302: "/card/expYear",
	303: "/card/code", 304: "/card/brand", 305: "/card/number",
	400: "/identity/title", 401: "/identity/middleName", 402: "/identity/address1",
	403: "/identity/address2", 404: "/identity/address3", 405: "/identity/city",
	406: "/identity/state", 407: "/identity/postalCode", 408: "/identity/country",
	409: "/identity/company", 410: "/identity/email", 411: "/identity/phone",
	412: "/identity/ssn", 413: "/identity/username", 414: "/identity/passportNumber",
	415: "/identity/licenseNumber", 416: "/identity/firstName", 417: "/identity/lastName",
}

// Bitwarden custom field types.
const (
	fieldHidden = 1
	fieldLinked = 3
)

// placeholders matches what KeePass 2 (SprEngine) or KeePassXC
// (EntryPlaceholders) replaces in a field when it is copied, typed, opened or
// sent to the browser. {REF:P@T:Bank} is the password of the entry "Bank": in
// the URL or password of an item someone else can edit, it would send them
// another item's secrets. The names other than REF can assemble one.
//
// Not matched: %NAME%, which KeePass 2 replaces by an environment variable,
// as percent-encoded URLs look the same.
var placeholders = regexp.MustCompile(`(?i)\{(?:[SC]:[^}]*|(?:` +
	`REF|TITLE|USERNAME|PASSWORD|PASSWORD_ENC|URL|NOTES|UUID|TOTP|TIMEOTP|HMACOTP|` +
	`T-CONV|T-REPLACE-RX|CMD|CLIPBOARD|CLIPBOARD-SET|PICK\w*|NEWPASSWORD|CLEARFIELD|BASE|` +
	`GROUP|GROUPPATH|APPDIR|DOCDIR|(?:GROUP|DB|DT|ENV)_\w+|` +
	`INTERNETEXPLORER|FIREFOX|OPERA|GOOGLECHROME|SAFARI|EDGE` +
	`)(?::[^}]*)?)\}`)

// fromItem returns the entry content of an item.
func fromItem(it vault.Item) (content, error) {
	tree, err := it.Canonical()
	if err != nil {
		return content{}, err
	}
	m := &mapper{tree: tree, fields: map[string]string{}, keys: map[string]string{}, unset: map[string]bool{}, stays: map[string]bool{}}
	for _, k := range standardKeys {
		m.values = append(m.values, kp.ValueData{Key: k, Value: kp.V{Protected: w.NewBoolWrapper(k == "Password")}})
		m.unset[k] = true
	}
	m.take(path{"name"}, "Title", false)
	m.take(path{"notes"}, "Notes", false)

	if login, ok := tree["login"].(map[string]any); ok {
		m.take(path{"login", "username"}, "UserName", false)
		m.take(path{"login", "password"}, "Password", true)
		uris, _ := login["uris"].([]any)
		for i := range uris {
			label := "URL"
			if i > 0 {
				label = "KP2A_URL_" + strconv.Itoa(i) // KeePassXC's additional URLs
			}
			m.take(path{"login", "uris", i, "uri"}, label, false)
		}
		if totp, ok := login["totp"].(string); ok {
			if strings.HasPrefix(strings.ToLower(totp), "otpauth://") {
				m.take(path{"login", "totp"}, "otp", true)
			} else {
				m.derive("otp", otpURL(totp, it.Name), true)
				m.take(path{"login", "totp"}, "Bitwarden TOTP", true)
			}
		}
		creds, _ := login["fido2Credentials"].([]any)
		for i := range creds {
			m.take(path{"login", "fido2Credentials", i, "keyValue"}, "Passkey", true)
		}
	}
	for _, name := range sortedKeys(tree) {
		obj, ok := tree[name].(map[string]any)
		if !ok {
			continue
		}
		for _, p := range stringLeaves(obj, path{name}) {
			if name == "login" && (p[1] == "passwordRevisionDate" || p[1] == "fido2Credentials") {
				continue // dates and passkey details stay in the extra data
			}
			key, _ := p[1].(string)
			m.take(p, label(p[1:]), len(p) > 2 || !slices.Contains(public[name], key))
		}
	}

	fields, _ := tree["fields"].([]any)
	var links []func()
	for i, f := range fields {
		f, _ := f.(map[string]any)
		name, _ := f["name"].(string)
		if name == "" {
			name = "Field"
		}
		typ, _ := f["type"].(json.Number)
		switch t, _ := typ.Int64(); t {
		case fieldLinked:
			id, _ := f["linkedId"].(json.Number)
			n, _ := id.Int64()
			key := m.derive(name, "", false)
			links = append(links, func() { m.setValue(key, m.placeholder(linked[int(n)])) })
		default:
			if _, ok := f["value"].(string); ok {
				m.take(path{"fields", i, "value"}, name, t == fieldHidden)
			} else {
				m.derive(name, "", t == fieldHidden) // shown empty, as Bitwarden does
			}
		}
	}
	history, _ := tree["passwordHistory"].([]any)
	for i := range history {
		m.take(path{"passwordHistory", i, "password"}, "Password history "+strconv.Itoa(i+1), true)
	}
	for _, link := range links {
		link()
	}
	var files []file
	taken := map[string]bool{}
	atts, _ := tree["attachments"].([]any) // stays in the extra data too
	for _, a := range atts {
		a, _ := a.(map[string]any)
		id, _ := a["id"].(string)
		name, _ := a["fileName"].(string)
		files = append(files, file{name: uniqueName(cmp.Or(name, "attachment"), taken), id: id})
	}

	fieldsJSON, err := marshal(m.fields)
	if err != nil {
		return content{}, err
	}
	extra, err := marshal(m.tree)
	if err != nil {
		return content{}, err
	}
	var tags []string
	if it.Favorite {
		tags = append(tags, TagFavorite)
	}
	if it.Archived() {
		tags = append(tags, TagArchived)
	}
	return content{
		values: m.values,
		tags:   strings.Join(tags, ";"),
		custom: []kp.CustomData{
			{Key: keyID, Value: it.ID},
			{Key: keyMapping, Value: mappingVersion},
			{Key: keyFields, Value: fieldsJSON},
			{Key: keyExtra, Value: extra},
		},
		files:   files,
		leftOut: m.leftOut,
	}, nil
}

// uniqueName returns name, or "name (2).ext", "name (3).ext"... if taken,
// and marks it taken: KeePass keeps one attachment per name in an entry.
func uniqueName(name string, taken map[string]bool) string {
	stem, ext := name, ""
	if i := strings.LastIndexByte(name, '.'); i > 0 {
		stem, ext = name[:i], name[i:]
	}
	unique := name
	for n := 2; taken[unique]; n++ {
		unique = fmt.Sprintf("%s (%d)%s", stem, n, ext)
	}
	taken[unique] = true
	return unique
}

// path locates a value in an item: object keys (string) and list indexes (int).
type path []any

// pointer returns p as a JSON pointer (RFC 6901).
func (p path) pointer() string {
	var b strings.Builder
	for _, s := range p {
		b.WriteByte('/')
		switch s := s.(type) {
		case string:
			b.WriteString(strings.NewReplacer("~", "~0", "/", "~1").Replace(s))
		case int:
			b.WriteString(strconv.Itoa(s))
		}
	}
	return b.String()
}

// mapper moves an item's text values into KeePass fields.
type mapper struct {
	tree   map[string]any    // the item; values moved into fields are removed from it
	values []kp.ValueData    // the fields, in order
	fields map[string]string // KeePass field → JSON pointer of its value
	keys   map[string]string // JSON pointer → KeePass field
	unset  map[string]bool   // standard fields not yet given a value

	leftOut []string        // labels of the values left in tree for their placeholder
	stays   map[string]bool // their JSON pointers
}

// take moves the text value at p, if any, into a new field named after label.
// A value in a list is replaced by null, so that the list keeps its indexes.
//
// A value holding a placeholder stays in the item, so in the extra data, which
// KeePass does not expand. The name and the notes are exempt: neither is sent
// to a website, and notes may well document placeholders.
func (m *mapper) take(p path, label string, protected bool) {
	if v, _ := lookup(m.tree, p).(string); len(p) > 1 && placeholders.MatchString(v) {
		if !m.stays[p.pointer()] { // fromItem comes by some values twice
			m.stays[p.pointer()] = true
			m.leftOut = append(m.leftOut, label)
			delete(m.unset, label) // stays empty: no other value takes its place
		}
		return
	}
	var s string
	var ok bool
	switch parent := lookup(m.tree, p[:len(p)-1]).(type) {
	case map[string]any:
		last, _ := p[len(p)-1].(string)
		if s, ok = parent[last].(string); ok {
			delete(parent, last)
		}
	case []any:
		i, isIndex := p[len(p)-1].(int)
		if isIndex && i < len(parent) {
			if s, ok = parent[i].(string); ok {
				parent[i] = nil
			}
		}
	}
	if !ok {
		return
	}
	key := m.derive(label, s, protected)
	m.fields[key] = p.pointer()
	m.keys[p.pointer()] = key
}

// derive adds a field that is computed from the item rather than copied from
// it, and returns its key: label, made unique. A standard field without a
// value yet takes the first value labeled with its name.
func (m *mapper) derive(label, value string, protected bool) string {
	if m.unset[label] {
		delete(m.unset, label)
		m.setValue(label, value)
		if protected { // a hidden value stays hidden, even in UserName
			m.values[slices.IndexFunc(m.values, func(v kp.ValueData) bool { return v.Key == label })].Value.Protected = w.NewBoolWrapper(true)
		}
		return label
	}
	key := label
	for n := 2; m.has(key); n++ {
		key = fmt.Sprintf("%s (%d)", label, n)
	}
	m.values = append(m.values, kp.ValueData{Key: key, Value: kp.V{Content: value, Protected: w.NewBoolWrapper(protected)}})
	return key
}

func (m *mapper) has(key string) bool {
	return slices.ContainsFunc(m.values, func(v kp.ValueData) bool { return v.Key == key })
}

func (m *mapper) setValue(key, value string) {
	for i := range m.values {
		if m.values[i].Key == key {
			m.values[i].Value.Content = value
		}
	}
}

// placeholder returns the KeePass placeholder of the value at pointer, or ""
// when it has no field.
func (m *mapper) placeholder(pointer string) string {
	key, ok := m.keys[pointer]
	switch {
	case !ok:
		return ""
	case slices.Contains(standardKeys, key):
		return "{" + strings.ToUpper(key) + "}"
	default:
		return "{S:" + key + "}"
	}
}

func lookup(v any, p path) any {
	for _, s := range p {
		switch s := s.(type) {
		case string:
			obj, _ := v.(map[string]any)
			v = obj[s]
		case int:
			list, _ := v.([]any)
			if s >= len(list) {
				return nil
			}
			v = list[s]
		}
	}
	return v
}

// stringLeaves lists the paths of the text values under v, in key order.
func stringLeaves(v any, p path) []path {
	switch x := v.(type) {
	case string:
		return []path{slices.Clone(p)}
	case map[string]any:
		var out []path
		for _, k := range sortedKeys(x) {
			out = append(out, stringLeaves(x[k], append(p, k))...)
		}
		return out
	case []any:
		var out []path
		for i, child := range x {
			out = append(out, stringLeaves(child, append(p, i))...)
		}
		return out
	}
	return nil
}

// label names a value from its path inside its type object:
// "cardholderName" → "Cardholder name", ["uris", 1, "foo"] → "Uris 2 foo".
// An empty key reads "field": ["a", ""] → "A field".
func label(p path) string {
	var parts []string
	for _, s := range p {
		switch s := s.(type) {
		case string:
			h := humanize(cmp.Or(s, "field"))
			if _, fixed := labels[s]; len(parts) > 0 && !fixed {
				r, n := utf8.DecodeRuneInString(h)
				h = string(unicode.ToLower(r)) + h[n:]
			}
			parts = append(parts, h)
		case int:
			parts = append(parts, strconv.Itoa(s+1))
		}
	}
	return strings.Join(parts, " ")
}

func humanize(key string) string {
	if l, ok := labels[key]; ok {
		return l
	}
	var b strings.Builder
	for i, r := range key {
		switch {
		case i == 0:
			r = unicode.ToUpper(r)
		case unicode.IsUpper(r):
			b.WriteByte(' ')
			r = unicode.ToLower(r)
		}
		b.WriteRune(r)
	}
	return b.String()
}

// otpURL turns a TOTP secret as Bitwarden accepts it (base32, or
// steam://secret) into the otpauth URL KeePassXC reads.
func otpURL(totp, name string) string {
	q := "?secret="
	if strings.HasPrefix(strings.ToLower(totp), "steam://") {
		totp, q = totp[len("steam://"):], "?encoder=steam&secret="
	}
	secret := strings.ToUpper(strings.Join(strings.Fields(totp), ""))
	return "otpauth://totp/" + url.PathEscape(name) + q + url.QueryEscape(secret)
}

// entryContent returns the part of e that bwbackup owns. sum returns the
// SHA-256 of a binary of the database, by ID.
func entryContent(e *kp.Entry, sum func(id int) string) content {
	c := content{values: e.Values, tags: e.Tags}
	for _, d := range e.CustomData {
		if strings.HasPrefix(d.Key, prefix) && d.Key != keyHash && d.Key != keyIcon {
			c.custom = append(c.custom, d)
		}
	}
	for _, b := range e.Binaries {
		c.files = append(c.files, file{name: b.Name, sum: sum(b.Value.ID)})
	}
	return c
}

// hash identifies the content, whatever the order of its fields and tags.
func (c content) hash() string {
	h := sha256.New()
	put := func(s string) { fmt.Fprintf(h, "%d:%s", len(s), s) }
	values := slices.Clone(c.values)
	sort.Slice(values, func(i, j int) bool { return values[i].Key < values[j].Key })
	for _, v := range values {
		put(v.Key)
		put(strconv.FormatBool(v.Value.Protected.Bool))
		put(v.Value.Content)
	}
	tags := strings.FieldsFunc(c.tags, func(r rune) bool { return r == ';' || r == ',' })
	slices.Sort(tags)
	put(strings.Join(tags, ";"))
	custom := slices.Clone(c.custom)
	sort.Slice(custom, func(i, j int) bool { return custom[i].Key < custom[j].Key })
	for _, d := range custom {
		put(d.Key)
		put(d.Value)
	}
	files := slices.Clone(c.files) // none: the hash is as before attachments
	sort.Slice(files, func(i, j int) bool { return files[i].name < files[j].name })
	for _, f := range files {
		put("file")
		put(f.name)
		put(f.sum)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func sortedKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

func marshal(v any) (string, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return "", err
	}
	return strings.TrimSuffix(b.String(), "\n"), nil
}
