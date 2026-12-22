// Package testvault builds encrypted Bitwarden vaults from plaintext, with
// known keys, as Bitwarden clients encrypt them: a user key wrapped by the
// stretched master key, an RSA key pair, organization keys wrapped with RSA,
// optional per-item keys, and attachments with their own keys. It is for
// tests only.
package testvault

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/slurdge/bwbackup/pkg/bwarchive"
	"github.com/slurdge/bwbackup/pkg/bwcrypto"
	"github.com/slurdge/bwbackup/pkg/vault"
)

// Vault is a vault under construction.
type Vault struct {
	Email    string
	Password string
	KDF      bwarchive.KDF
	UserID   string

	userKey     []byte // 64 bytes: encryption key then MAC key
	wrappedKey  string
	wrappedPriv string
	orgKeys     map[string][]byte
	orgs        []map[string]any
	folders     []map[string]any
	collections []map[string]any
	ciphers     []map[string]any
	attachments []bwarchive.Attachment
	blobs       map[string][]byte // archive path → encrypted bytes
}

// Item describes a plaintext item to add.
type Item struct {
	Type           vault.ItemType
	Name, Notes    string
	FolderID       string
	OrganizationID string
	CollectionIDs  []string
	ItemKey        bool // encrypt the item with its own key, wrapped by the user or org key
	Trashed        bool
	Archived       bool
	Favorite       bool

	// Content is the rest of the item, merged into it with every string but
	// dates encrypted, e.g. {"login": {"username": "me", "uris": [{"uri": "https://x", "match": nil}]}}.
	// A URI gets its checksum, unless it has a "uriChecksum" (nil for none).
	Content map[string]any
	// Plain is merged into the item as is, unencrypted.
	Plain       map[string]any
	Attachments []Attachment
}

// Attachment is a plaintext attachment.
type Attachment struct {
	FileName      string
	Content       []byte
	NoKey         bool // legacy: encrypted with the item key instead of its own key
	NotDownloaded bool // recorded in the archive as a failed download
	Skipped       bool // recorded in the archive as skipped (backup --no-attachments)
}

var (
	rsaOnce sync.Once
	rsaKey  *rsa.PrivateKey
)

// The account of the vaults New makes.
const (
	Email    = "me@example.com"
	Password = "master"
)

// New starts an empty vault for the account Email, whose master password is
// Password.
func New() *Vault { return NewAccount(Email, Password) }

// NewAccount starts an empty vault for email, whose master password is
// password: for tests about the account itself, such as email normalization.
// It uses PBKDF2 with the fewest iterations Bitwarden allows, to keep tests
// fast.
func NewAccount(email, password string) *Vault {
	rsaOnce.Do(func() { rsaKey = must(rsa.GenerateKey(rand.Reader, 2048)) })
	v := &Vault{
		Email:    email,
		Password: password,
		KDF:      bwarchive.KDF{Type: bwarchive.KDFPBKDF2, Iterations: 5000},
		UserID:   NewID(),
		userKey:  randomBytes(64),
		orgKeys:  map[string][]byte{},
		blobs:    map[string][]byte{},
	}
	mk := must(bwcrypto.MasterKey(password, email, v.KDF))
	stretched := must(bwcrypto.StretchMasterKey(mk))
	v.wrappedKey = Encrypt(v.userKey, stretched.Bytes())
	v.wrappedPriv = Encrypt(must(x509.MarshalPKCS8PrivateKey(rsaKey)), v.userKey)
	return v
}

// AddFolder adds a folder and returns its ID.
func (v *Vault) AddFolder(name string) string {
	id := NewID()
	v.folders = append(v.folders, map[string]any{"id": id, "name": Encrypt([]byte(name), v.userKey), "revisionDate": date})
	return id
}

// AddOrganization adds an organization the account belongs to, with its key
// wrapped by the account's public key, and returns its ID.
func (v *Vault) AddOrganization(name string) string {
	id := NewID()
	key := randomBytes(64)
	wrapped := must(rsa.EncryptOAEP(sha1.New(), rand.Reader, &rsaKey.PublicKey, key, nil))
	v.orgKeys[id] = key
	v.orgs = append(v.orgs, map[string]any{"id": id, "name": name, "key": "4." + base64.StdEncoding.EncodeToString(wrapped), "status": 2, "type": 0, "enabled": true})
	return id
}

// AddCollection adds a collection of organization orgID and returns its ID.
func (v *Vault) AddCollection(orgID, name string) string {
	id := NewID()
	v.collections = append(v.collections, map[string]any{"id": id, "organizationId": orgID, "name": Encrypt([]byte(name), v.orgKeys[orgID]), "readOnly": false})
	return id
}

const date = "2026-01-02T03:04:05.123456Z"

// AddItem adds an item and returns its ID.
func (v *Vault) AddItem(it Item) string {
	id := NewID()
	v.addItem(id, it)
	return id
}

// Replace replaces the item id by it, as an edit in Bitwarden would, with a
// later revision date.
func (v *Vault) Replace(id string, it Item) {
	v.Remove(id)
	v.addItem(id, it)
	v.ciphers[len(v.ciphers)-1]["revisionDate"] = "2026-02-03T04:05:06.789Z"
}

// Remove deletes the item id for good (emptied from the trash).
func (v *Vault) Remove(id string) {
	for i, c := range v.ciphers {
		if c["id"] == id {
			v.ciphers = append(v.ciphers[:i], v.ciphers[i+1:]...)
			return
		}
	}
	panic("testvault: no item " + id)
}

func (v *Vault) addItem(id string, it Item) {
	key := v.userKey
	var orgID any
	if it.OrganizationID != "" {
		key, orgID = v.orgKeys[it.OrganizationID], it.OrganizationID
	}
	var itemKey any
	if it.ItemKey {
		k := randomBytes(64)
		itemKey = Encrypt(k, key)
		key = k
	}
	c := map[string]any{
		"object": "cipherDetails", "id": id, "type": int(it.Type),
		"creationDate": date, "revisionDate": date, "deletedDate": nil, "archivedDate": nil,
		"organizationId": orgID, "folderId": nil, "collectionIds": []any{},
		"favorite": false, "reprompt": 0, "key": itemKey, "attachments": nil,
		"name": Encrypt([]byte(it.Name), key), "notes": nil, "edit": true,
	}
	if it.Notes != "" {
		c["notes"] = Encrypt([]byte(it.Notes), key)
	}
	if it.FolderID != "" {
		c["folderId"] = it.FolderID
	}
	for _, cid := range it.CollectionIDs {
		c["collectionIds"] = append(c["collectionIds"].([]any), cid)
	}
	if it.Trashed {
		c["deletedDate"] = date
	}
	if it.Archived {
		c["archivedDate"] = date
	}
	c["favorite"] = it.Favorite
	for k, val := range it.Content {
		c[k] = encryptTree(val, key)
	}
	for k, val := range it.Plain {
		c[k] = val
	}
	var atts []any
	for _, a := range it.Attachments {
		attID := strings.ReplaceAll(NewID(), "-", "")[:20]
		ak := key
		var wrapped any
		if !a.NoKey {
			ak = randomBytes(64)
			wrapped = Encrypt(ak, key)
		}
		atts = append(atts, map[string]any{
			"id": attID, "fileName": Encrypt([]byte(a.FileName), key), "key": wrapped,
			"size": fmt.Sprint(len(a.Content)), "sizeName": fmt.Sprintf("%d Bytes", len(a.Content)), "url": "https://example.invalid/" + attID,
		})
		rec := bwarchive.Attachment{CipherID: id, AttachmentID: attID}
		path := must(bwarchive.AttachmentPath(id, attID))
		v.blobs[path] = EncryptBuffer(a.Content, ak)
		switch {
		case a.NotDownloaded:
			rec.Error = "HTTP 404"
		case a.Skipped:
			rec.Error = "skipped"
		default:
			rec.Path = path
		}
		v.attachments = append(v.attachments, rec)
	}
	if atts != nil {
		c["attachments"] = atts
	}
	v.ciphers = append(v.ciphers, c)
}

// Blob returns an attachment's encrypted content, as the server serves it.
func (v *Vault) Blob(itemID, attachmentID string) []byte {
	return v.blobs[must(bwarchive.AttachmentPath(itemID, attachmentID))]
}

// Tamper corrupts the MAC of an item's name, as an altered backup would be.
func (v *Vault) Tamper(itemID string) {
	for _, c := range v.ciphers {
		if c["id"] == itemID {
			e := must(bwcrypto.ParseEncString(c["name"].(string)))
			e.MAC[0] ^= 1
			c["name"] = e.String()
			return
		}
	}
	panic("testvault: no item " + itemID)
}

// SyncJSON returns the vault as a sync response.
func (v *Vault) SyncJSON() []byte {
	orgs := []any{}
	for _, o := range v.orgs {
		orgs = append(orgs, o)
	}
	s := map[string]any{
		"object": "sync",
		"profile": map[string]any{
			"object": "profile", "id": v.UserID, "email": v.Email,
			"key": v.wrappedKey, "privateKey": v.wrappedPriv, "organizations": orgs,
		},
		"folders": v.folders, "collections": v.collections, "ciphers": v.ciphers,
	}
	return must(json.Marshal(s))
}

// WriteArchive writes the vault as a backup archive at path.
func (v *Vault) WriteArchive(path string) error {
	w, err := bwarchive.Create(path)
	if err != nil {
		return err
	}
	defer w.Abort()
	if err := w.AddFile(bwarchive.SyncFile, v.SyncJSON()); err != nil {
		return err
	}
	m := bwarchive.Manifest{
		CreatedAt:  time.Date(2026, 12, 18, 14, 20, 14, 0, time.UTC),
		Tool:       "testvault",
		Server:     bwarchive.Server{Name: "test.invalid"},
		Email:      v.Email,
		UserID:     v.UserID,
		KDF:        v.KDF,
		Salt:       strings.ToLower(strings.TrimSpace(v.Email)),
		SaltSource: bwarchive.SaltFromEmail,
		Counts: bwarchive.Counts{
			Ciphers: len(v.ciphers), Folders: len(v.folders), Collections: len(v.collections),
			Organizations: len(v.orgs), Attachments: len(v.attachments),
		},
		Attachments: v.attachments,
	}
	for _, a := range v.attachments {
		if a.Path == "" {
			continue
		}
		if _, err := w.AddAttachment(a.CipherID, a.AttachmentID, strings.NewReader(string(v.blobs[a.Path]))); err != nil {
			return err
		}
		m.Counts.AttachmentsSaved++
	}
	return w.Commit(&m)
}

// Encrypt returns plain encrypted with a 64-byte key as a type-2 EncString.
func Encrypt(plain, key []byte) string {
	iv, data, mac := encrypt(plain, key)
	return bwcrypto.EncString{Type: bwcrypto.AesCbc256_HmacSha256_B64, IV: iv, Data: data, MAC: mac}.String()
}

// EncryptBuffer returns plain encrypted with a 64-byte key in the binary
// layout of attachments: [2][iv][mac][data].
func EncryptBuffer(plain, key []byte) []byte {
	iv, data, mac := encrypt(plain, key)
	out := []byte{bwcrypto.AesCbc256_HmacSha256_B64}
	out = append(out, iv...)
	out = append(out, mac...)
	return append(out, data...)
}

func encrypt(plain, key []byte) (iv, data, mac []byte) {
	iv = randomBytes(aes.BlockSize)
	pad := aes.BlockSize - len(plain)%aes.BlockSize
	padded := append(append([]byte(nil), plain...), make([]byte, pad)...)
	for i := len(plain); i < len(padded); i++ {
		padded[i] = byte(pad)
	}
	data = make([]byte, len(padded))
	cipher.NewCBCEncrypter(must(aes.NewCipher(key[:32])), iv).CryptBlocks(data, padded)
	m := hmac.New(sha256.New, key[32:])
	m.Write(iv)
	m.Write(data)
	return iv, data, m.Sum(nil)
}

// plainDates are the dates inside an item's content, which clients leave in
// clear.
var plainDates = []string{"passwordRevisionDate", "lastUsedDate", "creationDate"}

// encryptTree encrypts every string in v but plainDates; numbers, booleans and
// nulls stay. It adds the checksum of URIs that have none.
func encryptTree(v any, key []byte) any {
	switch x := v.(type) {
	case string:
		return Encrypt([]byte(x), key)
	case map[string]any:
		out := map[string]any{}
		for k, val := range x {
			if slices.Contains(plainDates, k) {
				out[k] = val
				continue
			}
			out[k] = encryptTree(val, key)
		}
		if uri, ok := x["uri"].(string); ok {
			if _, given := x["uriChecksum"]; !given {
				sum := sha256.Sum256([]byte(uri))
				out["uriChecksum"] = Encrypt([]byte(base64.StdEncoding.EncodeToString(sum[:])), key)
			}
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, val := range x {
			out[i] = encryptTree(val, key)
		}
		return out
	}
	return v
}

// NewID returns a random UUID.
func NewID() string {
	b := randomBytes(16)
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func randomBytes(n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	return b
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}
