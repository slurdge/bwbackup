package bwcrypto

import (
	"bytes"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/slurdge/bwbackup/pkg/bwarchive"
	"github.com/slurdge/bwbackup/pkg/vault"
)

// UnlockArchive decrypts the vault stored in a backup archive, with the key
// derivation settings recorded in its manifest.
func UnlockArchive(a *bwarchive.Archive, password string) (*vault.Snapshot, error) {
	data, err := a.ReadFile(bwarchive.SyncFile)
	if err != nil {
		return nil, err
	}
	return Unlock(data, a.Manifest.KDF, a.Manifest.Salt, password)
}

// Unlock decrypts a sync response with the master password. A wrong password
// returns ErrWrongPassword. Anything else that fails to decrypt is listed in
// the snapshot's Failed list and does not stop the rest.
func Unlock(syncJSON []byte, kdf bwarchive.KDF, salt, password string) (*vault.Snapshot, error) {
	var d syncData
	if err := json.Unmarshal(syncJSON, &d); err != nil {
		return nil, fmt.Errorf("sync data: %w", err)
	}
	wrapped := d.Profile.Key
	if u := d.UserDecryption; u != nil && u.MasterPasswordUnlock != nil && u.MasterPasswordUnlock.MasterKeyWrappedUserKey != "" {
		wrapped = u.MasterPasswordUnlock.MasterKeyWrappedUserKey
	}
	if wrapped == "" {
		return nil, errors.New("sync data: no encrypted user key")
	}
	masterKey, err := MasterKey(password, salt, kdf)
	if err != nil {
		return nil, err
	}
	userKey, err := DecryptUserKey(wrapped, masterKey)
	if err != nil {
		return nil, err
	}

	u := &unlocker{
		userKey: userKey,
		orgKeys: map[string]SymmetricKey{},
		snap:    &vault.Snapshot{UserID: d.Profile.ID, Email: d.Profile.Email},
	}
	u.organizations(&d)
	for _, f := range d.Folders {
		name, err := DecryptString(f.Name, userKey)
		if err == nil {
			err = checkText(name)
		}
		if err != nil {
			u.fail(vault.FailedFolder, f.ID, "name: "+err.Error())
			continue
		}
		u.snap.Folders = append(u.snap.Folders, vault.Folder{ID: f.ID, Name: string(name)})
	}
	for _, c := range d.Collections {
		k, err := u.orgKey(c.OrganizationID)
		var name []byte
		if err == nil {
			name, err = DecryptString(c.Name, k)
		}
		if err == nil {
			err = checkText(name)
		}
		if err != nil {
			u.fail(vault.FailedCollection, c.ID, "name: "+err.Error())
			continue
		}
		u.snap.Collections = append(u.snap.Collections, vault.Collection{ID: c.ID, OrganizationID: c.OrganizationID, Name: string(name)})
	}
	for _, raw := range d.Ciphers {
		it, err := u.item(raw)
		if err != nil {
			u.fail(vault.FailedItem, it.ID, err.Error())
			continue
		}
		u.snap.Items = append(u.snap.Items, it)
	}
	return u.snap, nil
}

// syncData is the part of a sync response needed to unlock it. Names match
// case-insensitively, for Vaultwarden and bitwarden.com alike.
type syncData struct {
	Profile struct {
		ID          string `json:"id"`
		Email       string `json:"email"`
		Key         string `json:"key"`
		PrivateKey  string `json:"privateKey"`
		AccountKeys *struct {
			PublicKeyEncryptionKeyPair *struct {
				WrappedPrivateKey string `json:"wrappedPrivateKey"`
			} `json:"publicKeyEncryptionKeyPair"`
		} `json:"accountKeys"`
		Organizations []struct {
			ID   string `json:"id"`
			Name string `json:"name"`
			Key  string `json:"key"`
		} `json:"organizations"`
	} `json:"profile"`
	UserDecryption *struct {
		MasterPasswordUnlock *struct {
			MasterKeyWrappedUserKey string `json:"masterKeyWrappedUserKey"`
		} `json:"masterPasswordUnlock"`
	} `json:"userDecryption"`
	Folders []struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	} `json:"folders"`
	Collections []struct {
		ID             string `json:"id"`
		OrganizationID string `json:"organizationId"`
		Name           string `json:"name"`
	} `json:"collections"`
	Ciphers []json.RawMessage `json:"ciphers"`
}

type unlocker struct {
	userKey SymmetricKey
	orgKeys map[string]SymmetricKey
	orgErrs map[string]string
	snap    *vault.Snapshot
}

func (u *unlocker) fail(kind, id, reason string) {
	u.snap.Failed = append(u.snap.Failed, vault.Failure{Kind: kind, ID: id, Reason: reason})
}

// organizations lists the organizations and unwraps their keys with the
// account's RSA private key.
func (u *unlocker) organizations(d *syncData) {
	u.orgErrs = map[string]string{}
	var priv *rsa.PrivateKey
	var privErr error
	for _, o := range d.Profile.Organizations {
		u.snap.Organizations = append(u.snap.Organizations, vault.Organization{ID: o.ID, Name: o.Name})
		if o.Key == "" { // e.g. an invitation not yet confirmed
			u.orgErrs[o.ID] = "the organization has not shared its key with this account"
			continue
		}
		if priv == nil && privErr == nil {
			priv, privErr = u.privateKey(d)
		}
		if privErr != nil {
			u.orgErrs[o.ID] = "private key: " + privErr.Error()
			u.fail(vault.FailedOrganization, o.ID, u.orgErrs[o.ID])
			continue
		}
		b, err := DecryptRSA(o.Key, priv)
		var k SymmetricKey
		if err == nil {
			k, err = NewSymmetricKey(b)
		}
		if err != nil {
			u.orgErrs[o.ID] = "key: " + err.Error()
			u.fail(vault.FailedOrganization, o.ID, u.orgErrs[o.ID])
			continue
		}
		u.orgKeys[o.ID] = k
	}
}

func (u *unlocker) privateKey(d *syncData) (*rsa.PrivateKey, error) {
	wrapped := d.Profile.PrivateKey
	if ak := d.Profile.AccountKeys; wrapped == "" && ak != nil && ak.PublicKeyEncryptionKeyPair != nil {
		wrapped = ak.PublicKeyEncryptionKeyPair.WrappedPrivateKey
	}
	if wrapped == "" {
		return nil, errors.New("not in the sync data")
	}
	der, err := DecryptString(wrapped, u.userKey)
	if err != nil {
		return nil, err
	}
	key, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, err
	}
	rk, ok := key.(*rsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("%T is not an RSA key", key)
	}
	return rk, nil
}

func (u *unlocker) orgKey(orgID string) (SymmetricKey, error) {
	if k, ok := u.orgKeys[orgID]; ok {
		return k, nil
	}
	if reason, ok := u.orgErrs[orgID]; ok {
		return SymmetricKey{}, fmt.Errorf("organization %s: %s", orgID, reason)
	}
	return SymmetricKey{}, fmt.Errorf("organization %s is not in the profile", orgID)
}

// itemHeader holds an item's common fields. It is read twice: from the
// encrypted item for its keys, and from the decrypted one for its text.
type itemHeader struct {
	ID             string          `json:"id"`
	Type           vault.ItemType  `json:"type"`
	Name           string          `json:"name"`
	Notes          string          `json:"notes"`
	FolderID       string          `json:"folderId"`
	OrganizationID string          `json:"organizationId"`
	CollectionIDs  []string        `json:"collectionIds"`
	SharedFolders  []string        `json:"sharedFolderIds"` // the newer name of collectionIds
	Favorite       bool            `json:"favorite"`
	Reprompt       int             `json:"reprompt"`
	CreationDate   time.Time       `json:"creationDate"`
	RevisionDate   time.Time       `json:"revisionDate"`
	DeletedDate    *time.Time      `json:"deletedDate"`
	ArchivedDate   *time.Time      `json:"archivedDate"`
	Key            string          `json:"key"`
	Data           json.RawMessage `json:"data"`
	PartialData    json.RawMessage `json:"partialData"`
	Attachments    []struct {
		ID       string `json:"id"`
		FileName string `json:"fileName"`
		Key      string `json:"key"`
	} `json:"attachments"`
}

// item decrypts one cipher. Its key is the organization's key or the user
// key, or the item's own key unwrapped with that one. The returned item has
// at least its ID, even on error.
func (u *unlocker) item(raw json.RawMessage) (vault.Item, error) {
	var h itemHeader
	if err := json.Unmarshal(raw, &h); err != nil {
		var id struct {
			ID string `json:"id"`
		}
		json.Unmarshal(raw, &id)
		return vault.Item{ID: id.ID}, err
	}
	failed := vault.Item{ID: h.ID}
	if sealed(h.Data) {
		return failed, errors.New("the item is in Bitwarden's newer sealed format, which this version cannot decrypt")
	}
	if len(h.PartialData) > 0 && string(h.PartialData) != "null" {
		return failed, errors.New("the server withheld the item's secrets (credential leasing)")
	}
	key := u.userKey
	if h.OrganizationID != "" {
		k, err := u.orgKey(h.OrganizationID)
		if err != nil {
			return failed, err
		}
		key = k
	}
	if h.Key != "" {
		k, err := DecryptKey(h.Key, key)
		if err != nil {
			return failed, fmt.Errorf("item key: %w", err)
		}
		key = k
	}

	var tree map[string]any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber() // keep numbers exactly as sent
	if err := dec.Decode(&tree); err != nil {
		return failed, err
	}
	if _, err := decryptTree(tree, key, "", ""); err != nil {
		return failed, err
	}
	if h.Key != "" { // as Bitwarden's clients do: older items may lack checksums
		for _, uri := range dropUnverifiedURIs(tree) {
			u.fail(vault.FailedURI, h.ID+"/"+uri, "left out: it does not match its checksum, or has none")
		}
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(tree); err != nil {
		return failed, err
	}
	data := bytes.TrimRight(buf.Bytes(), "\n")
	var p itemHeader
	if err := json.Unmarshal(data, &p); err != nil {
		return failed, err
	}

	if len(p.CollectionIDs) == 0 {
		p.CollectionIDs = p.SharedFolders
	}
	it := vault.Item{
		ID: p.ID, Type: p.Type, Name: p.Name, Notes: p.Notes,
		FolderID: p.FolderID, OrganizationID: p.OrganizationID, CollectionIDs: p.CollectionIDs,
		Favorite: p.Favorite, Reprompt: p.Reprompt,
		CreationDate: p.CreationDate, RevisionDate: p.RevisionDate,
		DeletedDate: p.DeletedDate, ArchivedDate: p.ArchivedDate,
		Data: data,
	}
	for i, a := range h.Attachments {
		ak := key
		if a.Key != "" {
			k, err := DecryptKey(a.Key, key)
			if err != nil {
				u.fail(vault.FailedAttachment, h.ID+"/"+a.ID, "key: "+err.Error())
				continue
			}
			ak = k
		}
		it.Attachments = append(it.Attachments, vault.Attachment{ID: a.ID, FileName: p.Attachments[i].FileName, Key: ak.Bytes()})
	}
	return it, nil
}

// sealed reports whether data, the item's "data" value, is in the sealed
// format: a JSON object with a "format_version" key, holding the whole item
// encrypted at once (bitwarden/server Cipher.IsDataBlobEncrypted). The usual
// fields are then absent.
func sealed(data json.RawMessage) bool {
	var s string
	if json.Unmarshal(data, &s) != nil {
		return false
	}
	var top map[string]json.RawMessage
	if json.Unmarshal([]byte(s), &top) != nil {
		return false
	}
	_, ok := top["format_version"]
	return ok
}

// plainFields are the fields the server sends in clear, by their place in the
// item (see decryptTree). They are never decrypted: an item's ID, for one, is
// sent back to the server to download its attachments, so decrypting it would
// let the server read any value it puts there. "data" repeats the item.
var plainFields = map[string]bool{
	".id": true, ".object": true, ".organizationid": true, ".folderid": true, ".collectionids": true, ".sharedfolderids": true,
	".creationdate": true, ".revisiondate": true, ".deleteddate": true, ".archiveddate": true, ".data": true, ".partialdata": true,
	".attachments.id": true, ".attachments.object": true, ".attachments.url": true, ".attachments.size": true, ".attachments.sizename": true,
	".login.passwordrevisiondate": true, ".login.fido2credentials.creationdate": true,
}

func isPlain(at string) bool {
	// Old Vaultwarden versions repeat the history inside the type object.
	return plainFields[at] || strings.HasSuffix(at, ".passwordhistory.lastuseddate")
}

// mustBeEncrypted reports whether a text value that is not in plainFields can
// only come from the server altering the item. At the top level, only the name
// and notes are content: other fields are the server's own, and new ones must
// not make every item fail.
func mustBeEncrypted(at string) bool {
	return strings.LastIndexByte(at, '.') > 0 || at == ".name" || at == ".notes"
}

// decryptTree returns v, an item or a part of it, with every encrypted text
// value replaced, in place, by its plaintext. A text value in clear where
// clients encrypt it is an error: the server, which cannot encrypt, could
// otherwise choose it. Keys (the item's "key" and each attachment's) are left
// encrypted: they are not text. path names the value in errors; at is its place
// for plainFields: lowercase names, without list indexes.
func decryptTree(v any, k SymmetricKey, path, at string) (any, error) {
	if isPlain(at) {
		return v, nil
	}
	var err error
	switch x := v.(type) {
	case string:
		plain, err := decryptValue(x, k, at)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		return plain, nil
	case map[string]any:
		seen := map[string]bool{}
		for name, child := range x {
			lower := strings.ToLower(name)
			if seen[lower] { // which one counts would depend on the reader
				return nil, fmt.Errorf("%s: sent more than once", joinPath(path, name))
			}
			seen[lower] = true
			if lower == "key" && (at == "" || at == ".attachments") {
				continue
			}
			// A "." in a name must not pass for a level.
			if x[name], err = decryptTree(child, k, joinPath(path, name), at+"."+strings.ReplaceAll(lower, ".", "?")); err != nil {
				return nil, err
			}
		}
	case []any:
		for i, child := range x {
			if x[i], err = decryptTree(child, k, fmt.Sprintf("%s[%d]", path, i), at); err != nil {
				return nil, err
			}
		}
	}
	return v, nil
}

func decryptValue(s string, k SymmetricKey, at string) (string, error) {
	e, err := ParseEncString(s)
	if err != nil || (e.Type != AesCbc256_B64 && e.Type != AesCbc256_HmacSha256_B64 && e.Type != Cose_Encrypt0_B64) {
		if s != "" && mustBeEncrypted(at) {
			return "", errors.New("not encrypted, or not in a known format")
		}
		return s, nil
	}
	plain, err := e.Decrypt(k)
	if err == nil {
		err = checkText(plain)
	}
	return string(plain), err
}

// dropUnverifiedURIs removes from a decrypted item the login URIs that do not
// match their checksum, and returns where they were. The checksum is encrypted
// like the URI, so a server that puts another encrypted value in place of a URI
// cannot make one. The legacy "uri", which has none, is removed too, and
// returned unless it repeats one of the list.
func dropUnverifiedURIs(item map[string]any) []string {
	login, _ := get(item, "login").(map[string]any)
	list, _ := get(login, "uris").([]any)
	var dropped []string
	legacy := get(login, "uri")
	repeats := legacy == nil || legacy == ""
	kept := []any{}
	for i, v := range list {
		u, _ := v.(map[string]any)
		uri, _ := get(u, "uri").(string)
		checksum, _ := get(u, "uriChecksum").(string)
		repeats = repeats || legacy == uri
		if uri != "" && !vault.ValidURIChecksum(uri, checksum) {
			dropped = append(dropped, fmt.Sprintf("uris[%d]", i))
			continue
		}
		kept = append(kept, v)
	}
	for name := range login {
		switch {
		case strings.EqualFold(name, "uri"):
			delete(login, name)
		case strings.EqualFold(name, "uris") && len(dropped) > 0:
			login[name] = kept
		}
	}
	if !repeats {
		dropped = append(dropped, "uri")
	}
	return dropped
}

// get returns the value of a field whose name starts with a lowercase letter,
// or an uppercase one as old Vaultwarden versions send it.
func get(obj map[string]any, name string) any {
	if v, ok := obj[name]; ok {
		return v
	}
	return obj[strings.ToUpper(name[:1])+name[1:]]
}

func joinPath(path, name string) string {
	if path == "" {
		return name
	}
	return path + "." + name
}

func checkText(b []byte) error {
	if !utf8.Valid(b) {
		return errors.New("decrypted value is not text")
	}
	return nil
}
