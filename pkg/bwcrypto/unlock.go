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

	var tree any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber() // keep numbers exactly as sent
	if err := dec.Decode(&tree); err != nil {
		return failed, err
	}
	if err := decryptTree(tree, key, ""); err != nil {
		return failed, err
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

// decryptTree replaces, in place, every encrypted text value in v by its
// plaintext. Values that do not parse as a symmetric EncString are plain
// (IDs, dates, "1.5 MB"). Keys (the item's "key" and each attachment's) are
// left encrypted: they are not text. path names the value in errors.
func decryptTree(v any, k SymmetricKey, path string) error {
	switch x := v.(type) {
	case map[string]any:
		for name, child := range x {
			if strings.EqualFold(name, "key") && holdsKey(path) {
				continue
			}
			if s, ok := child.(string); ok {
				plain, err := decryptValue(s, k)
				if err != nil {
					return fmt.Errorf("%s: %w", joinPath(path, name), err)
				}
				x[name] = plain
				continue
			}
			if err := decryptTree(child, k, joinPath(path, name)); err != nil {
				return err
			}
		}
	case []any:
		for i, child := range x {
			p := fmt.Sprintf("%s[%d]", path, i)
			if s, ok := child.(string); ok {
				plain, err := decryptValue(s, k)
				if err != nil {
					return fmt.Errorf("%s: %w", p, err)
				}
				x[i] = plain
				continue
			}
			if err := decryptTree(child, k, p); err != nil {
				return err
			}
		}
	}
	return nil
}

func decryptValue(s string, k SymmetricKey) (string, error) {
	e, err := ParseEncString(s)
	if err != nil || (e.Type != AesCbc256_B64 && e.Type != AesCbc256_HmacSha256_B64 && e.Type != Cose_Encrypt0_B64) {
		return s, nil // a plain value
	}
	plain, err := e.Decrypt(k)
	if err == nil {
		err = checkText(plain)
	}
	return string(plain), err
}

// holdsKey reports whether the object at path has a "key" that is a key: the
// item itself, or one of its attachments.
func holdsKey(path string) bool {
	p := strings.ToLower(path)
	return p == "" || (strings.HasPrefix(p, "attachments[") && strings.HasSuffix(p, "]") && !strings.Contains(p, "."))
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
