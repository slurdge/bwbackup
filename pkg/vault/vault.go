// Package vault is the decrypted form of a Bitwarden vault, independent of
// where it came from (a live server or a backup archive) and of where it goes
// (KeePass, a report).
package vault

import (
	"encoding/json"
	"strconv"
	"time"
)

// ItemType is Bitwarden's cipher type.
type ItemType int

// Item types, as numbered by Bitwarden (CipherType in bitwarden/server).
const (
	Login          ItemType = 1
	SecureNote     ItemType = 2
	Card           ItemType = 3
	Identity       ItemType = 4
	SSHKey         ItemType = 5
	BankAccount    ItemType = 6
	DriversLicense ItemType = 7
	Passport       ItemType = 8
)

var typeNames = map[ItemType]string{
	Login: "login", SecureNote: "secure note", Card: "card", Identity: "identity",
	SSHKey: "SSH key", BankAccount: "bank account", DriversLicense: "driver's license", Passport: "passport",
}

func (t ItemType) String() string {
	if n, ok := typeNames[t]; ok {
		return n
	}
	return "type " + strconv.Itoa(int(t))
}

// Snapshot is a decrypted vault. Whatever failed to decrypt is listed in
// Failed instead of its own list, so one bad item never hides the others.
type Snapshot struct {
	UserID        string
	Email         string
	Folders       []Folder
	Organizations []Organization
	Collections   []Collection
	Items         []Item
	Failed        []Failure
}

// Folder is a personal folder. Its name may contain "/" to nest folders.
type Folder struct {
	ID   string
	Name string
}

// Organization is an organization the account belongs to.
type Organization struct {
	ID   string
	Name string
}

// Collection groups an organization's items.
type Collection struct {
	ID             string
	OrganizationID string
	Name           string
}

// Item is one vault item. The common fields are typed; everything else, of
// every item type including types this version does not know, is in Data.
type Item struct {
	ID             string
	Type           ItemType
	Name           string
	Notes          string
	FolderID       string
	OrganizationID string
	CollectionIDs  []string
	Favorite       bool
	Reprompt       int
	CreationDate   time.Time
	RevisionDate   time.Time
	DeletedDate    *time.Time // set when the item is in the trash
	ArchivedDate   *time.Time // set when the item is archived
	Attachments    []Attachment

	// Data is the whole item as the server sent it, with every encrypted
	// value replaced by its plaintext. Keys stay encrypted.
	Data json.RawMessage
}

// Trashed reports whether the item is in the trash.
func (it Item) Trashed() bool { return it.DeletedDate != nil }

// Archived reports whether the item is archived (and not in the trash).
func (it Item) Archived() bool { return it.ArchivedDate != nil && it.DeletedDate == nil }

// Attachment is a file attached to an item. Its content is not loaded:
// decrypt it with Key (bwcrypto.NewSymmetricKey, then bwcrypto.DecryptBuffer).
type Attachment struct {
	ID       string
	FileName string
	Key      []byte
}

// Failure kinds.
const (
	FailedItem         = "item"
	FailedFolder       = "folder"
	FailedOrganization = "organization"
	FailedCollection   = "collection"
	FailedAttachment   = "attachment"
	FailedURI          = "URI" // left out of its item, which is otherwise whole
)

// Failure is something that could not be decrypted. Reason never contains
// decrypted content.
type Failure struct {
	Kind   string
	ID     string // for an attachment: <item ID>/<attachment ID>; for a URI: <item ID>/uris[<index>]
	Reason string
}
