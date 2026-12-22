package keepass

import (
	"cmp"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/slurdge/bwbackup/pkg/favicon"
	"github.com/slurdge/bwbackup/pkg/vault"
	kp "github.com/tobischo/gokeepasslib/v3"
	w "github.com/tobischo/gokeepasslib/v3/wrappers"
)

// Group names.
const (
	SharedVaultsGroup = "Shared vaults"
	recycleBinGroup   = "Recycle Bin"
	rootGroup         = "Bitwarden" // of a new database
)

// KeePass icons (the standard icon set).
const (
	iconFolder     = 48
	iconRecycleBin = 43
	iconMirror     = 52 // the group holding the mirror; a padlock in KeePassXC
)

// Options configures Mirror.
type Options struct {
	// Group names a group, directly under the database's root group, to hold
	// the mirror. Empty: the mirror goes in the root group itself.
	Group string
	// File returns the decrypted content of an item's attachment. It is only
	// called for attachments that the entry does not hold yet. Nil: none is
	// loaded, as if File returned ErrNoFile.
	File func(itemID string, a vault.Attachment) ([]byte, error)
	// Icons fetches the website icons of hosts. Nil: icons are left as they
	// are. Hosts with no icon get favicon.ErrNoIcon.
	Icons func(hosts []string) map[string]favicon.Result
	// IconRefresh says which icons to fetch again.
	IconRefresh IconRefresh
	// ServerHost is the host whose icon the mirror's group gets (the web
	// vault's), in place of the padlock.
	ServerHost string
	Now        func() time.Time // for tests; default time.Now
}

// ErrNoFile, returned by Options.File, means the attachment's content is
// missing as expected, as in a backup made without attachments: it is counted
// in Report.MissingFiles instead of Report.Failed.
var ErrNoFile = errors.New("the attachment's content is not available")

// errNoKey stands for an attachment whose key did not decrypt: the snapshot
// already lists it as a failure.
var errNoKey = errors.New("no attachment key")

// Action is what Mirror did to an entry.
type Action string

// Actions.
const (
	Created   Action = "created"
	Updated   Action = "updated"
	Moved     Action = "moved"
	Recycled  Action = "recycled"
	Unchanged Action = "unchanged"
	Skipped   Action = "skipped" // the item failed to decrypt: its entry is left as it was
)

// Change is an entry Mirror created, updated, moved or recycled.
type Change struct {
	Action Action
	Title  string
}

// Report sums up what Mirror did.
type Report struct {
	Counts   map[Action]int
	Changes  []Change
	Warnings []string
	Modified bool // the database changed, groups included

	// Failed lists the attachments that could not be loaded. Their entry
	// keeps the copy it held, if any.
	Failed []vault.Failure
	// MissingFiles counts the attachments Options.File had no content for
	// (ErrNoFile).
	MissingFiles int
	Icons        IconReport
}

// IconReport sums up the website icons Mirror fetched.
type IconReport struct {
	Fetched int     // hosts with an icon
	None    int     // hosts without one
	Failed  []error // hosts that could not be asked: asked again next run

	// Unverified counts the items whose host was not asked for because their
	// URI lacks a valid checksum. Their entries keep the icon they have.
	Unverified int
}

// Mirror makes the database mirror the vault, in the database's root group or
// in opts.Group:
//
//   - one group per folder, nested by "/" as Bitwarden shows them; items
//     without a folder go directly in the mirror's group;
//   - a "Shared vaults" group with one group per organization, holding its
//     shared folders (collections). An item in several shared folders goes in
//     the first by name;
//   - items in the Bitwarden trash, and entries whose item is gone from
//     Bitwarden, go to the KeePass recycle bin. Nothing is ever deleted.
//
// An entry that changed is updated, its previous state kept in its history.
// Entries and groups that bwbackup did not create, and the entries of items
// that failed to decrypt, are left alone. db must be unlocked (protected
// values in clear).
func Mirror(db *kp.Database, snap *vault.Snapshot, opts Options) (*Report, error) {
	if snap.UserID == "" {
		return nil, errors.New("the vault has no user ID")
	}
	if db.Content == nil || db.Content.Root == nil || len(db.Content.Root.Groups) == 0 {
		return nil, errors.New("the database has no root group")
	}
	if db.Content.InnerHeader == nil {
		return nil, errors.New("the database is not KDBX 4")
	}
	m := &mirror{
		db: db, snap: snap, account: snap.UserID, group: opts.Group, file: opts.File,
		icons: opts.Icons, refresh: opts.IconRefresh, serverHost: opts.ServerHost,
		hosts: map[string]string{}, created: map[string]bool{},
		now: time.Now, want: map[kp.UUID]wantGroup{},
		report: &Report{Counts: map[Action]int{}},
	}
	if opts.Now != nil {
		m.now = opts.Now
	}
	m.planGroups()
	if err := m.applyGroups(); err != nil {
		return nil, err
	}
	if err := m.applyEntries(); err != nil {
		return nil, err
	}
	m.applyIcons()
	if err := m.recycleStaleGroups(); err != nil {
		return nil, err
	}
	return m.report, nil
}

type mirror struct {
	db      *kp.Database
	snap    *vault.Snapshot
	account string
	group   string // opts.Group
	file    func(itemID string, a vault.Attachment) ([]byte, error)
	now     func() time.Time
	report  *Report

	icons      func(hosts []string) map[string]favicon.Result
	refresh    IconRefresh
	serverHost string
	hosts      map[string]string // item ID → the host of its icon, for the items mirrored whose URI is verified
	created    map[string]bool   // item ID → its entry was created in this run

	sums  map[int]string // binary ID → SHA-256 of its content; nil until needed
	bySum map[string]int // SHA-256 → binary ID

	groups      []wantGroup // the groups the vault needs, parents first
	want        map[kp.UUID]wantGroup
	root        kp.UUID            // the mirror's group
	folderGroup map[string]kp.UUID // folder ID → group
	orgGroup    map[string]kp.UUID // organization ID → group
	collGroup   map[string]kp.UUID // collection ID → group
	collName    map[string]string  // collection ID → name
}

// wantGroup is a group the vault needs.
type wantGroup struct {
	uuid, parent kp.UUID
	name         string
	marker       string // kind:id, kept in the group's custom data
}

// uuid derives the UUID of the group or entry that stands for a Bitwarden
// object. It depends on the account, so that two accounts mirrored into one
// database never share a UUID, even for the items of an organization they
// both belong to; and it is the same in every file mirroring the account, so
// that KeePass can merge them.
func (m *mirror) uuid(kind, id string) kp.UUID {
	sum := sha256.Sum256([]byte("bwbackup\x00" + m.account + "\x00" + kind + "\x00" + id))
	var u kp.UUID
	copy(u[:], sum[:16])
	u[6] = u[6]&0x0f | 0x80 // RFC 9562 version 8 (custom)
	u[8] = u[8]&0x3f | 0x80 // RFC 9562 variant
	return u
}

func (m *mirror) top() *kp.Group { return &m.db.Content.Root.Groups[0] }

func (m *mirror) addGroup(parent kp.UUID, name, kind, id string) kp.UUID {
	u := m.uuid(kind, id)
	g := wantGroup{uuid: u, parent: parent, name: name, marker: kind + ":" + id}
	m.groups = append(m.groups, g)
	m.want[u] = g
	return u
}

// planGroups lists the groups the vault needs.
func (m *mirror) planGroups() {
	m.root = m.top().UUID // never renamed nor marked: it is the database's
	if m.group != "" {
		m.root = m.addGroup(m.root, m.group, "root", "")
	}
	var folders []named
	for _, f := range m.snap.Folders {
		folders = append(folders, named{f.ID, f.Name})
	}
	m.folderGroup = m.nest(m.root, "folder", folders)

	m.orgGroup, m.collGroup, m.collName = map[string]kp.UUID{}, map[string]kp.UUID{}, map[string]string{}
	if len(m.snap.Organizations) == 0 {
		return
	}
	shared := m.addGroup(m.root, SharedVaultsGroup, "shared", "")
	orgs := slices.Clone(m.snap.Organizations)
	slices.SortFunc(orgs, func(a, b vault.Organization) int { return cmp.Or(cmp.Compare(a.Name, b.Name), cmp.Compare(a.ID, b.ID)) })
	for _, o := range orgs {
		og := m.addGroup(shared, o.Name, "organization", o.ID)
		m.orgGroup[o.ID] = og
		var colls []named
		for _, c := range m.snap.Collections {
			if c.OrganizationID == o.ID {
				colls = append(colls, named{c.ID, c.Name})
				m.collName[c.ID] = c.Name
			}
		}
		for id, g := range m.nest(og, "collection", colls) {
			m.collGroup[id] = g
		}
	}
}

type named struct{ id, name string }

// nest adds a group for each folder or collection under parent, nested as
// Bitwarden nests them (ServiceUtils.nestedTraverse in bitwarden/clients):
// "a/b" goes in "a" if there is an "a", else it is a group named "a/b". It
// returns the group of each ID.
func (m *mirror) nest(parent kp.UUID, kind string, list []named) map[string]kp.UUID {
	slices.SortFunc(list, func(a, b named) int { return cmp.Or(cmp.Compare(a.name, b.name), cmp.Compare(a.id, b.id)) })
	type node struct {
		name     string
		id       string
		uuid     kp.UUID
		children []*node
	}
	var insert func(nodes *[]*node, parts []string, id string, parent kp.UUID) kp.UUID
	leaf := func(nodes *[]*node, name, id string, parent kp.UUID) kp.UUID {
		n := &node{name: name, id: id, uuid: m.addGroup(parent, name, kind, id)}
		*nodes = append(*nodes, n)
		return n.uuid
	}
	insert = func(nodes *[]*node, parts []string, id string, parent kp.UUID) kp.UUID {
		end := len(parts) == 1
		for _, n := range *nodes {
			if n.name != parts[0] {
				continue
			}
			if end { // a second one with the same name
				return leaf(nodes, parts[0], id, parent)
			}
			return insert(&n.children, parts[1:], id, n.uuid)
		}
		if end {
			return leaf(nodes, parts[0], id, parent)
		}
		return insert(nodes, append([]string{parts[0] + "/" + parts[1]}, parts[2:]...), id, parent)
	}
	var tree []*node
	out := map[string]kp.UUID{}
	for _, n := range list {
		parts := strings.Split(n.name, "/")
		if slices.Contains(parts, "") { // "a//b", "/a": not nested
			parts = []string{n.name}
		}
		out[n.id] = insert(&tree, parts, n.id, parent)
	}
	return out
}

// applyGroups creates, moves and renames groups to match the plan.
func (m *mirror) applyGroups() error {
	top := m.top()
	detached := map[kp.UUID]kp.Group{}
	var detach func(g *kp.Group)
	detach = func(g *kp.Group) {
		kept := g.Groups[:0]
		for i := range g.Groups {
			detach(&g.Groups[i])
			c := g.Groups[i]
			if want, ok := m.want[c.UUID]; ok && want.parent != g.UUID {
				detached[c.UUID] = c
				continue
			}
			kept = append(kept, c)
		}
		g.Groups = kept
	}
	detach(top)

	for _, wg := range m.groups {
		if findGroup(top, wg.uuid) == nil {
			parent := findGroup(top, wg.parent)
			if parent == nil {
				return fmt.Errorf("internal error: no parent group for %q", wg.name)
			}
			g, ok := detached[wg.uuid]
			if !ok {
				g = kp.NewGroup()
				g.UUID, g.Name, g.IconID = wg.uuid, wg.name, iconFolder
				if wg.uuid == m.root { // the group named by Options.Group
					g.IconID = iconMirror
				}
			}
			g.Times.LocationChanged = m.stamp(m.now())
			parent.Groups = append(parent.Groups, g)
			m.report.Modified = true
		}
		g := findGroup(top, wg.uuid)
		if g.Name != wg.name {
			g.Name = wg.name
			g.Times.LastModificationTime = m.stamp(m.now())
			m.report.Modified = true
		}
		if setCustom(&g.CustomData, keyGroup, wg.marker) {
			m.report.Modified = true
		}
	}
	return nil
}

// located is where a managed entry is.
type located struct {
	entry *kp.Entry
	group kp.UUID
	inBin bool
}

// pending is an entry to put in a group.
type pending struct {
	uuid    kp.UUID
	entry   *kp.Entry // a new entry; nil to move an existing one
	group   kp.UUID
	recycle bool
}

func (m *mirror) applyEntries() error {
	top := m.top()
	bin := m.binUUID()
	index := map[string]located{} // item ID → its entry
	var walk func(g *kp.Group, inBin bool)
	walk = func(g *kp.Group, inBin bool) {
		inBin = inBin || (!bin.IsZero() && g.UUID == bin)
		for i := range g.Entries {
			e := &g.Entries[i]
			if id := customValue(e.CustomData, keyID); id != "" && e.UUID == m.uuid("item", id) {
				index[id] = located{e, g.UUID, inBin}
			}
		}
		for i := range g.Groups {
			walk(&g.Groups[i], inBin)
		}
	}
	walk(top, false)

	var moves []pending
	seen := map[string]bool{}
	for _, it := range m.snap.Items {
		seen[it.ID] = true
		want, err := fromItem(it)
		if err != nil {
			m.report.Warnings = append(m.report.Warnings, fmt.Sprintf("item %s cannot be mirrored: %v", it.ID, err))
			m.count(Skipped, "")
			continue
		}
		if len(want.leftOut) > 0 {
			m.report.Warnings = append(m.report.Warnings, fmt.Sprintf(
				"%q: left out %q, which KeePass would expand as a placeholder like {REF:...}; the value is in the entry's %s data", it.Name, want.leftOut, keyExtra))
		}
		group, recycle := m.placement(it)
		if host, verified := iconHost(it); verified {
			m.hosts[it.ID] = host
		} else {
			m.report.Icons.Unverified++
		}
		loc, ok := index[it.ID]
		if err := m.loadFiles(it, &want, loc.entry); err != nil {
			return err
		}
		if !ok {
			e := m.newEntry(it, want)
			moves = append(moves, pending{e.UUID, &e, group, recycle})
			m.created[it.ID] = true
			m.count(Created, it.Name)
			continue
		}
		action := Unchanged
		if m.update(loc.entry, it, want) {
			action = Updated
		}
		switch {
		case recycle && !loc.inBin:
			moves = append(moves, pending{loc.entry.UUID, nil, group, true})
			action = Recycled
		case !recycle && (loc.inBin || loc.group != group):
			moves = append(moves, pending{loc.entry.UUID, nil, group, false})
			if action == Unchanged {
				action = Moved
			}
		}
		m.count(action, it.Name)
	}

	failed := map[string]bool{}
	for _, f := range m.snap.Failed {
		if f.Kind == vault.FailedItem {
			failed[f.ID] = true
			m.count(Skipped, "")
		}
	}
	var gone []string
	for id, loc := range index {
		if !seen[id] && !failed[id] && !loc.inBin {
			gone = append(gone, id)
		}
	}
	slices.Sort(gone)
	for _, id := range gone {
		e := index[id].entry
		moves = append(moves, pending{e.UUID, nil, kp.UUID{}, true})
		m.count(Recycled, e.GetTitle())
	}
	return m.place(moves)
}

// place puts new entries in their group and moves existing ones.
func (m *mirror) place(moves []pending) error {
	if len(moves) == 0 {
		return nil
	}
	m.report.Modified = true
	top := m.top()
	moving := map[kp.UUID]kp.Entry{}
	recycle := false
	for _, p := range moves {
		if p.entry == nil {
			moving[p.uuid] = kp.Entry{}
		}
		recycle = recycle || p.recycle
	}
	var detach func(g *kp.Group)
	detach = func(g *kp.Group) {
		kept := g.Entries[:0]
		for _, e := range g.Entries {
			if _, ok := moving[e.UUID]; ok {
				moving[e.UUID] = e
				continue
			}
			kept = append(kept, e)
		}
		g.Entries = kept
		for i := range g.Groups {
			detach(&g.Groups[i])
		}
	}
	detach(top)

	var bin kp.UUID
	if recycle {
		var err error
		if bin, err = m.ensureBin(); err != nil {
			return err
		}
	}
	groups := map[kp.UUID]*kp.Group{}
	var index func(g *kp.Group)
	index = func(g *kp.Group) {
		groups[g.UUID] = g
		for i := range g.Groups {
			index(&g.Groups[i])
		}
	}
	index(top)
	for _, p := range moves {
		e := moving[p.uuid]
		if p.entry != nil {
			e = *p.entry
		}
		e.Times.LocationChanged = m.stamp(m.now())
		target := p.group
		if p.recycle {
			target = bin
		}
		g := groups[target]
		if g == nil {
			return fmt.Errorf("internal error: no group for %q", e.GetTitle())
		}
		g.Entries = append(g.Entries, e)
	}
	return nil
}

// placement returns the group of an item, or recycle for the trash.
func (m *mirror) placement(it vault.Item) (group kp.UUID, recycle bool) {
	if it.Trashed() {
		return kp.UUID{}, true
	}
	if it.OrganizationID != "" {
		first := ""
		for _, id := range it.CollectionIDs {
			if _, ok := m.collGroup[id]; ok && (first == "" || cmp.Or(cmp.Compare(m.collName[id], m.collName[first]), cmp.Compare(id, first)) < 0) {
				first = id
			}
		}
		if first != "" {
			return m.collGroup[first], false
		}
		if g, ok := m.orgGroup[it.OrganizationID]; ok {
			return g, false
		}
		return m.root, false
	}
	if g, ok := m.folderGroup[it.FolderID]; ok {
		return g, false
	}
	return m.root, false
}

func (m *mirror) newEntry(it vault.Item, c content) kp.Entry {
	e := kp.NewEntry()
	e.UUID = m.uuid("item", it.ID)
	m.write(&e, it, c)
	e.Times.CreationTime = m.stamp(cmp.Or(it.CreationDate, m.now()))
	return e
}

// loadFiles gives the attachments in c their content: the copy in the
// database when e, the item's entry if any, recorded it last time; else what
// Options.File returns. An attachment that cannot be loaded is left out of c.
func (m *mirror) loadFiles(it vault.Item, c *content, e *kp.Entry) error {
	if len(c.files) == 0 {
		return nil
	}
	known := map[string]string{} // attachment ID → SHA-256, as last written
	if e != nil {
		var records []fileRecord
		if json.Unmarshal([]byte(customValue(e.CustomData, keyFiles)), &records) == nil {
			for _, r := range records {
				known[r.ID] = r.SHA256
			}
		}
	}
	var kept []file
	var records []fileRecord
	for _, f := range c.files {
		if sum, ok := known[f.id]; ok && m.hasBinary(sum) {
			f.sum = sum
		} else {
			data, err := m.loadFile(it, f.id)
			if err != nil {
				continue
			}
			f.sum, f.data = sha256Hex(data), data
		}
		kept = append(kept, f)
		records = append(records, fileRecord{Name: f.name, ID: f.id, SHA256: f.sum})
	}
	c.files = kept
	if len(records) == 0 {
		return nil
	}
	js, err := marshal(records)
	if err != nil {
		return err
	}
	c.custom = append(c.custom, kp.CustomData{Key: keyFiles, Value: js})
	return nil
}

// loadFile returns the content of an item's attachment, recording why when
// it cannot.
func (m *mirror) loadFile(it vault.Item, id string) ([]byte, error) {
	i := slices.IndexFunc(it.Attachments, func(a vault.Attachment) bool { return a.ID == id })
	if i < 0 {
		return nil, errNoKey
	}
	if m.file == nil {
		m.report.MissingFiles++
		return nil, ErrNoFile
	}
	data, err := m.file(it.ID, it.Attachments[i])
	switch {
	case errors.Is(err, ErrNoFile):
		m.report.MissingFiles++
	case err != nil:
		m.report.Failed = append(m.report.Failed, vault.Failure{Kind: vault.FailedAttachment, ID: it.ID + "/" + id, Reason: err.Error()})
	}
	return data, err
}

// indexBinaries hashes the content of every binary of the database, once.
// KDBX 4 binaries hold their content as is: Binary.GetContentBytes would
// first try to decode it as base64 (for KDBX 3.1), and alter a file whose
// bytes happen to be valid base64.
func (m *mirror) indexBinaries() {
	if m.sums != nil {
		return
	}
	m.sums, m.bySum = map[int]string{}, map[string]int{}
	for _, b := range m.db.Content.InnerHeader.Binaries {
		s := sha256Hex(b.Content)
		m.sums[b.ID], m.bySum[s] = s, b.ID
	}
}

func (m *mirror) hasBinary(sum string) bool {
	m.indexBinaries()
	_, ok := m.bySum[sum]
	return ok
}

// binarySum returns the SHA-256 of a binary's content, by ID.
func (m *mirror) binarySum(id int) string {
	m.indexBinaries()
	return m.sums[id]
}

// binary returns the ID of the binary holding f's content, adding one if
// there is none.
func (m *mirror) binary(f file) int {
	m.indexBinaries()
	if id, ok := m.bySum[f.sum]; ok {
		return id
	}
	b := m.db.AddBinary(f.data)
	if added := m.db.FindBinary(b.ID); added != nil {
		added.MemoryProtection = 1 // as KeePassXC writes every attachment
	}
	m.sums[b.ID], m.bySum[f.sum] = f.sum, b.ID
	return b.ID
}

// update gives e the content c, keeping its previous state in its history,
// and reports whether it changed.
func (m *mirror) update(e *kp.Entry, it vault.Item, c content) bool {
	cur := entryContent(e, m.binarySum).hash()
	stored := customValue(e.CustomData, keyHash)
	if cur == c.hash() {
		if stored != cur { // edited in KeePass, then the same way in Bitwarden
			setCustom(&e.CustomData, keyHash, cur)
			m.report.Modified = true
		}
		return false
	}
	if stored != cur {
		m.report.Warnings = append(m.report.Warnings, fmt.Sprintf(
			"%q was edited in KeePass: it now matches Bitwarden again, and the edit is in the entry's history", e.GetTitle()))
	}
	m.pushHistory(e)
	m.write(e, it, c)
	m.report.Modified = true
	return true
}

// write sets what bwbackup owns in e.
func (m *mirror) write(e *kp.Entry, it vault.Item, c content) {
	e.Values = slices.Clone(c.values)
	e.Tags = c.tags
	e.CustomData = slices.DeleteFunc(e.CustomData, func(d kp.CustomData) bool { return strings.HasPrefix(d.Key, prefix) && d.Key != keyIcon })
	e.CustomData = append(e.CustomData, c.custom...)
	e.CustomData = append(e.CustomData, kp.CustomData{Key: keyHash, Value: c.hash()})
	e.Binaries = nil
	for _, f := range c.files {
		e.Binaries = append(e.Binaries, kp.NewBinaryReference(f.name, m.binary(f)))
	}
	e.Times.LastModificationTime = m.stamp(cmp.Or(it.RevisionDate, m.now()))
}

// pushHistory adds a copy of e to its history, keeping at most as many
// copies as the database allows.
func (m *mirror) pushHistory(e *kp.Entry) {
	h := e.Clone()
	h.UUID, h.Histories = e.UUID, nil
	if len(e.Histories) == 0 {
		e.Histories = []kp.History{{}}
	}
	last := &e.Histories[len(e.Histories)-1]
	last.Entries = append(last.Entries, h)
	if limit := m.db.Content.Meta.HistoryMaxItems; limit >= 0 && int64(len(last.Entries)) > limit {
		last.Entries = slices.Delete(last.Entries, 0, len(last.Entries)-int(limit))
	}
}

// recycleStaleGroups moves to the recycle bin the groups bwbackup made for
// folders, organizations and shared folders that are gone, once empty.
func (m *mirror) recycleStaleGroups() error {
	top := m.top()
	bin := m.binUUID()
	var stale []kp.Group
	var sweep func(g *kp.Group)
	sweep = func(g *kp.Group) {
		kept := g.Groups[:0]
		for i := range g.Groups {
			c := g.Groups[i]
			if !bin.IsZero() && c.UUID == bin {
				kept = append(kept, c)
				continue
			}
			sweep(&g.Groups[i])
			c = g.Groups[i]
			if m.stale(&c) {
				if len(c.Entries) == 0 && len(c.Groups) == 0 {
					stale = append(stale, c)
					continue
				}
				m.report.Warnings = append(m.report.Warnings, fmt.Sprintf(
					"group %q is no longer mirrored but holds entries added in KeePass: left in place", c.Name))
			}
			kept = append(kept, c)
		}
		g.Groups = kept
	}
	sweep(top)
	if len(stale) == 0 {
		return nil
	}
	bin, err := m.ensureBin()
	if err != nil {
		return err
	}
	b := findGroup(top, bin)
	for _, g := range stale {
		g.Times.LocationChanged = m.stamp(m.now())
		b.Groups = append(b.Groups, g)
	}
	m.report.Modified = true
	return nil
}

// stale reports whether g is a group bwbackup made for this account that the
// vault no longer needs.
func (m *mirror) stale(g *kp.Group) bool {
	kind, id, ok := strings.Cut(customValue(g.CustomData, keyGroup), ":")
	_, wanted := m.want[g.UUID]
	return ok && !wanted && g.UUID == m.uuid(kind, id)
}

// binUUID returns the recycle bin group, or a zero UUID if there is none.
func (m *mirror) binUUID() kp.UUID {
	u := m.db.Content.Meta.RecycleBinUUID
	if u.IsZero() || findGroup(m.top(), u) == nil {
		return kp.UUID{}
	}
	return u
}

// ensureBin returns the recycle bin group, creating it if needed.
func (m *mirror) ensureBin() (kp.UUID, error) {
	meta := m.db.Content.Meta
	if !meta.RecycleBinEnabled.Bool {
		return kp.UUID{}, errors.New("the KeePass recycle bin is turned off in this database, and removed items go there; " +
			"turn it on (KeePassXC: Database > Database Settings > General)")
	}
	if u := m.binUUID(); !u.IsZero() {
		return u, nil
	}
	g := kp.NewGroup()
	g.Name, g.IconID = recycleBinGroup, iconRecycleBin
	g.EnableAutoType, g.EnableSearching = w.NewNullableBoolWrapper(false), w.NewNullableBoolWrapper(false)
	top := m.top()
	top.Groups = append(top.Groups, g)
	meta.RecycleBinUUID, meta.RecycleBinChanged = g.UUID, m.stamp(m.now())
	return g.UUID, nil
}

func (m *mirror) count(a Action, title string) {
	m.report.Counts[a]++
	if a != Unchanged && a != Skipped {
		m.report.Changes = append(m.report.Changes, Change{a, title})
	}
}

func (m *mirror) stamp(t time.Time) *w.TimeWrapper {
	return &w.TimeWrapper{Time: t.UTC()}
}

func findGroup(g *kp.Group, u kp.UUID) *kp.Group {
	if g.UUID == u {
		return g
	}
	for i := range g.Groups {
		if f := findGroup(&g.Groups[i], u); f != nil {
			return f
		}
	}
	return nil
}

func customValue(data []kp.CustomData, key string) string {
	for _, d := range data {
		if d.Key == key {
			return d.Value
		}
	}
	return ""
}

// setCustom sets a custom data value and reports whether it changed.
func setCustom(data *[]kp.CustomData, key, value string) bool {
	for i, d := range *data {
		if d.Key == key {
			if d.Value == value {
				return false
			}
			(*data)[i].Value = value
			return true
		}
	}
	*data = append(*data, kp.CustomData{Key: key, Value: value})
	return true
}
