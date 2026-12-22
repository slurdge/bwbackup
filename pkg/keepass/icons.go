package keepass

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/slurdge/bwbackup/pkg/favicon"
	"github.com/slurdge/bwbackup/pkg/vault"
	kp "github.com/tobischo/gokeepasslib/v3"
)

// IconRefresh says which website icons Mirror fetches.
type IconRefresh int

// Icon refresh modes.
const (
	// IconsNew fetches only the icons of hosts never asked for: an icon in
	// the database is kept, and so is the answer that a host has none.
	IconsNew IconRefresh = iota
	// IconsMissing also asks again for the hosts that had no icon.
	IconsMissing
	// IconsAll fetches every icon again.
	IconsAll
)

// iconUUID derives the UUID of an icon from its PNG, so that hosts with the
// same image share one icon, and so that the icons bwbackup added can be told
// from the user's.
func iconUUID(png []byte) kp.UUID {
	sum := sha256.Sum256(append([]byte("bwbackup icon\x00"), png...))
	var u kp.UUID
	copy(u[:], sum[:16])
	u[6] = u[6]&0x0f | 0x80 // RFC 9562 version 8 (custom)
	u[8] = u[8]&0x3f | 0x80 // RFC 9562 variant
	return u
}

// iconHost returns the host whose icon Bitwarden shows for an item, "" for
// none: login items only, from their first URI. verified is false when the URI
// does not match its checksum: the host must then not be sent anywhere, since
// the server may have put another value, such as the password, in its place.
// Bitwarden's clients only check this for items that have their own key.
func iconHost(it vault.Item) (host string, verified bool) {
	var d struct {
		Login struct {
			URIs []struct {
				URI      string `json:"uri"`
				Checksum string `json:"uriChecksum"`
			} `json:"uris"`
		} `json:"login"`
	}
	if it.Type != vault.Login || json.Unmarshal(it.Data, &d) != nil || len(d.Login.URIs) == 0 {
		return "", true
	}
	first := d.Login.URIs[0]
	host = favicon.Host(first.URI)
	return host, host == "" || vault.ValidURIChecksum(first.URI, first.Checksum)
}

// iconTarget is an entry whose icon bwbackup manages.
type iconTarget struct {
	entry   *kp.Entry
	host    string // the icon Bitwarden shows; "" for none
	created bool   // in this run
}

// applyIcons gives the mirrored entries the website icon Bitwarden shows for
// them, and the mirror's group the server's icon. An entry or group keeps an
// icon chosen in KeePass: bwbackup only replaces the standard icon it starts
// with (the key, or the padlock for the group) or an icon it added. Each
// entry records in bwbackup.icon the host it asked for, so that a host is
// asked for once, unless opts.IconRefresh says otherwise. Icons are not part
// of the entry's hash: changing one makes no history.
func (m *mirror) applyIcons() {
	if m.icons == nil {
		return
	}
	meta := m.db.Content.Meta
	present, ours := map[kp.UUID]bool{}, map[kp.UUID]bool{}
	for _, ic := range meta.CustomIcons {
		present[ic.UUID] = true
		if data, err := base64.StdEncoding.DecodeString(ic.Data); err == nil && iconUUID(data) == ic.UUID {
			ours[ic.UUID] = true
		}
	}
	// An icon is bwbackup's to set while it shows the standard icon bwbackup
	// starts with, or an icon bwbackup added. KeePassXC resets the standard
	// icon number to 0 when it saves an entry or group with a custom icon.
	managed := func(std, id int64, custom kp.UUID) bool {
		return custom.IsZero() && id == std || ours[custom]
	}

	var targets []iconTarget
	known := map[string]kp.UUID{} // host → its icon in the database; zero: it has none
	var walk func(g *kp.Group)
	walk = func(g *kp.Group) {
		for i := range g.Entries {
			e := &g.Entries[i]
			id := customValue(e.CustomData, keyID)
			host, ok := m.hosts[id]
			if !ok || e.UUID != m.uuid("item", id) || !managed(0, e.IconID, e.CustomIconUUID) {
				continue
			}
			targets = append(targets, iconTarget{e, host, m.created[id]})
			switch asked := customValue(e.CustomData, keyIcon); {
			case asked == "":
			case !e.CustomIconUUID.IsZero() && present[e.CustomIconUUID]:
				known[asked] = e.CustomIconUUID
			case e.CustomIconUUID.IsZero():
				if _, ok := known[asked]; !ok {
					known[asked] = kp.UUID{}
				}
			}
		}
		for i := range g.Groups {
			walk(&g.Groups[i])
		}
	}
	walk(m.top())

	need := map[string]bool{}
	fetch := func(host string) {
		icon, ok := known[host]
		if m.refresh == IconsAll || !ok || icon.IsZero() && m.refresh == IconsMissing {
			need[host] = true
		}
	}
	for _, t := range targets {
		if t.host != "" {
			fetch(t.host)
		}
	}
	root := findGroup(m.top(), m.root)
	rootWants := m.serverHost != "" && managed(iconMirror, root.IconID, root.CustomIconUUID) &&
		(m.refresh == IconsAll || !present[root.CustomIconUUID])
	if rootWants {
		// shortcut: the group records no answer, so a server without an icon
		// is asked once per run; record it like entries do if that matters.
		fetch(m.serverHost)
	}

	var hosts []string
	for h := range need {
		hosts = append(hosts, h)
	}
	slices.Sort(hosts)
	var results map[string]favicon.Result
	if len(hosts) > 0 {
		results = m.icons(hosts)
	}
	for _, h := range hosts {
		r := results[h]
		switch {
		case r.Err == nil && r.PNG != nil:
			u := iconUUID(r.PNG)
			if !present[u] {
				meta.CustomIcons = append(meta.CustomIcons, kp.CustomIcon{UUID: u, Data: base64.StdEncoding.EncodeToString(r.PNG)})
				present[u], ours[u] = true, true
				m.report.Modified = true
			}
			known[h] = u
			m.report.Icons.Fetched++
		case errors.Is(r.Err, favicon.ErrNoIcon):
			known[h] = kp.UUID{}
			m.report.Icons.None++
		default:
			delete(known, h) // could not ask: try again next run
			if r.Err == nil {
				r.Err = fmt.Errorf("%s: no answer", h)
			}
			m.report.Icons.Failed = append(m.report.Icons.Failed, r.Err)
		}
	}

	for _, t := range targets {
		e := t.entry
		icon, ok := known[t.host]
		if t.host == "" {
			icon, ok = kp.UUID{}, true
		}
		if !ok {
			continue
		}
		var recorded bool
		if t.host == "" {
			recorded = deleteCustom(&e.CustomData, keyIcon)
		} else {
			recorded = setCustom(&e.CustomData, keyIcon, t.host)
		}
		m.report.Modified = m.report.Modified || recorded
		if e.CustomIconUUID != icon {
			e.CustomIconUUID = icon
			m.report.Modified = true
			if !t.created { // so that KeePass merges carry the new icon
				e.Times.LastModificationTime = m.stamp(m.now())
			}
		}
	}
	if icon, ok := known[m.serverHost]; rootWants && ok && root.CustomIconUUID != icon {
		root.CustomIconUUID = icon
		root.Times.LastModificationTime = m.stamp(m.now())
		m.report.Modified = true
	}
	m.dropUnusedIcons(ours)
}

// dropUnusedIcons removes the icons bwbackup added that no entry, entry
// history or group uses any more.
func (m *mirror) dropUnusedIcons(ours map[kp.UUID]bool) {
	used := map[kp.UUID]bool{}
	var walk func(g *kp.Group)
	walk = func(g *kp.Group) {
		used[g.CustomIconUUID] = true
		for _, e := range g.Entries {
			used[e.CustomIconUUID] = true
			for _, h := range e.Histories {
				for _, old := range h.Entries {
					used[old.CustomIconUUID] = true
				}
			}
		}
		for i := range g.Groups {
			walk(&g.Groups[i])
		}
	}
	for i := range m.db.Content.Root.Groups {
		walk(&m.db.Content.Root.Groups[i])
	}
	meta := m.db.Content.Meta
	kept := meta.CustomIcons[:0]
	for _, ic := range meta.CustomIcons {
		if ours[ic.UUID] && !used[ic.UUID] {
			m.report.Modified = true
			continue
		}
		kept = append(kept, ic)
	}
	meta.CustomIcons = kept
}

// deleteCustom removes a custom data value and reports whether it was there.
func deleteCustom(data *[]kp.CustomData, key string) bool {
	n := len(*data)
	*data = slices.DeleteFunc(*data, func(d kp.CustomData) bool { return d.Key == key })
	return len(*data) != n
}
