package cmd

import (
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/slurdge/bwbackup/pkg/bwarchive"
	"github.com/slurdge/bwbackup/pkg/bwcrypto"
	"github.com/slurdge/bwbackup/pkg/vault"
	"github.com/spf13/cobra"
)

var verifyCmd = &cobra.Command{
	Use:   "verify FILE" + bwarchive.Extension,
	Short: "Decrypt a backup archive and report what it holds, without showing any secret",
	Long: `Check a backup archive: every file against its checksum, then every item,
folder, shared folder and attachment by decrypting it with the master password
the account had when the backup was taken. Only counts and failures are
shown, never names or content.

The master password is asked for in the terminal; it is never read from
anywhere else.

Exit code 2 means some items or attachments could not be decrypted, hold
values that should be encrypted and are not, have URIs that do not match their
checksum, or are missing from the archive; 1 means the archive could not be read or the
password is wrong.`,
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		return verifyFile(args[0], cmd.OutOrStdout(), func(email string) (string, error) {
			return promptSecret("Master password of "+printable(email), masterPasswordHint)
		})
	},
}

func init() {
	rootCmd.AddCommand(verifyCmd)
}

// verifyFile checks the archive at path and writes a report to w. password
// returns the master password of the archive's account.
func verifyFile(path string, w io.Writer, password func(email string) (string, error)) error {
	a, err := bwarchive.Open(path)
	if err != nil {
		return err
	}
	defer a.Close()
	if err := a.Verify(); err != nil {
		return err
	}
	pw, err := password(a.Manifest.Email)
	if err != nil {
		return err
	}
	snap, err := bwcrypto.UnlockArchive(a, pw)
	if err != nil {
		return err
	}

	m := a.Manifest
	var problems []string
	for _, f := range snap.Failed {
		problems = append(problems, fmt.Sprintf("%s %s: %s", f.Kind, f.ID, f.Reason))
	}
	attOK, attSkipped := verifyAttachments(a, snap, &problems)
	verifyCounts(m, snap, &problems)

	var active, trashed, archived int
	byType := map[vault.ItemType]int{}
	for _, it := range snap.Items {
		byType[it.Type]++
		switch {
		case it.Trashed():
			trashed++
		case it.Archived():
			archived++
		default:
			active++
		}
	}
	types := make([]vault.ItemType, 0, len(byType))
	for t := range byType {
		types = append(types, t)
	}
	slices.Sort(types)
	var kinds []string
	for _, t := range types {
		kinds = append(kinds, fmt.Sprintf("%s %d", t, byType[t]))
	}

	row := func(label, format string, args ...any) {
		fmt.Fprintf(w, "%-15s"+format+"\n", append([]any{label}, args...)...)
	}
	row("Archive", "%s", path)
	row("Backup of", "%s on %s, %s", printable(m.Email), printable(m.Server.Name), m.CreatedAt.UTC().Format("2006-01-02 15:04:05 UTC"))
	row("Checksums", "OK (%d files)", len(m.Files))
	row("Items", "%d decrypted: %d active, %d in trash, %d archived", len(snap.Items), active, trashed, archived)
	if len(kinds) > 0 {
		row("", "%s", strings.Join(kinds, ", "))
	}
	row("Folders", "%d", len(snap.Folders))
	row("Shared vaults", "%d", len(snap.Organizations))
	row("Shared folders", "%d", len(snap.Collections))
	attachments := fmt.Sprintf("%d of %d decrypted", attOK, len(m.Attachments))
	if attSkipped > 0 {
		attachments += fmt.Sprintf(", %d skipped at backup time", attSkipped)
	}
	row("Attachments", "%s", attachments)
	if len(problems) == 0 {
		row("Problems", "none")
		return nil
	}
	row("Problems", "%d", len(problems))
	for _, p := range problems {
		fmt.Fprintln(w, "  "+printable(p))
	}
	return &exitError{code: exitPartial, err: fmt.Errorf("%d problem(s) found; see the list above", len(problems))}
}

// verifyAttachments checks that the manifest records every attachment the
// vault lists exactly once, at its expected path, and decrypts each one stored
// in the archive. It adds a problem for each one that is missing, recorded
// twice or elsewhere, unknown to its item or that does not decrypt.
// Attachments of items that already failed are not reported twice.
func verifyAttachments(a *bwarchive.Archive, snap *vault.Snapshot, problems *[]string) (ok, skipped int) {
	report := func(id, format string, args ...any) {
		*problems = append(*problems, fmt.Sprintf("attachment %s: "+format, append([]any{id}, args...)...))
	}
	keys := map[string]vault.Attachment{}
	var listed []string // in vault order, for a stable report
	for _, it := range snap.Items {
		for _, att := range it.Attachments {
			id := it.ID + "/" + att.ID
			keys[id] = att
			listed = append(listed, id)
		}
	}
	reported := map[string]bool{}
	for _, f := range snap.Failed {
		reported[f.ID] = true
	}
	recorded := map[string]bool{}
	for _, rec := range a.Manifest.Attachments {
		id := rec.CipherID + "/" + rec.AttachmentID
		if recorded[id] {
			report(id, "recorded more than once in the manifest")
			continue
		}
		recorded[id] = true
		switch {
		case rec.Error == "skipped":
			skipped++
			continue
		case rec.Path == "":
			report(id, "not in the archive (%s)", rec.Error)
			continue
		}
		if want, err := bwarchive.AttachmentPath(rec.CipherID, rec.AttachmentID); err != nil || rec.Path != want {
			report(id, "recorded at an unexpected path")
			continue
		}
		if reported[rec.CipherID] || reported[id] {
			continue
		}
		att, found := keys[id]
		if !found {
			report(id, "its item does not list it")
			continue
		}
		_, err := decryptAttachment(a, rec, att)
		if err != nil {
			report(id, "%v", err)
			continue
		}
		ok++
	}
	for _, id := range listed {
		if !recorded[id] {
			report(id, "not recorded in the manifest")
		}
	}
	return ok, skipped
}

// verifyCounts compares the counts the manifest recorded at backup time with
// what the archive holds, decrypted or not.
func verifyCounts(m bwarchive.Manifest, snap *vault.Snapshot, problems *[]string) {
	failed := map[string]int{}
	for _, f := range snap.Failed {
		failed[f.Kind]++
	}
	saved := 0
	for _, r := range m.Attachments {
		if r.Path != "" {
			saved++
		}
	}
	for _, c := range []struct {
		what            string
		recorded, found int
	}{
		{"items", m.Counts.Ciphers, len(snap.Items) + failed[vault.FailedItem]},
		{"folders", m.Counts.Folders, len(snap.Folders) + failed[vault.FailedFolder]},
		{"shared folders", m.Counts.Collections, len(snap.Collections) + failed[vault.FailedCollection]},
		{"shared vaults", m.Counts.Organizations, len(snap.Organizations)},
		{"attachment records", m.Counts.Attachments, len(m.Attachments)},
		{"saved attachments", m.Counts.AttachmentsSaved, saved},
	} {
		if c.recorded != c.found {
			*problems = append(*problems, fmt.Sprintf("manifest: %d %s recorded, %d in the archive", c.recorded, c.what, c.found))
		}
	}
}

// decryptAttachment returns the content of an attachment stored in the
// archive.
func decryptAttachment(a *bwarchive.Archive, rec bwarchive.Attachment, att vault.Attachment) ([]byte, error) {
	enc, err := a.ReadAttachment(rec.CipherID, rec.AttachmentID)
	if err != nil {
		return nil, err
	}
	return openAttachment(enc, att)
}

// openAttachment decrypts an attachment's encrypted content.
func openAttachment(enc []byte, att vault.Attachment) ([]byte, error) {
	k, err := bwcrypto.NewSymmetricKey(att.Key)
	if err != nil {
		return nil, err
	}
	return bwcrypto.DecryptBuffer(enc, k)
}
