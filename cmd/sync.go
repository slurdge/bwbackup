package cmd

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"

	"github.com/slurdge/bwbackup/config"
	"github.com/slurdge/bwbackup/pkg/bwarchive"
	"github.com/slurdge/bwbackup/pkg/bwclient"
	"github.com/slurdge/bwbackup/pkg/bwcrypto"
	"github.com/slurdge/bwbackup/pkg/favicon"
	"github.com/slurdge/bwbackup/pkg/keepass"
	"github.com/slurdge/bwbackup/pkg/vault"
	"github.com/slurdge/bwbackup/version"
	"github.com/spf13/cobra"
	kp "github.com/tobischo/gokeepasslib/v3"
)

var syncCmd = &cobra.Command{
	Use:   "sync",
	Short: "Mirror the vault into a KeePass (KDBX 4) file",
	Long: `Decrypt the vault and mirror it into a KeePass file, created if needed.

The vault comes from the server, logging in as backup does (nothing is
written but the KeePass file), or from a backup archive with --from (the
login settings are then ignored). Either way, the master password is asked
for in the terminal.

The KeePass file is --to, by default the archive's name with .kdbx instead of
` + bwarchive.Extension + `, or <email>@<server>.kdbx in the current directory for the server.

The mirror goes at the top level of the file (named "Bitwarden" in a new
file), or in the group named by --group, to keep it apart from other entries
(another account's mirror, for example):
  - one group per folder, nested as Bitwarden shows them; items without a
    folder go directly at the top (or in the group);
  - "Shared vaults", with a group per organization holding its shared
    folders (an item in several shared folders goes in the first by name);
  - items in the Bitwarden trash, and entries whose item is gone from
    Bitwarden, go to the KeePass recycle bin. Nothing is ever deleted.
Each changed entry keeps its previous version in its history. Edits made in
KeePass to mirrored entries are overwritten (and kept in the history);
entries and groups added in KeePass are left alone. Favorite and archived
items are tagged "Favorite" and "Archived". Attachments become the entry's
attachments; each is downloaded (or read from the archive) only once, when
the entry does not hold it yet.

KeePass replaces placeholders such as {REF:P@T:Bank} (the password of the
entry "Bank") when a field is copied, opened or filled in. In an item someone
else can edit, that could send them your other passwords. So a value holding
one is left out of its field, with a warning, and kept in the entry's
bwbackup.extra data (custom or plugin data). Names and notes are not checked.

With --download-icons-from, login entries get the website icon Bitwarden
shows for their first URI, and the mirror's group the server's own icon, from
the icons service named: us (icons.bitwarden.net), eu (icons.bitwarden.eu),
or the https URL of a self-hosted server (<server>/icons). Like Bitwarden's
"Show website icons", this tells that service the host name of every website
in the vault, so no icon is fetched without it; the server named in an
archive is never used for this. Each host is asked once: an icon in the file
is kept, and so is the answer that a site has none (--fetch-missing asks
those again, --refetch-all every host). An icon chosen in KeePass is left
alone. No icon is asked for a URI that does not match its checksum, which
your Bitwarden app encrypts and stores with it: the server could have put a
password in its place.

The KeePass password is asked for; press Enter to use the master password.
A new file is encrypted with ChaCha20 and Argon2d, at least as costly to
attack as the account's own key derivation. Reusing the master password on an
existing file whose settings are weaker prints a warning. Existing files must
be KDBX 4, with Argon2d or AES-KDF. The file is replaced in place: copy it
first to keep the previous version.

Exit code 2 means the file was written but some items or attachments could
not be decrypted or downloaded: their entries were left as they were. It also
means that a URI was left out of its entry, because it did not match its
checksum.`,
	Args: cobra.NoArgs,
	RunE: runSync,
}

func init() {
	f := syncCmd.Flags()
	f.String("from", "", "read the vault from this "+bwarchive.Extension+" archive instead of the server")
	f.String("to", "", "the KeePass file to create or update (default: the archive's name with .kdbx, or <email>@<server>.kdbx)")
	f.String("server", "us", "us, eu, or the URL of a self-hosted server")
	f.String("client-id", "", "personal API key client_id (user.…); the secret is asked for, or read from BWBACKUP_CLIENT_SECRET")
	f.String("email", "", "log in with this email and the master password, ignoring --client-id")
	f.String("group", "", "put the mirror in this group instead of at the top level of the file")
	f.Bool("dry-run", false, "show what would change, without writing anything")
	f.String("download-icons-from", "", "fetch website icons from this icons service: us, eu, or the https URL of a self-hosted server (default: none)")
	f.Bool("fetch-missing", false, "also ask again for the websites that had no icon (needs --download-icons-from)")
	f.Bool("refetch-all", false, "fetch every website icon again (slow: one request per website; needs --download-icons-from)")
	syncCmd.MarkFlagsMutuallyExclusive("fetch-missing", "refetch-all")
	rootCmd.AddCommand(syncCmd)
}

func runSync(cmd *cobra.Command, _ []string) error {
	// Checked before any password is asked for.
	opts := syncOptions{Group: config.String("group"), DryRun: config.Bool("dry-run")}
	switch {
	case config.Bool("refetch-all"):
		opts.IconRefresh = keepass.IconsAll
	case config.Bool("fetch-missing"):
		opts.IconRefresh = keepass.IconsMissing
	}
	if from := config.String("download-icons-from"); from != "" {
		iconsURL, err := iconsService(from)
		if err != nil {
			return err
		}
		opts.Icons = iconFetcher(cmd.Context(), iconsURL, opts.DryRun)
	} else if opts.IconRefresh != keepass.IconsNew {
		return errors.New("--fetch-missing and --refetch-all need --download-icons-from")
	}
	if opts.IconRefresh == keepass.IconsAll {
		slog.Warn("--refetch-all fetches the icon of every website in the vault again: this is slow")
	}

	src, err := loadVault(cmd.Context())
	if err != nil {
		return err
	}
	defer src.close()
	to := cmp.Or(config.String("to"), src.kdbx)
	return mirrorInto(to, src, opts, keepassPassword, cmd.OutOrStdout())
}

// iconsService returns the icons URL named by --download-icons-from: us, eu,
// or a server as --server takes it, which must be reached over https.
func iconsService(from string) (string, error) {
	s, err := bwclient.ParseServer(from)
	if err != nil || !strings.HasPrefix(s.IconsURL, "https://") {
		return "", fmt.Errorf("invalid --download-icons-from %q: want us, eu or an https URL", from)
	}
	return s.IconsURL, nil
}

// iconFetcher fetches website icons from the icons service at baseURL. In a
// dry run, it fetches none and gives every host a stand-in.
func iconFetcher(ctx context.Context, baseURL string, dryRun bool) func(hosts []string) map[string]favicon.Result {
	if dryRun {
		return func(hosts []string) map[string]favicon.Result {
			out := map[string]favicon.Result{}
			for _, h := range hosts {
				out[h] = favicon.Result{PNG: []byte(h)}
			}
			return out
		}
	}
	f := favicon.Fetcher{BaseURL: baseURL, UserAgent: "bwbackup/" + version.Version}
	return func(hosts []string) map[string]favicon.Result {
		slog.Info(fmt.Sprintf("fetching %d website icon(s) from %s", len(hosts), f.BaseURL))
		return f.FetchAll(ctx, hosts)
	}
}

// source is a decrypted vault and what decrypted it.
type source struct {
	snap   *vault.Snapshot
	kdf    bwarchive.KDF // the account's key derivation
	master string        // the master password
	kdbx   string        // the KeePass file when --to is not given
	server bwclient.Server
	file   func(itemID string, a vault.Attachment) ([]byte, error)
	close  func() error
}

// loadVault decrypts the vault from the archive given by --from, else from
// the server.
func loadVault(ctx context.Context) (*source, error) {
	if path := config.String("from"); path != "" {
		return archiveSource(path, func(email string) (string, error) {
			return promptSecret("Master password of "+printable(email), masterPasswordHint)
		})
	}
	return serverSource(ctx)
}

// serverSource logs in to the server and decrypts the vault it serves.
// Attachments are downloaded when asked for.
func serverSource(ctx context.Context) (*source, error) {
	server, err := bwclient.ParseServer(config.String("server"))
	if err != nil {
		return nil, err
	}
	client := bwclient.New(server, loadDevice(), bwclient.WithUserAgent("bwbackup/"+version.Version))
	session, pw, err := login(ctx, client)
	if err != nil {
		return nil, err
	}
	if pw == "" { // logged in with the API key
		if pw, err = promptSecret("Master password", masterPasswordHint); err != nil {
			return nil, err
		}
	}
	v, err := client.FetchVault(ctx, session)
	if err != nil {
		return nil, err
	}
	snap, err := bwcrypto.Unlock(v.SyncJSON, v.KDF, v.Salt, pw)
	if err != nil {
		return nil, err
	}
	info := map[string]bwclient.AttachmentInfo{} // the download URLs of the sync response, as fallback
	for _, a := range v.Summary.Attachments() {
		info[a.CipherID+"/"+a.ID] = a
	}
	file := func(itemID string, att vault.Attachment) ([]byte, error) {
		a, ok := info[itemID+"/"+att.ID]
		if !ok {
			a = bwclient.AttachmentInfo{CipherID: itemID, ID: att.ID}
		}
		slog.Debug("downloading attachment", "item", itemID, "attachment", att.ID)
		f, err := client.DownloadAttachment(ctx, session, a)
		if err != nil {
			return nil, err
		}
		defer func() {
			f.Close()
			os.Remove(f.Name())
		}()
		enc, err := io.ReadAll(f)
		if err != nil {
			return nil, err
		}
		return openAttachment(enc, att)
	}
	if config.Bool("dry-run") { // nothing is written: the content of what would be added does not matter
		file = func(_ string, att vault.Attachment) ([]byte, error) { return []byte(att.ID), nil }
	}
	return &source{
		snap: snap, kdf: v.KDF, master: pw, server: server,
		kdbx: bwarchive.AccountName(v.Summary.Profile.Email, server.Name) + ".kdbx",
		file: file, close: func() error { return nil },
	}, nil
}

// archiveSource decrypts the vault in an archive. password returns the master
// password of the archive's account. The archive stays open, to read the
// attachments, until the source is closed.
func archiveSource(path string, password func(email string) (string, error)) (_ *source, err error) {
	a, err := bwarchive.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			a.Close()
		}
	}()
	if err := a.Verify(); err != nil {
		return nil, err
	}
	pw, err := password(a.Manifest.Email)
	if err != nil {
		return nil, err
	}
	snap, err := bwcrypto.UnlockArchive(a, pw)
	if err != nil {
		return nil, err
	}
	records := map[string]bwarchive.Attachment{}
	for _, r := range a.Manifest.Attachments {
		records[r.CipherID+"/"+r.AttachmentID] = r
	}
	file := func(itemID string, att vault.Attachment) ([]byte, error) {
		rec, ok := records[itemID+"/"+att.ID]
		switch {
		case !ok:
			return nil, errors.New("not in the archive")
		case rec.Error == "skipped": // backup --no-attachments
			return nil, keepass.ErrNoFile
		case rec.Path == "":
			return nil, fmt.Errorf("not in the archive (%s)", rec.Error)
		}
		return decryptAttachment(a, rec, att)
	}
	return &source{
		snap: snap, kdf: a.Manifest.KDF, master: pw, kdbx: besideArchive(path),
		server: bwclient.ServerOf(a.Manifest.Server), file: file, close: a.Close,
	}, nil
}

// besideArchive returns the archive's path with .kdbx in place of its
// extension.
func besideArchive(path string) string {
	base, ok := strings.CutSuffix(path, bwarchive.Extension)
	if !ok {
		base = strings.TrimSuffix(path, filepath.Ext(path))
	}
	return base + ".kdbx"
}

// keepassPassword asks for the KeePass file's password, twice for a new
// file. "" means the master password.
func keepassPassword(newFile bool) (string, error) {
	pw, err := readSecret("KeePass password (Enter to use the master password)", masterPasswordHint)
	if err != nil || pw == "" || !newFile {
		return pw, err
	}
	again, err := readSecret("Repeat the KeePass password", masterPasswordHint)
	if err != nil {
		return "", err
	}
	if again != pw {
		return "", errors.New("the two KeePass passwords differ")
	}
	return pw, nil
}

type syncOptions struct {
	Group  string
	DryRun bool
	// Icons fetches website icons; nil: none are.
	Icons       func(hosts []string) map[string]favicon.Result
	IconRefresh keepass.IconRefresh
}

// mirrorInto mirrors src into the KeePass file at path and writes a report to
// w. password returns the file's password, "" for the master password.
func mirrorInto(path string, src *source, opts syncOptions, password func(newFile bool) (string, error), w io.Writer) error {
	_, err := os.Stat(path)
	exists := err == nil
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	var db *kp.Database
	switch {
	case exists:
		pw, err := password(false)
		if err != nil {
			return err
		}
		if pw == "" {
			pw = src.master
		}
		if db, err = keepass.Open(path, pw); err != nil {
			return err
		}
		// Typing the master password reuses it as much as pressing Enter.
		if why, weaker := keepass.WeakerThan(db, src.kdf); pw == src.master && weaker {
			slog.Warn("the KeePass file makes the master password easier to guess than Bitwarden does: " + why +
				". Use another KeePass password, or raise its key derivation settings (KeePassXC: Database > Database Settings > Security)")
		}
	case opts.DryRun:
		db = keepass.New("", keepass.DefaultArgon2) // never written
	default:
		pw, err := password(true)
		if err != nil {
			return err
		}
		if pw == "" {
			pw = src.master
		}
		db = keepass.New(pw, keepass.Cost(src.kdf))
	}

	report, err := keepass.Mirror(db, src.snap, keepass.Options{
		Group: opts.Group, File: src.file,
		Icons: opts.Icons, IconRefresh: opts.IconRefresh, ServerHost: src.server.WebVaultHost,
	})
	if err != nil {
		return err
	}
	for _, msg := range report.Warnings {
		slog.Warn(msg)
	}
	failed := len(src.snap.Failed) + len(report.Failed)
	for _, f := range src.snap.Failed {
		slog.Warn("could not decrypt or verify "+f.Kind, "id", f.ID, "reason", f.Reason)
	}
	for _, f := range report.Failed {
		slog.Warn("could not mirror attachment; its entry keeps the copy it had, if any", "id", f.ID, "reason", f.Reason)
	}
	if n := len(report.Icons.Failed); n > 0 {
		slog.Warn(fmt.Sprintf("%d website icon(s) could not be fetched; they will be asked for again next run", n), "first", report.Icons.Failed[0])
	}
	if n := report.Icons.Unverified; n > 0 && opts.Icons != nil {
		slog.Warn(fmt.Sprintf("no icon was asked for %d item(s): their URI does not match its checksum, or has none (older items). Saving the item in Bitwarden adds it", n))
	}
	if report.MissingFiles > 0 {
		slog.Info(fmt.Sprintf("%d attachment(s) are not in the archive (backed up with --no-attachments); their entries keep the copy they had, if any", report.MissingFiles))
	}

	switch {
	case opts.DryRun:
		fmt.Fprintf(w, "Dry run, nothing written: %s\n", path)
		for _, c := range report.Changes {
			fmt.Fprintf(w, "  %-10s%s\n", c.Action, printable(c.Title))
		}
	case report.Modified:
		if err := keepass.Save(db, path); err != nil {
			return err
		}
		fmt.Fprintf(w, "KeePass file written: %s\n", path)
	default:
		fmt.Fprintf(w, "KeePass file already up to date: %s\n", path)
	}
	n := report.Counts
	fmt.Fprintf(w, "  %d created, %d updated, %d moved, %d recycled, %d unchanged",
		n[keepass.Created], n[keepass.Updated], n[keepass.Moved], n[keepass.Recycled], n[keepass.Unchanged])
	if n[keepass.Skipped] > 0 {
		fmt.Fprintf(w, ", %d skipped", n[keepass.Skipped])
	}
	fmt.Fprintln(w)
	switch ic := report.Icons; {
	case opts.DryRun && ic.Fetched > 0:
		fmt.Fprintf(w, "  %d website icon(s) to fetch\n", ic.Fetched)
	case ic.Fetched+ic.None > 0:
		fmt.Fprintf(w, "  %d website icon(s) fetched, %d website(s) without one\n", ic.Fetched, ic.None)
	}
	if failed > 0 {
		return &exitError{code: exitPartial, err: fmt.Errorf("%d item(s), folder(s), shared folder(s), shared vault(s), URI(s) or attachment(s) could not be mirrored; see the warnings above", failed)}
	}
	return nil
}
