package bwclient

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/slurdge/bwbackup/pkg/bwarchive"
)

// BackupOptions configures Backup.
type BackupOptions struct {
	OutputDir       string           // where the archive is written; default "."
	SkipAttachments bool             // do not download attachments
	Tool            string           // recorded in the manifest, e.g. "bwbackup 0.2.0"
	Now             func() time.Time // for tests; default time.Now
}

// BackupResult describes a written archive.
type BackupResult struct {
	Path               string
	Manifest           bwarchive.Manifest
	FailedAttachments  int
	SkippedAttachments int
}

// Backup fetches the vault and its attachments, still encrypted, and writes
// them to a new archive in opts.OutputDir. A failed attachment download does
// not stop the backup; it is recorded in the manifest and counted in
// FailedAttachments.
func (c *Client) Backup(ctx context.Context, s *Session, opts BackupOptions) (*BackupResult, error) {
	now := time.Now
	if opts.Now != nil {
		now = opts.Now
	}
	started := now()

	v, err := c.FetchVault(ctx, s)
	if err != nil {
		return nil, err
	}
	vault := v.Summary
	attachments := vault.Attachments()
	slog.Info("vault fetched", "items", len(vault.Ciphers), "folders", len(vault.Folders), "attachments", len(attachments))

	m := bwarchive.Manifest{
		CreatedAt: started.UTC().Truncate(time.Second),
		Tool:      opts.Tool,
		Server:    c.server.archiveInfo(),
		Email:     vault.Profile.Email,
		UserID:    vault.Profile.ID,
		KDF:       v.KDF,
		Salt:      v.Salt,
		Counts: bwarchive.Counts{
			Ciphers:       len(vault.Ciphers),
			Folders:       len(vault.Folders),
			Collections:   len(vault.Collections),
			Organizations: len(vault.Profile.Organizations),
			Attachments:   len(attachments),
		},
	}
	m.SaltSource = bwarchive.SaltFromEmail
	if v.SaltFromServer {
		m.SaltSource = bwarchive.SaltFromServer
	}

	dir := opts.OutputDir
	if dir == "" {
		dir = "."
	}
	path := filepath.Join(dir, bwarchive.FileName(vault.Profile.Email, c.server.Name, started))
	w, err := bwarchive.Create(path)
	if err != nil {
		return nil, err
	}
	defer w.Abort() // no-op after a successful Commit

	if len(s.Identity) > 0 {
		if err := w.AddFile(bwarchive.IdentityFile, s.Identity); err != nil {
			return nil, err
		}
	}
	if err := w.AddFile(bwarchive.SyncFile, v.SyncJSON); err != nil {
		return nil, err
	}

	res := &BackupResult{Path: path}
	for i, a := range attachments {
		rec := bwarchive.Attachment{CipherID: a.CipherID, AttachmentID: a.ID}
		switch {
		case opts.SkipAttachments:
			rec.Error = "skipped"
			res.SkippedAttachments++
		default:
			slog.Debug("downloading attachment", "n", i+1, "of", len(attachments), "item", a.CipherID)
			path, err := c.saveAttachment(ctx, s, w, a)
			var storeErr errStore
			switch {
			case ctx.Err() != nil:
				return nil, ctx.Err()
			case errors.As(err, &storeErr):
				return nil, err
			case err != nil:
				rec.Error = shortError(err)
				slog.Warn("attachment not saved", "item", a.CipherID, "attachment", a.ID, "error", rec.Error)
				res.FailedAttachments++
			default:
				rec.Path = path
				m.Counts.AttachmentsSaved++
			}
		}
		m.Attachments = append(m.Attachments, rec)
	}

	if err := w.Commit(&m); err != nil {
		return nil, err
	}
	res.Manifest = m
	return res, nil
}

// Vault is a sync response with what is needed to decrypt it.
type Vault struct {
	SyncJSON       []byte // the whole response, still encrypted
	Summary        *VaultSummary
	KDF            bwarchive.KDF
	Salt           string // the master-key salt
	SaltFromServer bool   // false: the salt is the normalized email
}

// FetchVault fetches the vault, still encrypted, with the key-derivation
// settings and salt that decrypt it. Each comes from the login response when
// it has it, else from the server's prelogin answer; the salt falls back to
// the normalized email only when neither states one.
func (c *Client) FetchVault(ctx context.Context, s *Session) (*Vault, error) {
	syncJSON, err := c.Sync(ctx, s)
	if err != nil {
		return nil, err
	}
	summary, err := ParseVaultSummary(syncJSON)
	if err != nil {
		return nil, err
	}
	kdf, salt := s.KDF, s.Salt
	if kdf == nil || salt == "" {
		preKDF, preSalt, err := c.Prelogin(ctx, summary.Profile.Email)
		if err != nil {
			return nil, err
		}
		if kdf == nil {
			kdf = preKDF
		}
		if salt == "" {
			salt = preSalt
		}
	}
	v := &Vault{SyncJSON: syncJSON, Summary: summary, KDF: *kdf, Salt: salt, SaltFromServer: salt != ""}
	if v.Salt == "" {
		v.Salt = strings.ToLower(strings.TrimSpace(summary.Profile.Email))
	}
	return v, nil
}

// maxRecordedError bounds an error recorded in the manifest: the message may
// come from a remote host, and the manifest has a size limit.
const maxRecordedError = 512

// shortError returns err's message cut to maxRecordedError bytes, on a UTF-8
// boundary.
func shortError(err error) string {
	s := err.Error()
	if len(s) <= maxRecordedError {
		return s
	}
	cut := maxRecordedError
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "…"
}

// errStore marks a failure to write into the archive, which ends the backup,
// as opposed to a failed download, which is only recorded.
type errStore struct{ err error }

func (e errStore) Error() string { return "writing archive: " + e.err.Error() }
func (e errStore) Unwrap() error { return e.err }

// saveAttachment downloads one attachment and stores it in the archive. A
// download error is returned as is; a write error is returned as errStore.
func (c *Client) saveAttachment(ctx context.Context, s *Session, w *bwarchive.Writer, a AttachmentInfo) (string, error) {
	if _, err := bwarchive.AttachmentPath(a.CipherID, a.ID); err != nil {
		return "", err
	}
	f, err := c.DownloadAttachment(ctx, s, a)
	if err != nil {
		return "", err
	}
	defer func() {
		f.Close()
		os.Remove(f.Name())
	}()
	file, err := w.AddAttachment(a.CipherID, a.ID, f)
	if err != nil {
		return "", errStore{err}
	}
	return file.Path, nil
}
