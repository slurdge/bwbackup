// Package bwarchive reads and writes backup archives (.bwbak.zip): zip files
// holding a Bitwarden vault exactly as the server returned it, still
// encrypted, together with what is needed to decrypt it later with the master
// password.
//
// Layout:
//
//	manifest.json                               Manifest (written last)
//	identity.json                               login response, tokens removed
//	sync.json                                   verbatim /api/sync response
//	attachments/<cipherID>/<attachmentID>.bin   encrypted attachment bytes
package bwarchive

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// FormatVersion is the archive format written by this package.
const FormatVersion = 1

// Extension is the file extension of backup archives.
const Extension = ".bwbak.zip"

// Size limits for reading an archive, which may have been tampered with: a
// small zip can expand to more than memory or disk can hold.
const (
	MaxFileSize     = 1 << 30  // any file but the manifest: the vault or one attachment
	maxManifestSize = 16 << 20 // records a few hundred bytes per attachment
)

// Well-known file names inside an archive.
const (
	ManifestFile = "manifest.json"
	IdentityFile = "identity.json"
	SyncFile     = "sync.json"
)

// KDF holds the key-derivation parameters of the account's master key.
// Type follows Bitwarden's numbering: 0 = PBKDF2-SHA256, 1 = Argon2id.
type KDF struct {
	Type        int  `json:"type"`
	Iterations  int  `json:"iterations"`
	Memory      *int `json:"memory,omitempty"`      // Argon2id, MiB
	Parallelism *int `json:"parallelism,omitempty"` // Argon2id
}

// KDF types.
const (
	KDFPBKDF2   = 0
	KDFArgon2id = 1
)

// Salt sources recorded in Manifest.SaltSource.
const (
	SaltFromEmail  = "email"  // normalized email, the historical default
	SaltFromServer = "server" // stated by the server: login response or prelogin
)

// Server identifies the Bitwarden server a backup was taken from.
type Server struct {
	Name        string `json:"name"` // e.g. bitwarden.com, bitwarden.eu, vault.example.com
	IdentityURL string `json:"identityUrl"`
	APIURL      string `json:"apiUrl"`
}

// Counts summarizes the vault content.
type Counts struct {
	Ciphers          int `json:"ciphers"`
	Folders          int `json:"folders"`
	Collections      int `json:"collections"`
	Organizations    int `json:"organizations"`
	Attachments      int `json:"attachments"`
	AttachmentsSaved int `json:"attachmentsSaved"`
}

// File describes one file stored in the archive.
type File struct {
	Path   string `json:"path"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

// Attachment records the outcome of one attachment download. Path is empty
// when the download failed, in which case Error says why.
type Attachment struct {
	CipherID     string `json:"cipherId"`
	AttachmentID string `json:"attachmentId"`
	Path         string `json:"path,omitempty"`
	Error        string `json:"error,omitempty"`
}

// Manifest describes an archive. Files is filled in by Writer.Commit.
type Manifest struct {
	Format      int          `json:"format"`
	CreatedAt   time.Time    `json:"createdAt"`
	Tool        string       `json:"tool"`
	Server      Server       `json:"server"`
	Email       string       `json:"email"`
	UserID      string       `json:"userId"`
	KDF         KDF          `json:"kdf"`
	Salt        string       `json:"salt"`
	SaltSource  string       `json:"saltSource"`
	Counts      Counts       `json:"counts"`
	Attachments []Attachment `json:"attachments,omitempty"`
	Files       []File       `json:"files"`
}

var safeID = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)

// AttachmentPath returns the archive path of an attachment. IDs come from the
// server, so they are checked to keep them from escaping their folder.
func AttachmentPath(cipherID, attachmentID string) (string, error) {
	if !safeID.MatchString(cipherID) || !safeID.MatchString(attachmentID) {
		return "", fmt.Errorf("bwarchive: unsafe attachment id %q/%q", cipherID, attachmentID)
	}
	return "attachments/" + cipherID + "/" + attachmentID + ".bin", nil
}

// FileName returns the conventional archive name,
// <email>@<server>-<YYYYMMDD-HHMMSS> followed by Extension, in UTC.
func FileName(email, server string, t time.Time) string {
	return AccountName(email, server) + "-" + t.UTC().Format("20060102-150405") + Extension
}

// AccountName returns <email>@<server>, the start of the conventional file
// names. Characters that are invalid in Windows file names are replaced by
// '_'.
func AccountName(email, server string) string {
	return sanitize(strings.ToLower(strings.TrimSpace(email))) + "@" + sanitize(server)
}

func sanitize(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 32 || strings.ContainsRune(`<>:"/\|?*`, r) {
			return '_'
		}
		return r
	}, s)
}

// Writer builds an archive in a temporary file next to its final path. Nothing
// appears at the final path until Commit succeeds.
type Writer struct {
	path  string
	tmp   *os.File
	zw    *zip.Writer
	files []File
	seen  map[string]bool
	done  bool
}

// Create starts a new archive that will be written to path. It refuses to
// overwrite an existing file, now and again when Commit moves the archive in
// place.
func Create(path string) (*Writer, error) {
	if _, err := os.Stat(path); err == nil { // fail early; Commit is what guarantees it
		return nil, fmt.Errorf("bwarchive: %s already exists", path)
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return nil, err
	}
	return &Writer{path: path, tmp: tmp, zw: zip.NewWriter(tmp), seen: map[string]bool{}}, nil
}

// AddFile stores data, compressed, under name.
func (w *Writer) AddFile(name string, data []byte) error {
	_, err := w.add(name, zip.Deflate, bytes.NewReader(data))
	return err
}

// AddAttachment stores an encrypted attachment read from r, uncompressed
// (encrypted bytes do not compress), and returns its archive entry.
func (w *Writer) AddAttachment(cipherID, attachmentID string, r io.Reader) (File, error) {
	name, err := AttachmentPath(cipherID, attachmentID)
	if err != nil {
		return File{}, err
	}
	return w.add(name, zip.Store, r)
}

func (w *Writer) add(name string, method uint16, r io.Reader) (File, error) {
	if w.done {
		return File{}, errors.New("bwarchive: writer already closed")
	}
	if name == ManifestFile || w.seen[name] {
		return File{}, fmt.Errorf("bwarchive: duplicate entry %s", name)
	}
	fw, err := w.zw.CreateHeader(&zip.FileHeader{Name: name, Method: method, Modified: time.Now()})
	if err != nil {
		return File{}, err
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(fw, h), r)
	if err != nil {
		return File{}, err
	}
	f := File{Path: name, Size: n, SHA256: hex.EncodeToString(h.Sum(nil))}
	w.seen[name] = true
	w.files = append(w.files, f)
	return f, nil
}

// Commit writes the manifest, flushes the archive to disk and moves it to its
// final path. m.Format and m.Files are set by Commit.
func (w *Writer) Commit(m *Manifest) error {
	if w.done {
		return errors.New("bwarchive: writer already closed")
	}
	m.Format = FormatVersion
	m.Files = append([]File(nil), w.files...)
	data, err := json.MarshalIndent(m, "", "  ")
	if err == nil && len(data) > maxManifestSize { // Open would refuse the archive
		err = fmt.Errorf("bwarchive: manifest of %d bytes is larger than the %d allowed", len(data), maxManifestSize)
	}
	if err != nil {
		w.Abort()
		return err
	}
	fw, err := w.zw.CreateHeader(&zip.FileHeader{Name: ManifestFile, Method: zip.Deflate, Modified: time.Now()})
	if err == nil {
		_, err = fw.Write(data)
	}
	if err == nil {
		err = w.zw.Close()
	}
	if err == nil {
		err = w.tmp.Sync()
	}
	if cerr := w.tmp.Close(); err == nil {
		err = cerr
	}
	w.done = true
	if err == nil {
		err = renameNoReplace(w.tmp.Name(), w.path)
		if errors.Is(err, fs.ErrExist) {
			err = fmt.Errorf("bwarchive: %s already exists", w.path)
		}
	}
	if err != nil {
		os.Remove(w.tmp.Name())
	}
	return err
}

// Abort discards the archive. It is safe to call after Commit.
func (w *Writer) Abort() {
	if w.done {
		return
	}
	w.done = true
	w.zw.Close()
	w.tmp.Close()
	os.Remove(w.tmp.Name())
}

// Archive is an opened backup archive.
type Archive struct {
	Manifest Manifest
	zr       *zip.ReadCloser
	byPath   map[string]File
}

// Open opens an archive and reads its manifest.
func Open(path string) (*Archive, error) {
	zr, err := zip.OpenReader(path)
	if err != nil {
		return nil, err
	}
	a := &Archive{zr: zr, byPath: map[string]File{}}
	data, err := a.readRaw(ManifestFile, maxManifestSize)
	if err == nil {
		err = json.Unmarshal(data, &a.Manifest)
	}
	if err == nil && a.Manifest.Format != FormatVersion {
		err = fmt.Errorf("unsupported archive format %d (this version reads %d)", a.Manifest.Format, FormatVersion)
	}
	if err != nil {
		zr.Close()
		return nil, fmt.Errorf("bwarchive: %s: %w", path, err)
	}
	for _, f := range a.Manifest.Files {
		if f.Size < 0 || f.Size > MaxFileSize {
			zr.Close()
			return nil, fmt.Errorf("bwarchive: %s: %s declares %d bytes, more than the %d allowed", path, f.Path, f.Size, MaxFileSize)
		}
		a.byPath[f.Path] = f
	}
	return a, nil
}

// Close releases the archive.
func (a *Archive) Close() error { return a.zr.Close() }

// ReadFile returns the content of a file listed in the manifest, after
// checking its size and SHA-256.
func (a *Archive) ReadFile(name string) ([]byte, error) {
	f, ok := a.byPath[name]
	if !ok {
		return nil, fmt.Errorf("bwarchive: %s is not in the manifest", name)
	}
	data, err := a.readRaw(name, f.Size)
	if err != nil {
		return nil, err
	}
	if err := check(f, int64(len(data)), sha256.Sum256(data)); err != nil {
		return nil, err
	}
	return data, nil
}

// HasFile reports whether name is listed in the manifest.
func (a *Archive) HasFile(name string) bool {
	_, ok := a.byPath[name]
	return ok
}

// ReadAttachment returns an attachment's encrypted bytes, checked against the
// manifest.
func (a *Archive) ReadAttachment(cipherID, attachmentID string) ([]byte, error) {
	name, err := AttachmentPath(cipherID, attachmentID)
	if err != nil {
		return nil, err
	}
	return a.ReadFile(name)
}

// Verify checks every file listed in the manifest against its size and
// SHA-256, and that no listed file is missing.
func (a *Archive) Verify() error {
	for _, f := range a.Manifest.Files {
		zf, err := a.zr.Open(f.Path)
		if err != nil {
			return fmt.Errorf("bwarchive: %s: %w", f.Path, err)
		}
		h := sha256.New()
		n, err := io.Copy(h, io.LimitReader(zf, f.Size+1)) // more is a mismatch already
		zf.Close()
		if err != nil {
			return fmt.Errorf("bwarchive: %s: %w", f.Path, err)
		}
		var sum [sha256.Size]byte
		copy(sum[:], h.Sum(nil))
		if err := check(f, n, sum); err != nil {
			return err
		}
	}
	return nil
}

// readRaw returns the content of name, failing if it holds more than limit
// bytes.
func (a *Archive) readRaw(name string, limit int64) ([]byte, error) {
	f, err := a.zr.Open(name)
	if err != nil {
		return nil, fmt.Errorf("bwarchive: %s: %w", name, err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err == nil && int64(len(data)) > limit {
		err = fmt.Errorf("bwarchive: %s holds more than %d bytes", name, limit)
	}
	return data, err
}

func check(f File, size int64, sum [sha256.Size]byte) error {
	if size != f.Size || hex.EncodeToString(sum[:]) != f.SHA256 {
		return fmt.Errorf("bwarchive: %s is corrupted (size or SHA-256 mismatch)", f.Path)
	}
	return nil
}
