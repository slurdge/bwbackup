package keepass

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/slurdge/bwbackup/pkg/bwarchive"
	kp "github.com/tobischo/gokeepasslib/v3"
	w "github.com/tobischo/gokeepasslib/v3/wrappers"
)

// kdfArgon2id is the KDBX ID of Argon2id, which gokeepasslib cannot compute.
var kdfArgon2id = []byte{0x9e, 0x29, 0x8b, 0x19, 0x56, 0xdb, 0x47, 0x73, 0xb2, 0x3d, 0xfc, 0x3e, 0xc6, 0xf0, 0xa1, 0xe6}

// Argon2 is the cost of an Argon2 key derivation.
type Argon2 struct {
	MemoryMiB, Iterations, Parallelism int
}

// DefaultArgon2 is the key derivation of new files, unless the account's
// costs more.
var DefaultArgon2 = Argon2{MemoryMiB: 64, Iterations: 3, Parallelism: 4}

// Cost returns the key derivation for a new file: DefaultArgon2, raised to
// the account's Argon2 settings when they cost more, so that reusing the
// master password does not make it cheaper to guess.
func Cost(account bwarchive.KDF) Argon2 {
	c := DefaultArgon2
	if account.Type == bwarchive.KDFArgon2id && account.Memory != nil && account.Parallelism != nil {
		c.MemoryMiB = max(c.MemoryMiB, *account.Memory)
		c.Iterations = max(c.Iterations, account.Iterations)
		c.Parallelism = max(c.Parallelism, *account.Parallelism)
	}
	return c
}

// New returns an empty KDBX 4 database encrypted with ChaCha20, its key
// derived with Argon2d, its root group named "Bitwarden". Its protected
// values are in clear until Save.
func New(password string, cost Argon2) *kp.Database {
	db := kp.NewDatabase(kp.WithDatabaseKDBXVersion40())
	db.Credentials = kp.NewPasswordCredentials(password)
	p := db.Header.FileHeaders.KdfParameters
	p.Memory = uint64(cost.MemoryMiB) << 20 // bytes
	p.Iterations = uint64(cost.Iterations)
	p.Parallelism = uint32(cost.Parallelism)
	root := kp.NewGroup()
	root.Name, root.IconID = rootGroup, iconMirror
	db.Content.Root.Groups = []kp.Group{root}
	db.Content.Meta.RecycleBinEnabled = w.NewBoolWrapper(true)
	return db
}

// Open decrypts a KDBX 4 file. Its protected values are in clear until Save.
func Open(path, password string) (*kp.Database, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	db := kp.NewDatabase()
	db.Credentials = kp.NewPasswordCredentials(password)
	err = kp.NewDecoder(f).Decode(db)
	if ferr := checkFormat(db.Header); ferr != nil {
		return nil, fmt.Errorf("%s: %w", path, ferr)
	}
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if err := db.UnlockProtectedEntries(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return db, nil
}

// checkFormat rejects the files this package cannot write correctly. It is
// also called when decoding failed, since gokeepasslib reports an unknown
// key derivation as a wrong password.
func checkFormat(h *kp.DBHeader) error {
	if h == nil || h.Signature == nil {
		return nil // not read far enough: the decoder's error says why
	}
	if !h.IsKdbx4() {
		return errors.New("this is a KDBX 3 file; convert it to KDBX 4 first (KeePassXC: Database > Database Settings > Security > Encryption Settings)")
	}
	if h.FileHeaders == nil || h.FileHeaders.KdfParameters == nil {
		return nil
	}
	switch id := h.FileHeaders.KdfParameters.UUID; {
	case bytes.Equal(id, kp.KdfArgon2), bytes.Equal(id, kp.KdfAES3), bytes.Equal(id, kp.KdfAES4):
		return nil
	case bytes.Equal(id, kdfArgon2id):
		return errors.New("the file's key derivation is Argon2id, which this version cannot compute yet; mirror into another file with --to")
	default:
		return fmt.Errorf("unknown key derivation function %x", id)
	}
}

// WeakerThan returns why guessing a password is cheaper against the file's
// key derivation than against the account's, or "" if it is not.
func WeakerThan(db *kp.Database, account bwarchive.KDF) string {
	p := db.Header.FileHeaders.KdfParameters
	if !bytes.Equal(p.UUID, kp.KdfArgon2) {
		return "the KeePass file derives its key with AES-KDF, which is far cheaper to attack than Argon2"
	}
	// Parallelism is not compared: fewer lanes slow the user down, not an
	// attacker, whose cost is the memory times the passes over it.
	mem, iter := int(p.Memory>>20), int(p.Iterations)
	wantMem, wantIter, whose := DefaultArgon2.MemoryMiB, DefaultArgon2.Iterations, "the minimum of"
	if account.Type == bwarchive.KDFArgon2id && account.Memory != nil {
		wantMem, wantIter, whose = *account.Memory, account.Iterations, "the account's"
	}
	if mem < wantMem || iter < wantIter {
		return fmt.Sprintf("the KeePass file uses Argon2 with %d MiB and %d iterations, less than %s %d MiB and %d iterations",
			mem, iter, whose, wantMem, wantIter)
	}
	return ""
}

// Save encrypts db into path. Every save uses a fresh master seed, nonce,
// key-derivation salt and inner stream key, as KeePass does, so that two
// versions of the file never share a key stream. The previous file, if any,
// is kept as path + ".bak". db is locked afterwards: Open it again to reuse it.
func Save(db *kp.Database, path string) error {
	fh := db.Header.FileHeaders
	fh.MasterSeed = random(len(fh.MasterSeed))
	fh.EncryptionIV = random(len(fh.EncryptionIV))
	rand.Read(fh.KdfParameters.Salt[:])
	ih := db.Content.InnerHeader
	ih.InnerRandomStreamKey = random(len(ih.InnerRandomStreamKey))
	if err := db.LockProtectedEntries(); err != nil {
		return err
	}

	tmp, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name()) // fails harmlessly once renamed
	err = kp.NewEncoder(tmp).Encode(db)
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if _, err := os.Stat(path); err != nil {
		return os.Rename(tmp.Name(), path)
	}
	bak := path + ".bak"
	if err := os.Rename(path, bak); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		if rerr := os.Rename(bak, path); rerr != nil {
			return fmt.Errorf("%w; the previous file is now %s", err, bak)
		}
		return err
	}
	return nil
}

func random(n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	return b
}
