// Tests of KeePass files on disk: saving and reopening, refusing KDBX 3 files
// and key derivations this version cannot compute, and key derivation costs.

package keepass

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/slurdge/bwbackup/pkg/bwarchive"
	kp "github.com/tobischo/gokeepasslib/v3"
)

func TestSaveAndOpen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "v.kdbx")
	db := New("pw", testCost)
	if _, err := Mirror(db, newSample(t).snapshot(t), Options{Now: testNow}); err != nil {
		t.Fatal(err)
	}
	if err := Save(db, path); err != nil {
		t.Fatal(err)
	}
	first, _ := os.ReadFile(path)

	db, err := Open(path, "pw")
	if err != nil {
		t.Fatal(err)
	}
	seed, iv, salt := db.Header.FileHeaders.MasterSeed, db.Header.FileHeaders.EncryptionIV, db.Header.FileHeaders.KdfParameters.Salt
	if err := Save(db, path); err != nil {
		t.Fatal(err)
	}
	if again, _ := os.ReadFile(path); bytes.Equal(again, first) {
		t.Error("the file was not replaced")
	}
	if _, err := os.Stat(path + ".bak"); err == nil {
		t.Error("a .bak copy was made")
	}
	db, err = Open(path, "pw")
	if err != nil {
		t.Fatal(err)
	}
	h := db.Header.FileHeaders
	if bytes.Equal(h.MasterSeed, seed) || bytes.Equal(h.EncryptionIV, iv) || h.KdfParameters.Salt == salt {
		t.Error("a save reused the master seed, nonce or salt")
	}
	if !bytes.Equal(h.KdfParameters.UUID, kp.KdfArgon2) || h.KdfParameters.Memory != 1<<20 || !bytes.Equal(h.CipherID, kp.CipherChaCha20) {
		t.Errorf("KDF %x with %d bytes, cipher %x", h.KdfParameters.UUID, h.KdfParameters.Memory, h.CipherID)
	}
	if entryTitled(t, db, "Visa").GetContent("Number") != "4111111111111111" {
		t.Error("protected value lost")
	}
	if matches, _ := filepath.Glob(path + ".tmp-*"); len(matches) > 0 {
		t.Errorf("temporary files left: %v", matches)
	}

	if _, err := Open(path, "wrong"); err == nil || !strings.Contains(err.Error(), "Wrong password") {
		t.Errorf("wrong password: err = %v", err)
	}
}

func TestOpenRejectsUnsupportedFiles(t *testing.T) {
	dir := t.TempDir()
	argon2id := New("pw", testCost)
	argon2id.Header.FileHeaders.KdfParameters.UUID = kdfArgon2id
	kdbx3 := kp.NewDatabase(kp.WithDatabaseKDBXVersion3())
	kdbx3.Credentials = kp.NewPasswordCredentials("pw")
	for name, tt := range map[string]struct {
		db   *kp.Database
		want string
	}{
		"argon2id": {argon2id, "Argon2id"},
		"kdbx3":    {kdbx3, "KDBX 3"},
	} {
		path := filepath.Join(dir, name)
		f, _ := os.Create(path)
		tt.db.LockProtectedEntries()
		if err := kp.NewEncoder(f).Encode(tt.db); err != nil {
			t.Fatal(err)
		}
		f.Close()
		for _, pw := range []string{"pw", "wrong"} {
			if _, err := Open(path, pw); err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("%s with password %q: err = %v", name, pw, err)
			}
		}
	}
}

func TestCostAndWeakness(t *testing.T) {
	mem, par := 128, 2
	argon := bwarchive.KDF{Type: bwarchive.KDFArgon2id, Iterations: 4, Memory: &mem, Parallelism: &par}
	pbkdf2 := bwarchive.KDF{Type: bwarchive.KDFPBKDF2, Iterations: 600000}
	if c := Cost(argon); c != (Argon2{MemoryMiB: 128, Iterations: 4, Parallelism: 4}) {
		t.Errorf("Cost(argon2id) = %+v", c)
	}
	if c := Cost(pbkdf2); c != DefaultArgon2 {
		t.Errorf("Cost(pbkdf2) = %+v", c)
	}

	db := New("pw", Cost(argon))
	if why, weaker := WeakerThan(db, argon); weaker {
		t.Errorf("a file at the account's cost is weaker: %s", why)
	}
	weak := New("pw", Argon2{MemoryMiB: 64, Iterations: 3, Parallelism: 4})
	if why, weaker := WeakerThan(weak, argon); !weaker || !strings.Contains(why, "64 MiB and 3 iterations") {
		t.Errorf("WeakerThan = %q", why)
	}
	if why, weaker := WeakerThan(weak, pbkdf2); weaker {
		t.Errorf("64 MiB against PBKDF2: %q", why)
	}
	oneIter := New("pw", Argon2{MemoryMiB: 64, Iterations: 1, Parallelism: 4})
	if why, weaker := WeakerThan(oneIter, pbkdf2); !weaker || !strings.Contains(why, "64 MiB and 1 iterations") {
		t.Errorf("one iteration against PBKDF2: %q", why)
	}
	weak.Header.FileHeaders.KdfParameters.UUID = kp.KdfAES4
	if why, weaker := WeakerThan(weak, pbkdf2); !weaker || !strings.Contains(why, "AES-KDF") {
		t.Errorf("WeakerThan = %q", why)
	}
}
