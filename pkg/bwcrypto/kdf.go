package bwcrypto

import (
	"crypto/hkdf"
	"crypto/pbkdf2"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"github.com/slurdge/bwbackup/pkg/bwarchive"
	"golang.org/x/crypto/argon2"
)

// ErrWrongPassword means the master password does not unlock the account.
var ErrWrongPassword = errors.New("the master password does not decrypt the account key (wrong, or changed after this backup)")

// KDF limits: the minimums of Bitwarden's SDK, the maximums of its server.
// They also keep a tampered archive from asking for terabytes of memory.
const (
	pbkdf2MinIterations = 5000
	pbkdf2MaxIterations = 2_000_000
	argon2MinIterations = 2
	argon2MaxIterations = 10
	argon2MinMemoryMiB  = 16
	argon2MaxMemoryMiB  = 1024
	argon2MaxThreads    = 16
)

// MasterKey derives the 32-byte master key from the master password. The
// salt (the account's email, or the salt the server states) is trimmed and
// lowercased first, as Bitwarden does.
func MasterKey(password, salt string, kdf bwarchive.KDF) ([]byte, error) {
	s := []byte(strings.ToLower(strings.TrimSpace(salt)))
	switch kdf.Type {
	case bwarchive.KDFPBKDF2:
		if kdf.Iterations < pbkdf2MinIterations || kdf.Iterations > pbkdf2MaxIterations {
			return nil, fmt.Errorf("PBKDF2 iterations %d out of range", kdf.Iterations)
		}
		return pbkdf2.Key(sha256.New, password, s, kdf.Iterations, keySize)
	case bwarchive.KDFArgon2id:
		if kdf.Memory == nil || kdf.Parallelism == nil {
			return nil, errors.New("Argon2id settings lack memory or parallelism")
		}
		mem, threads := *kdf.Memory, *kdf.Parallelism
		if kdf.Iterations < argon2MinIterations || kdf.Iterations > argon2MaxIterations ||
			mem < argon2MinMemoryMiB || mem > argon2MaxMemoryMiB || threads < 1 || threads > argon2MaxThreads {
			return nil, fmt.Errorf("Argon2id settings out of range (iterations %d, memory %d MiB, parallelism %d)", kdf.Iterations, mem, threads)
		}
		saltHash := sha256.Sum256(s)
		return argon2.IDKey([]byte(password), saltHash[:], uint32(kdf.Iterations), uint32(mem)*1024, uint8(threads), keySize), nil
	default:
		return nil, fmt.Errorf("unknown KDF type %d", kdf.Type)
	}
}

// MasterPasswordHash returns the hash of the master password that is sent to
// the server when logging in with it.
func MasterPasswordHash(masterKey []byte, password string) (string, error) {
	h, err := pbkdf2.Key(sha256.New, string(masterKey), []byte(password), 1, keySize)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(h), nil
}

// StretchMasterKey expands the master key into a symmetric key with
// HKDF-Expand (info "enc" and "mac").
func StretchMasterKey(masterKey []byte) (SymmetricKey, error) {
	enc, err := hkdf.Expand(sha256.New, masterKey, "enc", keySize)
	if err != nil {
		return SymmetricKey{}, err
	}
	mac, err := hkdf.Expand(sha256.New, masterKey, "mac", keySize)
	if err != nil {
		return SymmetricKey{}, err
	}
	return SymmetricKey{enc: enc, mac: mac}, nil
}

// DecryptUserKey unwraps the account's user key with the master key. A
// legacy type-0 user key is decrypted with the master key itself, a type-2
// one with the stretched master key. A failure means a wrong password:
// ErrWrongPassword.
func DecryptUserKey(s string, masterKey []byte) (SymmetricKey, error) {
	e, err := ParseEncString(s)
	if err != nil {
		return SymmetricKey{}, fmt.Errorf("user key: %w", err)
	}
	var plain []byte
	switch e.Type {
	case AesCbc256_B64:
		// No MAC: a wrong password shows as bad padding or a wrong length.
		if plain, err = decryptAESCBC(masterKey, e.IV, e.Data); err != nil || len(plain) != 2*keySize {
			return SymmetricKey{}, ErrWrongPassword
		}
	case AesCbc256_HmacSha256_B64:
		stretched, err := StretchMasterKey(masterKey)
		if err != nil {
			return SymmetricKey{}, err
		}
		if plain, err = e.Decrypt(stretched); errors.Is(err, ErrMACMismatch) {
			return SymmetricKey{}, ErrWrongPassword
		} else if err != nil {
			return SymmetricKey{}, fmt.Errorf("user key: %w", err)
		}
	default:
		return SymmetricKey{}, fmt.Errorf("user key: %w %d (this account uses a newer encryption format)", ErrUnsupportedEncType, e.Type)
	}
	k, err := NewSymmetricKey(plain)
	if err != nil {
		return SymmetricKey{}, fmt.Errorf("user key: %w (this account uses a newer encryption format)", err)
	}
	return k, nil
}
