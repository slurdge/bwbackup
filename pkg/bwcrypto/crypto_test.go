// Tests of the key derivation and decryption primitives, against the test
// vectors of Bitwarden's SDK (sdkvectors_test.go), and of encrypted string
// parsing.

package bwcrypto

import (
	"bytes"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"testing"

	"github.com/slurdge/bwbackup/pkg/bwarchive"
)

// Expected values below come from Bitwarden's sdk-internal tests
// (crates/bitwarden-crypto: keys/kdf.rs, keys/master_key.rs, keys/utils.rs).

func intp(i int) *int { return &i }

var argon2Test = bwarchive.KDF{Type: bwarchive.KDFArgon2id, Iterations: 4, Memory: intp(32), Parallelism: intp(2)}

// sdkMasterKey is the PBKDF2 master key of test_master_key_derive_pbkdf2.
var sdkMasterKey = []byte{31, 79, 104, 226, 150, 71, 177, 90, 194, 80, 172, 209, 17, 129, 132, 81, 138, 167, 69, 167, 254, 149, 2, 27, 39, 197, 64, 42, 22, 195, 86, 75}

func TestMasterKeySDKVectors(t *testing.T) {
	tests := []struct {
		name string
		kdf  bwarchive.KDF
		want []byte
	}{
		{"pbkdf2", bwarchive.KDF{Type: bwarchive.KDFPBKDF2, Iterations: 10000}, sdkMasterKey},
		{"argon2id", argon2Test, []byte{207, 240, 225, 177, 162, 19, 163, 76, 98, 106, 179, 175, 224, 9, 17, 240, 20, 147, 237, 47, 246, 150, 141, 184, 62, 225, 131, 242, 51, 53, 225, 242}},
	}
	for _, tt := range tests {
		got, err := MasterKey("67t9b5g67$%Dh89n", "test_key", tt.kdf)
		if err != nil || !bytes.Equal(got, tt.want) {
			t.Errorf("%s: MasterKey = %v, %v; want %v", tt.name, got, err, tt.want)
		}
	}
}

func TestMasterPasswordHashSDKVectors(t *testing.T) {
	pbkdf2 := bwarchive.KDF{Type: bwarchive.KDFPBKDF2, Iterations: 100_000}
	// The salt is normalized: all three spellings give the same hash.
	for _, salt := range []string{"test@bitwarden.com", "TEST@bitwarden.com", " test@bitwarden.com"} {
		mk, err := MasterKey("asdfasdf", salt, pbkdf2)
		if err != nil {
			t.Fatal(err)
		}
		if h, err := MasterPasswordHash(mk, "asdfasdf"); err != nil || h != "wmyadRMyBZOH7P/a/ucTCbSghKgdzDpPqUnu/DAVtSw=" {
			t.Errorf("salt %q: hash = %q, %v", salt, h, err)
		}
	}
	mk, err := MasterKey("asdfasdf", "test_salt", argon2Test)
	if err != nil {
		t.Fatal(err)
	}
	if h, _ := MasterPasswordHash(mk, "asdfasdf"); h != "PR6UjYmjmppTYcdyTiNbAhPJuQQOmynKbdEl1oyi/iQ=" {
		t.Errorf("argon2id hash = %q", h)
	}
}

func TestStretchMasterKeySDKVector(t *testing.T) {
	k, err := StretchMasterKey(sdkMasterKey)
	if err != nil {
		t.Fatal(err)
	}
	wantEnc := []byte{111, 31, 178, 45, 238, 152, 37, 114, 143, 215, 124, 83, 135, 173, 195, 23, 142, 134, 120, 249, 61, 132, 163, 182, 113, 197, 189, 204, 188, 21, 237, 96}
	wantMAC := []byte{221, 127, 206, 234, 101, 27, 202, 38, 86, 52, 34, 28, 78, 28, 185, 16, 48, 61, 127, 166, 209, 247, 194, 87, 232, 26, 48, 85, 193, 249, 179, 155}
	if !bytes.Equal(k.enc, wantEnc) || !bytes.Equal(k.mac, wantMAC) {
		t.Errorf("stretched key = %v / %v", k.enc, k.mac)
	}
}

// A legacy (type 0) user key is decrypted with the unstretched master key.
func TestDecryptLegacyUserKeySDKVector(t *testing.T) {
	kdf := bwarchive.KDF{Type: bwarchive.KDFPBKDF2, Iterations: 600_000}
	mk, err := MasterKey("asdfasdfasdf", "legacy@bitwarden.com", kdf)
	if err != nil {
		t.Fatal(err)
	}
	k, err := DecryptUserKey(sdkLegacyUserKey, mk)
	if err != nil {
		t.Fatal(err)
	}
	wantEnc := []byte{12, 95, 151, 203, 37, 4, 236, 67, 137, 97, 90, 58, 6, 127, 242, 28, 209, 168, 125, 29, 118, 24, 213, 44, 117, 202, 2, 115, 132, 165, 125, 148}
	wantMAC := []byte{186, 215, 234, 137, 24, 169, 227, 29, 218, 57, 180, 237, 73, 91, 189, 51, 253, 26, 17, 52, 226, 4, 134, 75, 194, 208, 178, 133, 128, 224, 140, 167}
	if !bytes.Equal(k.enc, wantEnc) || !bytes.Equal(k.mac, wantMAC) {
		t.Errorf("user key = %v / %v", k.enc, k.mac)
	}

	wrong, _ := MasterKey("wrong password", "legacy@bitwarden.com", kdf)
	if _, err := DecryptUserKey(sdkLegacyUserKey, wrong); !errors.Is(err, ErrWrongPassword) {
		t.Errorf("wrong password: err = %v, want ErrWrongPassword", err)
	}
}

// The SDK's RSA vectors all wrap the same 64-byte key.
func TestDecryptRSASDKVectors(t *testing.T) {
	block, _ := pem.Decode([]byte(sdkRSAPrivateKey))
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	priv := key.(*rsa.PrivateKey)
	var first []byte
	for _, s := range []string{sdkRSAType3, sdkRSAType4, sdkRSAType6} {
		got, err := DecryptRSA(s, priv)
		if err != nil {
			t.Fatalf("%.2s: %v", s, err)
		}
		if first == nil {
			first = got
		}
		if len(got) != 64 || !bytes.Equal(got, first) {
			t.Errorf("%.2s: got %d bytes, different from type 3", s, len(got))
		}
	}
}

func TestMasterKeyRejectsOutOfRangeSettings(t *testing.T) {
	for _, kdf := range []bwarchive.KDF{
		{Type: bwarchive.KDFPBKDF2, Iterations: 1},
		{Type: bwarchive.KDFPBKDF2, Iterations: 2_000_001},
		{Type: bwarchive.KDFArgon2id, Iterations: 3, Memory: intp(1 << 20), Parallelism: intp(4)}, // 1 TiB
		{Type: bwarchive.KDFArgon2id, Iterations: 3, Memory: intp(64)},
		{Type: 2, Iterations: 600_000},
	} {
		if _, err := MasterKey("pw", "salt", kdf); err == nil {
			t.Errorf("%+v accepted", kdf)
		}
	}
}

func TestParseEncString(t *testing.T) {
	const (
		iv   = "AAAAAAAAAAAAAAAAAAAAAA=="                     // 16 bytes
		blk  = "AAAAAAAAAAAAAAAAAAAAAA=="                     // one AES block
		mac  = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=" // 32 bytes
		data = "AAEC"
	)
	valid := []struct {
		s    string
		typ  EncType
		hasM bool
	}{
		{"2." + iv + "|" + blk + "|" + mac, 2, true},
		{"0." + iv + "|" + blk, 0, false},
		{iv + "|" + blk, 0, false}, // legacy, no type
		{"4." + data, 4, false},
		{"6." + data + "|AA==", 6, true}, // the MAC of types 5/6 has no fixed size
		{"7." + data, 7, false},
	}
	for _, tt := range valid {
		e, err := ParseEncString(tt.s)
		if err != nil || e.Type != tt.typ || (e.MAC != nil) != tt.hasM {
			t.Errorf("ParseEncString(%q) = %+v, %v", tt.s, e, err)
		}
	}
	if e, _ := ParseEncString(valid[0].s); e.String() != valid[0].s {
		t.Errorf("String() = %q", e.String())
	}

	// Plain values found in items must not parse.
	for _, s := range []string{
		"", "hello", "1.5 MB", "4.0 KB", "2026-12-18T14:20:14.123456Z", "6f1c2d3e-0000-4000-8000-000000000001",
		"2." + iv + "|" + blk,           // MAC missing
		"2.AAAA|" + blk + "|" + mac,     // short IV
		"2." + iv + "|AAEC|" + mac,      // not whole blocks
		"2." + iv + "|" + blk + "|AAAA", // short MAC
		"12." + data, "x." + data, "4.not base64!",
	} {
		if e, err := ParseEncString(s); err == nil {
			t.Errorf("ParseEncString(%q) accepted: %+v", s, e)
		}
	}
	if _, err := ParseEncString("1." + iv + "|" + blk + "|" + mac); !errors.Is(err, ErrUnsupportedEncType) {
		t.Errorf("type 1: err = %v, want ErrUnsupportedEncType", err)
	}
}
