// Package bwcrypto decrypts Bitwarden data offline: it derives the master key
// from the master password, unwraps the account, organization, item and
// attachment keys, and decrypts the vault.
package bwcrypto

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"errors"
	"fmt"
	"hash"
)

const (
	keySize = 32 // AES-256 and HMAC-SHA256 key sizes
	macSize = sha256.Size
)

// ErrMACMismatch means a value failed its integrity check: the key is wrong
// or the data was altered.
var ErrMACMismatch = errors.New("MAC mismatch (wrong key or corrupted data)")

// SymmetricKey is a Bitwarden AES-256-CBC + HMAC-SHA256 key.
type SymmetricKey struct {
	enc, mac []byte
}

// NewSymmetricKey makes a key from its 64-byte form: the encryption key
// followed by the MAC key.
func NewSymmetricKey(b []byte) (SymmetricKey, error) {
	if len(b) != 2*keySize {
		return SymmetricKey{}, fmt.Errorf("%w: key of %d bytes (want %d)", ErrUnsupportedEncType, len(b), 2*keySize)
	}
	k := append([]byte(nil), b...)
	return SymmetricKey{enc: k[:keySize], mac: k[keySize:]}, nil
}

// Bytes returns the 64-byte form of k.
func (k SymmetricKey) Bytes() []byte { return append(append([]byte(nil), k.enc...), k.mac...) }

// Decrypt decrypts e, which must be of type 2, after checking its MAC.
func (e EncString) Decrypt(k SymmetricKey) ([]byte, error) {
	if e.Type != AesCbc256_HmacSha256_B64 {
		return nil, fmt.Errorf("%w %d", ErrUnsupportedEncType, e.Type)
	}
	if len(k.enc) != keySize {
		return nil, errors.New("no key")
	}
	m := hmac.New(sha256.New, k.mac)
	m.Write(e.IV)
	m.Write(e.Data)
	if !hmac.Equal(m.Sum(nil), e.MAC) {
		return nil, ErrMACMismatch
	}
	return decryptAESCBC(k.enc, e.IV, e.Data)
}

// DecryptString parses and decrypts a type-2 EncString.
func DecryptString(s string, k SymmetricKey) ([]byte, error) {
	e, err := ParseEncString(s)
	if err != nil {
		return nil, err
	}
	return e.Decrypt(k)
}

// DecryptKey decrypts an EncString holding another symmetric key.
func DecryptKey(s string, k SymmetricKey) (SymmetricKey, error) {
	b, err := DecryptString(s, k)
	if err != nil {
		return SymmetricKey{}, err
	}
	return NewSymmetricKey(b)
}

// DecryptBuffer decrypts an encrypted file such as an attachment. Its binary
// layout is that of a type-2 EncString: [2][iv:16][mac:32][data].
func DecryptBuffer(buf []byte, k SymmetricKey) ([]byte, error) {
	const head = 1 + aes.BlockSize + macSize
	if len(buf) == 0 {
		return nil, ErrInvalidEncString
	}
	if buf[0] != AesCbc256_HmacSha256_B64 {
		return nil, fmt.Errorf("%w %d", ErrUnsupportedEncType, buf[0])
	}
	if len(buf) <= head || (len(buf)-head)%aes.BlockSize != 0 {
		return nil, ErrInvalidEncString
	}
	e := EncString{
		Type: AesCbc256_HmacSha256_B64,
		IV:   buf[1 : 1+aes.BlockSize],
		MAC:  buf[1+aes.BlockSize : head],
		Data: buf[head:],
	}
	return e.Decrypt(k)
}

// DecryptRSA decrypts an RSA-OAEP EncString (types 3 to 6). The MAC of types
// 5 and 6 is ignored, as Bitwarden's own clients do.
func DecryptRSA(s string, priv *rsa.PrivateKey) ([]byte, error) {
	e, err := ParseEncString(s)
	if err != nil {
		return nil, err
	}
	var h hash.Hash
	switch e.Type {
	case Rsa2048_OaepSha256_B64, Rsa2048_OaepSha256_HmacSha256_B64:
		h = sha256.New()
	case Rsa2048_OaepSha1_B64, Rsa2048_OaepSha1_HmacSha256_B64:
		h = sha1.New()
	default:
		return nil, fmt.Errorf("%w %d for a key shared by public key", ErrUnsupportedEncType, e.Type)
	}
	return rsa.DecryptOAEP(h, nil, priv, e.Data, nil)
}

// decryptAESCBC decrypts into a new buffer and removes the PKCS#7 padding.
func decryptAESCBC(key, iv, data []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	if len(data) == 0 || len(data)%aes.BlockSize != 0 {
		return nil, ErrInvalidEncString
	}
	out := make([]byte, len(data))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(out, data)
	return pkcs7strip(out, aes.BlockSize)
}

func pkcs7strip(data []byte, blockSize int) ([]byte, error) {
	length := len(data)
	if length == 0 {
		return nil, errors.New("pkcs7: Data is empty")
	}
	if length%blockSize != 0 {
		return nil, errors.New("pkcs7: Data is not block-aligned")
	}
	padLen := int(data[length-1])
	ref := bytes.Repeat([]byte{byte(padLen)}, padLen)
	if padLen > blockSize || padLen == 0 || !bytes.HasSuffix(data, ref) {
		return nil, errors.New("pkcs7: Invalid padding")
	}
	return data[:length-padLen], nil
}
