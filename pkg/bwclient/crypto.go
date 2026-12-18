package bwclient

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"

	"golang.org/x/crypto/hkdf"
	"golang.org/x/crypto/pbkdf2"
)

func makeKey(password []byte, salt []byte, iterations int) []byte {
	key := pbkdf2.Key(password, salt, iterations, 256/8, sha256.New)
	return key
}

func hashedPassword(password []byte, salt []byte, kdfIterations int) string {
	key := makeKey(password, salt, kdfIterations)
	hashed := base64.StdEncoding.EncodeToString(pbkdf2.Key(key, password, 1, 256/8, sha256.New))
	return hashed
}

func StretchKey(orig []byte) (key, macKey []byte) {
	key = make([]byte, 32)
	macKey = make([]byte, 32)
	var r io.Reader
	r = hkdf.Expand(sha256.New, orig, []byte("enc"))
	r.Read(key)
	r = hkdf.Expand(sha256.New, orig, []byte("mac"))
	r.Read(macKey)
	return key, macKey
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

func decryptAES256CBC(content []byte, key []byte, iv []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}

	if len(content) < aes.BlockSize {
		return nil, errors.New("decrypt: Content too short for blocksize")
	}
	if len(content)%aes.BlockSize != 0 {
		return nil, errors.New("decrypt: Content has invalid size")
	}

	mode := cipher.NewCBCDecrypter(block, iv)
	mode.CryptBlocks(content, content)
	content, errString := pkcs7strip(content, aes.BlockSize)
	if errString != nil {
		return nil, errString
	}
	return content, nil
}

func decrypt(encrypted string, key []byte, macKey []byte) ([]byte, error) {
	var err error
	cs, err := NewFromString(encrypted)
	if err != nil {
		return nil, err
	}
	if cs.Type != 2 {
		return nil, fmt.Errorf("Unsupported encryption algorithm: %d", cs.Type)
	}

	cmac := hmac.New(sha256.New, macKey)
	cmac.Write(append(cs.IV, cs.Content...))
	sum := cmac.Sum(nil)
	if !hmac.Equal(sum, cs.MAC) {
		return nil, fmt.Errorf("HMAC check has failed")
	}
	decrypted, err := decryptAES256CBC(cs.Content, key, cs.IV)
	return decrypted, err
}
