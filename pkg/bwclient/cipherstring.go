package bwclient

import (
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// EncType encoding type (see constants.go)
type EncType int

// CipherString is the internal representation of an encrypted string in bitwarden
type CipherString struct {
	Type    EncType
	IV      []byte
	Content []byte //Content, either a wrapped key or a final encrypted value
	MAC     []byte
}

// ToString converts internal representation to a string acceptabe by bitwarden
func ToString(cipherstring *CipherString) string {
	return strings.Join([]string{
		strconv.Itoa(int(cipherstring.Type)) + "." +
			base64.StdEncoding.EncodeToString(cipherstring.IV),
		base64.StdEncoding.EncodeToString(cipherstring.Content),
		base64.StdEncoding.EncodeToString(cipherstring.MAC)}, "|")
}

// NewFromString creates a new CipherString from a base64 . and | joined string
func NewFromString(str string) (*CipherString, error) {
	if len(str) < 2 {
		return nil, errors.New("Invalid string length")
	}
	cipherstring := new(CipherString)
	var err error
	var _type int
	if _type, err = strconv.Atoi(str[:1]); err != nil {
		return nil, fmt.Errorf("Invalid cipher type %q", str[:1])
	}
	if _type < EncTypeStart || _type > EncTypeEnd {
		return nil, fmt.Errorf("Invalid cipher type %d", _type)
	}
	cipherstring.Type = EncType(_type)

	parts := strings.Split(str[2:], "|")
	if len(parts) < 2 {
		return nil, errors.New("Not enough base64 parts")
	}
	if cipherstring.IV, err = base64.StdEncoding.DecodeString(parts[0]); err != nil {
		return nil, errors.New("Cannot get IV from base64")
	}
	if cipherstring.Content, err = base64.StdEncoding.DecodeString(parts[1]); err != nil {
		return nil, errors.New("Cannot get Content from base64")
	}
	// MAC is optional
	if len(parts) > 2 {
		if cipherstring.MAC, err = base64.StdEncoding.DecodeString(parts[2]); err != nil {
			return nil, errors.New("Cannot get MAC from base64")
		}
	}
	return cipherstring, nil
}
