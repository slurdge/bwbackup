package bwcrypto

import (
	"crypto/aes"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// EncType is the encryption type: the number before the dot of an EncString.
type EncType int

// EncString is Bitwarden's text form of an encrypted value. Each part is
// standard base64:
//
//	0.<iv>|<data>         AES-256-CBC, no MAC (legacy user keys only)
//	2.<iv>|<data>|<mac>   AES-256-CBC + HMAC-SHA256 (nearly everything)
//	3.<data>, 4.<data>    RSA-2048-OAEP with SHA-256 / SHA-1 (organization keys)
//	5.<data>|<mac>, 6.<data>|<mac>   same, with a MAC that nothing checks
//	7.<data>              COSE Encrypt0 (newer accounts; not supported yet)
//
// A legacy value without "<type>." is type 0.
type EncString struct {
	Type EncType
	IV   []byte
	Data []byte
	MAC  []byte
}

var (
	// ErrInvalidEncString means the text is not an EncString.
	ErrInvalidEncString = errors.New("invalid encrypted value")
	// ErrUnsupportedEncType means a well-formed value uses an encryption
	// type this version cannot decrypt.
	ErrUnsupportedEncType = errors.New("unsupported encryption type")
)

// ParseEncString parses s. It is strict, so that a plain value that only
// looks like an EncString is rejected: the IV and MAC of AES types must have
// their exact sizes, and their data must be whole AES blocks.
func ParseEncString(s string) (EncString, error) {
	var e EncString
	rest := s
	head, tail, found := strings.Cut(s, ".")
	switch {
	case found && len(head) == 1 && head[0] >= '0' && head[0] <= '9':
		e.Type, rest = EncType(head[0]-'0'), tail
	case found:
		return e, ErrInvalidEncString
	}
	parts := strings.Split(rest, "|")
	if !found && len(parts) != 2 {
		return e, ErrInvalidEncString // legacy values without a type are type 0 only
	}

	want := map[EncType]int{0: 2, 2: 3, 3: 1, 4: 1, 5: 2, 6: 2, 7: 1}[e.Type]
	switch {
	case e.Type == AesCbc128_HmacSha256_B64 || e.Type > Cose_Encrypt0_B64:
		return e, fmt.Errorf("%w %d", ErrUnsupportedEncType, e.Type)
	case len(parts) != want:
		return e, ErrInvalidEncString
	}
	decoded := make([][]byte, len(parts))
	for i, p := range parts {
		b, err := base64.StdEncoding.DecodeString(p)
		if err != nil || len(b) == 0 {
			return e, ErrInvalidEncString
		}
		decoded[i] = b
	}

	switch e.Type {
	case AesCbc256_B64, AesCbc256_HmacSha256_B64:
		e.IV, e.Data = decoded[0], decoded[1]
		if len(e.IV) != aes.BlockSize || len(e.Data)%aes.BlockSize != 0 {
			return e, ErrInvalidEncString
		}
		if e.Type == AesCbc256_HmacSha256_B64 {
			if e.MAC = decoded[2]; len(e.MAC) != macSize {
				return e, ErrInvalidEncString
			}
		}
	default: // RSA and COSE: data, then an optional MAC of any size
		e.Data = decoded[0]
		if len(decoded) > 1 {
			e.MAC = decoded[1]
		}
	}
	return e, nil
}

// String returns the text form of e.
func (e EncString) String() string {
	var parts []string
	for _, p := range [][]byte{e.IV, e.Data, e.MAC} {
		if p != nil {
			parts = append(parts, base64.StdEncoding.EncodeToString(p))
		}
	}
	return strconv.Itoa(int(e.Type)) + "." + strings.Join(parts, "|")
}
