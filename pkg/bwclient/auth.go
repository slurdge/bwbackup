package bwclient

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/slurdge/bwbackup/pkg/bwarchive"
)

// Session is a logged-in session.
type Session struct {
	accessToken string

	// Identity is the login response with every token removed: the
	// encrypted account keys and key-derivation settings, kept so a backup
	// can be decrypted later.
	Identity []byte

	// KDF holds the key-derivation settings from the login response, if the
	// server sent them.
	KDF *bwarchive.KDF

	// Salt is the master-key salt when the server states it explicitly
	// (UserDecryptionOptions.MasterPasswordUnlock.Salt); empty otherwise, in
	// which case the normalized email is the salt.
	Salt string
}

// LoginAPIKey logs in with a personal API key (Account settings → Security →
// Keys in the web vault). The key belongs to one user account. This login
// skips two-factor authentication and new-device verification, and needs no
// master password; the master password is only needed to decrypt the vault.
func (c *Client) LoginAPIKey(ctx context.Context, clientID, clientSecret string) (*Session, error) {
	clientID = strings.TrimSpace(clientID)
	if !strings.HasPrefix(clientID, "user.") {
		return nil, errors.New("client_id must be a personal API key (it starts with \"user.\")")
	}
	form := url.Values{
		"grant_type":       {"client_credentials"},
		"scope":            {"api"},
		"client_id":        {clientID},
		"client_secret":    {strings.TrimSpace(clientSecret)},
		"deviceType":       {strconv.Itoa(c.device.Type)},
		"deviceIdentifier": {c.device.Identifier},
		"deviceName":       {c.device.Name},
	}
	body, err := c.postForm(ctx, c.server.IdentityURL+"/connect/token", form)
	if err != nil {
		return nil, fmt.Errorf("login: %w", err)
	}
	return parseTokenResponse(body)
}

type tokenResponse struct {
	AccessToken    string `json:"access_token"`
	Kdf            *int   `json:"Kdf"`
	KdfIterations  *int   `json:"KdfIterations"`
	KdfMemory      *int   `json:"KdfMemory"`
	KdfParallelism *int   `json:"KdfParallelism"`

	UserDecryptionOptions *struct {
		MasterPasswordUnlock *struct {
			Kdf *struct {
				KdfType     int  `json:"KdfType"`
				Iterations  int  `json:"Iterations"`
				Memory      *int `json:"Memory"`
				Parallelism *int `json:"Parallelism"`
			} `json:"Kdf"`
			Salt string `json:"Salt"`
		} `json:"MasterPasswordUnlock"`
	} `json:"UserDecryptionOptions"`
}

func parseTokenResponse(body []byte) (*Session, error) {
	var r tokenResponse
	if err := json.Unmarshal(body, &r); err != nil {
		return nil, fmt.Errorf("login: invalid response: %w", err)
	}
	if r.AccessToken == "" {
		return nil, errors.New("login: the server returned no access token")
	}
	s := &Session{accessToken: r.AccessToken}

	// Prefer the explicit unlock settings, which newer servers send and which
	// will be the only source once the salt stops being the email.
	if udo := r.UserDecryptionOptions; udo != nil && udo.MasterPasswordUnlock != nil {
		mpu := udo.MasterPasswordUnlock
		if k := mpu.Kdf; k != nil && k.Iterations > 0 {
			s.KDF = &bwarchive.KDF{Type: k.KdfType, Iterations: k.Iterations, Memory: k.Memory, Parallelism: k.Parallelism}
		}
		s.Salt = mpu.Salt
	}
	if s.KDF == nil && r.Kdf != nil && r.KdfIterations != nil {
		s.KDF = &bwarchive.KDF{Type: *r.Kdf, Iterations: *r.KdfIterations, Memory: r.KdfMemory, Parallelism: r.KdfParallelism}
	}

	identity, err := keepIdentityFields(body)
	if err != nil {
		return nil, fmt.Errorf("login: invalid response: %w", err)
	}
	s.Identity = identity
	return s, nil
}

// identityFields are the login-response fields worth keeping in a backup.
// It is an allow-list so that a token-like field added later is never saved.
var identityFields = map[string]bool{
	"key":                   true, // user key, encrypted with the master key
	"privatekey":            true, // RSA private key, encrypted with the user key
	"accountkeys":           true, // newer encrypted key set
	"kdf":                   true,
	"kdfiterations":         true,
	"kdfmemory":             true,
	"kdfparallelism":        true,
	"userdecryptionoptions": true,
	"forcepasswordreset":    true,
	"resetmasterpassword":   true,
	"object":                true,
}

func keepIdentityFields(body []byte) ([]byte, error) {
	var all map[string]json.RawMessage
	if err := json.Unmarshal(body, &all); err != nil {
		return nil, err
	}
	kept := map[string]json.RawMessage{}
	for k, v := range all {
		if identityFields[strings.ToLower(k)] {
			kept[k] = v
		}
	}
	return json.MarshalIndent(kept, "", "  ")
}

// Prelogin asks the server for the key-derivation settings of an account,
// and its master-key salt when the server states one (empty otherwise).
// Current servers answer at /accounts/prelogin/password under the identity
// service; older ones only at the now obsolete /accounts/prelogin, under the
// identity service or, older still, under the API. Each is tried in turn while
// the server answers that the route does not exist.
func (c *Client) Prelogin(ctx context.Context, email string) (*bwarchive.KDF, string, error) {
	in := map[string]string{"email": strings.ToLower(strings.TrimSpace(email))}
	var body []byte
	var err error
	for _, u := range []string{
		c.server.IdentityURL + "/accounts/prelogin/password",
		c.server.IdentityURL + "/accounts/prelogin",
		c.server.APIURL + "/accounts/prelogin",
	} {
		body, err = c.postJSON(ctx, u, in)
		var apiErr *APIError
		if !errors.As(err, &apiErr) || (apiErr.Status != 404 && apiErr.Status != 405) {
			break
		}
	}
	if err != nil {
		return nil, "", fmt.Errorf("prelogin: %w", err)
	}
	// Bitwarden is moving from the flat kdf* fields, to be removed, to
	// kdfSettings and salt (PasswordPreloginResponseModel, PM-28143).
	var r struct {
		Kdf            int  `json:"kdf"`
		KdfIterations  int  `json:"kdfIterations"`
		KdfMemory      *int `json:"kdfMemory"`
		KdfParallelism *int `json:"kdfParallelism"`
		KdfSettings    *struct {
			KdfType     int  `json:"kdfType"`
			Iterations  int  `json:"iterations"`
			Memory      *int `json:"memory"`
			Parallelism *int `json:"parallelism"`
		} `json:"kdfSettings"`
		Salt *string `json:"salt"`
	}
	if err := json.Unmarshal(body, &r); err != nil {
		return nil, "", fmt.Errorf("prelogin: invalid response: %w", err)
	}
	kdf := &bwarchive.KDF{Type: r.Kdf, Iterations: r.KdfIterations, Memory: r.KdfMemory, Parallelism: r.KdfParallelism}
	if k := r.KdfSettings; k != nil && k.Iterations > 0 {
		kdf = &bwarchive.KDF{Type: k.KdfType, Iterations: k.Iterations, Memory: k.Memory, Parallelism: k.Parallelism}
	}
	if kdf.Iterations <= 0 {
		return nil, "", errors.New("prelogin: the server returned no KDF settings")
	}
	var salt string
	if r.Salt != nil {
		salt = *r.Salt
	}
	return kdf, salt, nil
}
