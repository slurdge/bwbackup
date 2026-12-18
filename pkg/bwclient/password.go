package bwclient

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/slurdge/bwbackup/pkg/bwcrypto"
)

// TwoFactorMethod is a two-step login method, numbered as Bitwarden does.
type TwoFactorMethod int

// The two-step login methods whose code can be typed in a terminal. Duo and
// passkeys need a browser.
const (
	TwoFactorAuthenticator TwoFactorMethod = 0
	TwoFactorEmail         TwoFactorMethod = 1
	TwoFactorYubiKey       TwoFactorMethod = 3
)

// typedTwoFactor lists them in order of preference.
var typedTwoFactor = []TwoFactorMethod{TwoFactorAuthenticator, TwoFactorYubiKey, TwoFactorEmail}

func (m TwoFactorMethod) String() string {
	switch m {
	case TwoFactorAuthenticator:
		return "authenticator app"
	case TwoFactorEmail:
		return "email"
	case TwoFactorYubiKey:
		return "YubiKey"
	}
	return "method " + strconv.Itoa(int(m))
}

// LoginPrompts asks the user what a password login may need. Each function
// is called only when the server asks for it.
type LoginPrompts struct {
	// Choose picks one of several two-step login methods.
	Choose func(methods []TwoFactorMethod) (TwoFactorMethod, error)
	// Code asks for a one-time code; label says which one.
	Code func(label string) (string, error)
}

// LoginPassword logs in with the account's email and master password, as
// Bitwarden's own command-line client does. When the server asks, it
// prompts for a two-step login code (an email code is requested first) or
// for the code emailed to verify a new device. Two-step login is never
// remembered: unattended runs should use a personal API key.
func (c *Client) LoginPassword(ctx context.Context, email, password string, p LoginPrompts) (*Session, error) {
	email = strings.ToLower(strings.TrimSpace(email))
	kdf, serverSalt, err := c.Prelogin(ctx, email)
	if err != nil {
		return nil, err
	}
	salt := serverSalt
	if salt == "" {
		salt = email
	}
	masterKey, err := bwcrypto.MasterKey(password, salt, *kdf)
	if err != nil {
		return nil, fmt.Errorf("login: %w", err)
	}
	hash, err := bwcrypto.MasterPasswordHash(masterKey, password)
	if err != nil {
		return nil, fmt.Errorf("login: %w", err)
	}

	form := url.Values{
		"grant_type":       {"password"},
		"username":         {email},
		"password":         {hash},
		"scope":            {"api offline_access"},
		"client_id":        {clientName},
		"deviceType":       {strconv.Itoa(c.device.Type)},
		"deviceIdentifier": {c.device.Identifier},
		"deviceName":       {c.device.Name},
	}
	var askedTwoFactor, askedDevice bool
	for {
		body, err := c.postForm(ctx, c.server.IdentityURL+"/connect/token", form)
		if err == nil {
			s, err := parseTokenResponse(body)
			if err != nil {
				return nil, err
			}
			if s.KDF == nil {
				s.KDF = kdf
			}
			if s.Salt == "" {
				s.Salt = serverSalt
			}
			return s, nil
		}

		var apiErr *APIError
		switch {
		case errors.Is(err, ErrTwoFactorRequired) && askedTwoFactor:
			return nil, errors.New("login: the two-step login code was not accepted")
		case errors.Is(err, ErrTwoFactorRequired) && errors.As(err, &apiErr):
			askedTwoFactor = true
			m, err := chooseTwoFactor(apiErr.TwoFactorProviders, p)
			if err != nil {
				return nil, err
			}
			if m == TwoFactorEmail {
				if err := c.sendEmailCode(ctx, email, hash); err != nil {
					return nil, err
				}
			}
			code, err := p.Code(fmt.Sprintf("Two-step login code (%s)", m))
			if err != nil {
				return nil, err
			}
			form.Set("twoFactorProvider", strconv.Itoa(int(m)))
			form.Set("twoFactorToken", strings.TrimSpace(code))
			form.Set("twoFactorRemember", "0")
		case errors.Is(err, ErrNewDeviceVerification) && !askedDevice:
			askedDevice = true
			code, err := p.Code("New device verification code (emailed to " + email + ")")
			if err != nil {
				return nil, err
			}
			form.Set("newDeviceOtp", strings.TrimSpace(code))
		default:
			return nil, fmt.Errorf("login: %w", err)
		}
	}
}

// chooseTwoFactor picks a method the account has and whose code can be
// typed, asking when there are several.
func chooseTwoFactor(available []int, p LoginPrompts) (TwoFactorMethod, error) {
	var usable []TwoFactorMethod
	for _, m := range typedTwoFactor {
		if slices.Contains(available, int(m)) {
			usable = append(usable, m)
		}
	}
	switch len(usable) {
	case 0:
		return 0, errors.New("login: this account's two-step login methods need a browser (such as Duo or a passkey); use a personal API key instead")
	case 1:
		return usable[0], nil
	}
	m, err := p.Choose(usable)
	if err != nil {
		return 0, err
	}
	if !slices.Contains(usable, m) {
		return 0, fmt.Errorf("login: %s is not one of the offered methods", m)
	}
	return m, nil
}

// sendEmailCode asks the server to email a two-step login code. The master
// password hash proves the request comes from the account holder.
func (c *Client) sendEmailCode(ctx context.Context, email, hash string) error {
	in := map[string]string{"email": email, "masterPasswordHash": hash, "deviceIdentifier": c.device.Identifier}
	if _, err := c.postJSON(ctx, c.server.APIURL+"/two-factor/send-email-login", in); err != nil {
		return fmt.Errorf("login: sending the email code: %w", err)
	}
	return nil
}
