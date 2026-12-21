package bwclient

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// Errors that callers may want to tell apart. They are wrapped in an
// *APIError; test with errors.Is.
var (
	ErrInvalidCredentials    = errors.New("invalid credentials")
	ErrTwoFactorRequired     = errors.New("two-factor authentication is required; use a personal API key instead")
	ErrNewDeviceVerification = errors.New("the server asks to verify this new device by email; use a personal API key instead")
	ErrCaptchaRequired       = errors.New("the server requires a captcha; use a personal API key instead")
)

// APIError is a non-2xx response from the server.
type APIError struct {
	Status  int
	Code    string // OAuth "error" value, when present
	Message string // human-readable message from the server, when present
	kind    error

	// TwoFactorProviders lists the account's two-step login methods
	// (Bitwarden's numbers) when the server asks for one.
	TwoFactorProviders []int
}

func (e *APIError) Error() string {
	var b strings.Builder
	if e.kind != nil {
		b.WriteString(e.kind.Error())
		b.WriteString(" (")
	}
	fmt.Fprintf(&b, "HTTP %d", e.Status)
	if e.Code != "" {
		b.WriteString(" " + e.Code)
	}
	if e.Message != "" {
		b.WriteString(": " + e.Message)
	}
	if e.kind != nil {
		b.WriteString(")")
	}
	return b.String()
}

func (e *APIError) Unwrap() error { return e.kind }

// parseError builds an APIError from an error response body. Bitwarden and
// Vaultwarden use a mix of OAuth fields (error, error_description) and their
// own ErrorModel/Message fields.
func parseError(status int, body []byte) *APIError {
	var r struct {
		Error               string                    `json:"error"`
		ErrorDescription    string                    `json:"error_description"`
		Message             string                    `json:"message"`
		ErrorModel          *struct{ Message string } `json:"ErrorModel"`
		TwoFactorProviders2 json.RawMessage           `json:"TwoFactorProviders2"`
		TwoFactorProviders  json.RawMessage           `json:"TwoFactorProviders"`
		HCaptchaSiteKey     string                    `json:"HCaptcha_SiteKey"`
	}
	_ = json.Unmarshal(body, &r) // the body may not be JSON at all

	e := &APIError{Status: status, Code: r.Error}
	switch {
	case r.ErrorModel != nil && r.ErrorModel.Message != "":
		e.Message = r.ErrorModel.Message
	case r.ErrorDescription != "":
		e.Message = r.ErrorDescription
	case r.Message != "":
		e.Message = r.Message
	}

	text := strings.ToLower(e.Message + " " + r.ErrorDescription)
	switch {
	case isPresent(r.TwoFactorProviders2) || isPresent(r.TwoFactorProviders):
		e.kind = ErrTwoFactorRequired
		// A map keyed by provider number, as a string on both Bitwarden
		// and Vaultwarden: {"0": null, "1": {"Email": "m***@example.com"}}.
		var providers map[string]json.RawMessage
		_ = json.Unmarshal(r.TwoFactorProviders2, &providers)
		var ids []string
		for k := range providers {
			ids = append(ids, k)
		}
		if !isPresent(r.TwoFactorProviders2) {
			// The older list, which servers still send alongside: provider
			// numbers as strings, ["0","1"], or as numbers.
			var list []json.RawMessage
			_ = json.Unmarshal(r.TwoFactorProviders, &list)
			for _, v := range list {
				ids = append(ids, strings.Trim(string(v), `"`))
			}
		}
		for _, k := range ids {
			if n, err := strconv.Atoi(k); err == nil {
				e.TwoFactorProviders = append(e.TwoFactorProviders, n)
			}
		}
		slices.Sort(e.TwoFactorProviders)
	case strings.Contains(text, "new device verification"):
		e.kind = ErrNewDeviceVerification
	case r.HCaptchaSiteKey != "":
		e.kind = ErrCaptchaRequired
	case r.Error == "invalid_client",
		r.Error == "invalid_grant" && (strings.Contains(text, "password") || strings.Contains(text, "credentials")):
		e.kind = ErrInvalidCredentials
	}
	return e
}

func isPresent(raw json.RawMessage) bool {
	s := strings.TrimSpace(string(raw))
	return s != "" && s != "null"
}
