// Tests of logging in with the email and master password against pwServer, a
// scripted identity server: two-step login, new-device codes, the server's salt
// and the errors.

package bwclient

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/slurdge/bwbackup/pkg/bwarchive"
	"github.com/slurdge/bwbackup/pkg/bwcrypto"
)

const (
	pwEmail    = "me@example.com"
	pwPassword = " master password " // spaces are part of it
	tokenOK    = `{"access_token":"` + testToken + `","Key":"2.a|b|c","PrivateKey":"2.a|b|c"}`
	twoFactor  = `{"error":"invalid_grant","error_description":"Two factor required.",
	  "TwoFactorProviders":["0","1"],"TwoFactorProviders2":{"0":null,"1":{"Email":"m***@example.com"}}}`
	newDevice = `{"error":"invalid_grant","error_description":"new device verification required",
	  "ErrorModel":{"Message":"new device verification required","Object":"error"}}`
)

// pwServer is an identity server scripted with one response per token request.
type pwServer struct {
	t        *testing.T
	srv      *httptest.Server
	prelogin string
	replies  []string // JSON bodies; an "error" field means HTTP 400
	forms    []url.Values
	emails   []map[string]string
}

func newPwServer(t *testing.T, replies ...string) *pwServer {
	p := &pwServer{t: t, prelogin: `{"kdfSettings":{"kdfType":0,"iterations":5000},"salt":null}`, replies: replies}
	p.srv = httptest.NewServer(http.HandlerFunc(p.serve))
	t.Cleanup(p.srv.Close)
	return p
}

func (p *pwServer) serve(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/identity/accounts/prelogin/password": // a current server
		fmt.Fprint(w, p.prelogin)
	case "/identity/connect/token":
		r.ParseForm()
		p.forms = append(p.forms, r.PostForm)
		if len(p.replies) == 0 {
			p.t.Fatal("unexpected token request")
		}
		reply := p.replies[0]
		p.replies = p.replies[1:]
		if strings.Contains(reply, `"error"`) {
			w.WriteHeader(400)
		}
		fmt.Fprint(w, reply)
	case "/api/two-factor/send-email-login":
		var in map[string]string
		json.NewDecoder(r.Body).Decode(&in)
		in["header"] = r.Header.Get("Device-Identifier")
		p.emails = append(p.emails, in)
	default:
		http.NotFound(w, r)
	}
}

func (p *pwServer) client(t *testing.T) *Client {
	s, err := ParseServer(p.srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	return New(s, NewDevice())
}

func expectedHash(t *testing.T, salt string) string {
	t.Helper()
	mk, err := bwcrypto.MasterKey(pwPassword, salt, bwarchive.KDF{Type: bwarchive.KDFPBKDF2, Iterations: 5000})
	if err != nil {
		t.Fatal(err)
	}
	h, _ := bwcrypto.MasterPasswordHash(mk, pwPassword)
	return h
}

// prompts records what was asked and answers from a script.
type prompts struct {
	chose  []TwoFactorMethod
	labels []string
	pick   TwoFactorMethod
	code   string
}

func (pr *prompts) LoginPrompts() LoginPrompts {
	return LoginPrompts{
		Choose: func(m []TwoFactorMethod) (TwoFactorMethod, error) { pr.chose = m; return pr.pick, nil },
		Code:   func(label string) (string, error) { pr.labels = append(pr.labels, label); return pr.code, nil },
	}
}

func TestLoginPassword(t *testing.T) {
	p := newPwServer(t, tokenOK)
	c := p.client(t)
	var pr prompts
	s, err := c.LoginPassword(context.Background(), " Me@Example.com ", pwPassword, pr.LoginPrompts())
	if err != nil {
		t.Fatal(err)
	}
	f := p.forms[0]
	for k, want := range map[string]string{
		"grant_type": "password", "username": pwEmail, "password": expectedHash(t, pwEmail),
		"scope": "api offline_access", "client_id": "cli", "deviceIdentifier": c.device.Identifier,
	} {
		if got := f.Get(k); got != want {
			t.Errorf("form %s = %q, want %q", k, got, want)
		}
	}
	if f.Has("twoFactorToken") || f.Has("newDeviceOtp") || len(pr.labels) > 0 {
		t.Errorf("asked for a code nobody requested: form %v, prompts %v", f, pr.labels)
	}
	// The login response had no KDF: the prelogin's (new-style kdfSettings) is kept.
	if s.KDF == nil || s.KDF.Type != 0 || s.KDF.Iterations != 5000 || s.Salt != "" {
		t.Errorf("session KDF %+v, salt %q", s.KDF, s.Salt)
	}
}

func TestLoginPasswordEmailTwoFactor(t *testing.T) {
	p := newPwServer(t, twoFactor, tokenOK)
	c := p.client(t)
	pr := prompts{pick: TwoFactorEmail, code: " 123456 "}
	if _, err := c.LoginPassword(context.Background(), pwEmail, pwPassword, pr.LoginPrompts()); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(pr.chose, []TwoFactorMethod{TwoFactorAuthenticator, TwoFactorEmail}) {
		t.Errorf("offered %v", pr.chose)
	}
	if len(p.emails) != 1 {
		t.Fatalf("%d email code requests, want 1", len(p.emails))
	}
	e := p.emails[0]
	if e["email"] != pwEmail || e["masterPasswordHash"] != expectedHash(t, pwEmail) ||
		e["deviceIdentifier"] != c.device.Identifier || e["header"] != c.device.Identifier {
		t.Errorf("email code request = %v", e)
	}
	if len(pr.labels) != 1 || !strings.Contains(pr.labels[0], "email") {
		t.Errorf("prompts = %v", pr.labels)
	}
	f := p.forms[1]
	if f.Get("twoFactorProvider") != "1" || f.Get("twoFactorToken") != "123456" || f.Get("twoFactorRemember") != "0" {
		t.Errorf("second token request = %v", f)
	}
}

func TestLoginPasswordNewDevice(t *testing.T) {
	p := newPwServer(t, newDevice, tokenOK)
	pr := prompts{code: "987654"}
	if _, err := p.client(t).LoginPassword(context.Background(), pwEmail, pwPassword, pr.LoginPrompts()); err != nil {
		t.Fatal(err)
	}
	if len(pr.labels) != 1 || !strings.Contains(pr.labels[0], "New device") || pr.chose != nil {
		t.Errorf("prompts = %v, chose %v", pr.labels, pr.chose)
	}
	if got := p.forms[1].Get("newDeviceOtp"); got != "987654" {
		t.Errorf("newDeviceOtp = %q", got)
	}
}

func TestLoginPasswordServerSalt(t *testing.T) {
	p := newPwServer(t, tokenOK)
	p.prelogin = `{"kdf":0,"kdfIterations":5000,"salt":"Other-Salt"}` // old-style fields
	var pr prompts
	s, err := p.client(t).LoginPassword(context.Background(), pwEmail, pwPassword, pr.LoginPrompts())
	if err != nil {
		t.Fatal(err)
	}
	if got := p.forms[0].Get("password"); got != expectedHash(t, "other-salt") {
		t.Error("the hash does not use the server's salt")
	}
	if s.Salt != "Other-Salt" {
		t.Errorf("session salt = %q", s.Salt)
	}
}

func TestLoginPasswordErrors(t *testing.T) {
	tests := []struct {
		name    string
		replies []string
		want    string
		is      error
	}{
		{"browser-only methods", []string{`{"error":"invalid_grant","TwoFactorProviders2":{"2":{"Host":"x"},"7":{}}}`}, "use a personal API key", nil},
		{"code rejected", []string{`{"error":"invalid_grant","TwoFactorProviders2":{"0":null}}`, `{"error":"invalid_grant","TwoFactorProviders2":{"0":null}}`}, "not accepted", nil},
		{"wrong password", []string{`{"error":"invalid_grant","error_description":"invalid_username_or_password"}`}, "", ErrInvalidCredentials},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := newPwServer(t, tt.replies...)
			pr := prompts{code: "000000"}
			_, err := p.client(t).LoginPassword(context.Background(), pwEmail, pwPassword, pr.LoginPrompts())
			if err == nil || !strings.Contains(err.Error(), tt.want) || (tt.is != nil && !errors.Is(err, tt.is)) {
				t.Errorf("err = %v", err)
			}
			if pr.chose != nil {
				t.Errorf("asked to choose among %v", pr.chose)
			}
		})
	}
}

// TestPreloginRoutes checks that the current prelogin route is tried first and
// the obsolete ones only while the server says the route does not exist.
func TestPreloginRoutes(t *testing.T) {
	const (
		current  = "/identity/accounts/prelogin/password"
		identity = "/identity/accounts/prelogin"
		api      = "/api/accounts/prelogin"
	)
	for _, tc := range []struct {
		name    string
		status  map[string]int // the routes the server has, and their status
		want    []string       // the routes requested, in order
		wantErr bool
	}{
		{"current server", map[string]int{current: 200, identity: 200, api: 200}, []string{current}, false},
		{"identity only", map[string]int{identity: 200}, []string{current, identity}, false},
		{"api only", map[string]int{api: 200}, []string{current, identity, api}, false},
		{"method not allowed", map[string]int{current: 405, identity: 200}, []string{current, identity}, false},
		{"server error", map[string]int{current: 500, identity: 200}, []string{current}, true},
		{"no route", map[string]int{}, []string{current, identity, api}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var got []string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				got = append(got, r.URL.Path)
				status, ok := tc.status[r.URL.Path]
				if !ok {
					http.NotFound(w, r)
					return
				}
				w.WriteHeader(status)
				fmt.Fprint(w, `{"kdfSettings":{"kdfType":0,"iterations":5000},"salt":"S"}`)
			}))
			defer srv.Close()
			s, err := ParseServer(srv.URL)
			if err != nil {
				t.Fatal(err)
			}
			kdf, salt, err := New(s, NewDevice()).Prelogin(context.Background(), "Me@Example.com")
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, want error %v", err, tc.wantErr)
			}
			if !tc.wantErr && (kdf.Iterations != 5000 || salt != "S") {
				t.Errorf("kdf %+v, salt %q", kdf, salt)
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("requested %v, want %v", got, tc.want)
			}
		})
	}
}
