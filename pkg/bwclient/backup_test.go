// Tests of backup against fakeServer, an httptest imitation of a Bitwarden
// server. The vault is a few lines of JSON: backup stores it as the server sends
// it, encrypted, and never decrypts it.

package bwclient

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/slurdge/bwbackup/pkg/bwarchive"
)

// fakeServer imitates the parts of a Bitwarden server used by backups. Blobs
// are served from a second host, as bitwarden.com does with Azure storage.
type fakeServer struct {
	t     *testing.T
	main  *httptest.Server
	blobs *httptest.Server

	tokenJSON     string // returned by a successful login
	syncJSON      string
	preloginSalt  string // stated in the prelogin answer when not empty
	preloginCalls int
	missingBody   string // answered with 403 for a missing blob when not empty
}

const (
	testClientID = "user.00000000-0000-4000-8000-000000000001"
	testSecret   = "s3cret"
	testToken    = "ACCESS-TOKEN-VALUE"
	blobContent  = "\x02encrypted attachment bytes"
)

const tokenWithKDF = `{
  "access_token": "` + testToken + `", "expires_in": 3600, "token_type": "Bearer",
  "refresh_token": "REFRESH-TOKEN-VALUE", "scope": "api",
  "TwoFactorToken": "REMEMBER-2FA-VALUE",
  "Key": "2.aXY=|ZGF0YQ==|bWFj", "PrivateKey": "2.aXY=|cHJpdg==|bWFj",
  "Kdf": 1, "KdfIterations": 3, "KdfMemory": 64, "KdfParallelism": 4,
  "UserDecryptionOptions": {"HasMasterPassword": true, "Object": "userDecryptionOptions"}
}`

func newFakeServer(t *testing.T) *fakeServer {
	f := &fakeServer{t: t, tokenJSON: tokenWithKDF}
	f.blobs = httptest.NewServer(http.HandlerFunc(f.serveBlob))
	f.main = httptest.NewServer(http.HandlerFunc(f.serveMain))
	t.Cleanup(func() { f.main.Close(); f.blobs.Close() })
	f.syncJSON = `{"object":"sync",
  "profile":{"id":"u1","email":"Me@Example.com","organizations":[{"id":"o1"}]},
  "folders":[{"id":"f1","name":"2.x|y|z"}], "collections":[],
  "ciphers":[
    {"id":"c1","type":1,"attachments":[
      {"id":"a1","url":"` + f.blobs.URL + `/stale-link"},
      {"id":"a2","url":"` + f.blobs.URL + `/missing"}]},
    {"id":"c2","type":2,"attachments":null}]}`
	return f
}

func (f *fakeServer) serveMain(w http.ResponseWriter, r *http.Request) {
	authorized := r.Header.Get("Authorization") == "Bearer "+testToken
	switch {
	case r.Method == "POST" && r.URL.Path == "/identity/connect/token":
		if r.Header.Get("Bitwarden-Client-Name") != clientName || r.Header.Get("Device-Type") == "" {
			f.t.Errorf("token request without client headers: %v", r.Header)
		}
		if r.FormValue("grant_type") != "client_credentials" || r.FormValue("scope") != "api" ||
			r.FormValue("deviceIdentifier") == "" || r.FormValue("deviceType") == "" {
			f.t.Errorf("bad token form: %v", r.Form)
		}
		if r.FormValue("client_id") != testClientID || r.FormValue("client_secret") != testSecret {
			w.WriteHeader(400)
			fmt.Fprint(w, `{"error":"invalid_client"}`)
			return
		}
		fmt.Fprint(w, f.tokenJSON)
	case r.Method == "POST" && strings.HasPrefix(r.URL.Path, "/identity/accounts/prelogin"):
		http.NotFound(w, r) // an older server: prelogin lives under /api
	case r.Method == "POST" && r.URL.Path == "/api/accounts/prelogin":
		f.preloginCalls++
		var in struct{ Email string }
		json.NewDecoder(r.Body).Decode(&in)
		if in.Email != "me@example.com" {
			f.t.Errorf("prelogin for %q, want normalized email", in.Email)
		}
		salt := "null"
		if f.preloginSalt != "" {
			salt = `"` + f.preloginSalt + `"`
		}
		fmt.Fprintf(w, `{"kdf":0,"kdfIterations":600000,"kdfMemory":null,"kdfParallelism":null,"salt":%s}`, salt)
	case !authorized:
		w.WriteHeader(401)
	case r.Method == "GET" && r.URL.Path == "/api/sync":
		if r.URL.Query().Get("excludeDomains") != "true" {
			f.t.Error("sync without excludeDomains")
		}
		fmt.Fprint(w, f.syncJSON)
	case r.Method == "GET" && r.URL.Path == "/api/ciphers/c1/attachment/a1":
		fmt.Fprintf(w, `{"id":"a1","url":"%s/blob/a1?sig=x","size":"27"}`, f.blobs.URL)
	default:
		http.NotFound(w, r)
	}
}

func (f *fakeServer) serveBlob(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") != "" {
		f.t.Error("access token sent to the attachment storage host")
	}
	if r.URL.Path == "/blob/a1" && r.URL.Query().Get("sig") == "x" {
		fmt.Fprint(w, blobContent)
		return
	}
	if f.missingBody != "" {
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprint(w, f.missingBody)
		return
	}
	http.NotFound(w, r)
}

func (f *fakeServer) client(t *testing.T) *Client {
	s, err := ParseServer(f.main.URL)
	if err != nil {
		t.Fatal(err)
	}
	return New(s, NewDevice())
}

var fixedNow = func() time.Time { return time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC) }

func TestBackup(t *testing.T) {
	f := newFakeServer(t)
	c := f.client(t)
	ctx := context.Background()

	s, err := c.LoginAPIKey(ctx, testClientID, testSecret)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	res, err := c.Backup(ctx, s, BackupOptions{OutputDir: dir, Tool: "bwbackup test", Now: fixedNow})
	if err != nil {
		t.Fatal(err)
	}

	wantName := "me@example.com@" + c.Server().Name + "-20261218-120000" + bwarchive.Extension
	if filepath.Base(res.Path) != wantName {
		t.Errorf("archive name = %s, want %s", filepath.Base(res.Path), wantName)
	}
	if res.FailedAttachments != 1 {
		t.Errorf("FailedAttachments = %d, want 1", res.FailedAttachments)
	}
	want := bwarchive.Counts{Ciphers: 2, Folders: 1, Organizations: 1, Attachments: 2, AttachmentsSaved: 1}
	if res.Manifest.Counts != want {
		t.Errorf("counts = %+v, want %+v", res.Manifest.Counts, want)
	}
	if f.preloginCalls != 1 {
		t.Errorf("prelogin calls = %d, want 1: the login response had no salt", f.preloginCalls)
	}

	a, err := bwarchive.Open(res.Path)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	if err := a.Verify(); err != nil {
		t.Fatal(err)
	}
	m := a.Manifest
	if m.Email != "Me@Example.com" || m.UserID != "u1" || m.Tool != "bwbackup test" || !m.CreatedAt.Equal(fixedNow()) {
		t.Errorf("manifest header = %+v", m)
	}
	if m.KDF.Type != 1 || m.KDF.Iterations != 3 || *m.KDF.Memory != 64 || *m.KDF.Parallelism != 4 {
		t.Errorf("KDF = %+v", m.KDF)
	}
	if m.Salt != "me@example.com" || m.SaltSource != bwarchive.SaltFromEmail {
		t.Errorf("salt = %q (%s)", m.Salt, m.SaltSource)
	}
	if len(m.Attachments) != 2 || m.Attachments[0].Path == "" || m.Attachments[1].Error == "" {
		t.Errorf("attachments = %+v", m.Attachments)
	}

	if got, _ := a.ReadFile(bwarchive.SyncFile); string(got) != f.syncJSON {
		t.Error("sync.json is not the verbatim server response")
	}
	if got, err := a.ReadAttachment("c1", "a1"); err != nil || string(got) != blobContent {
		t.Errorf("attachment = %q, %v", got, err)
	}
	manifest, _ := json.Marshal(m)
	contents := map[string][]byte{bwarchive.ManifestFile: manifest}
	for _, file := range m.Files {
		if contents[file.Path], err = a.ReadFile(file.Path); err != nil {
			t.Fatal(err)
		}
	}
	if len(m.Files) != 2 { // sync.json and one attachment
		t.Errorf("archive files = %+v", m.Files)
	}
	for name, data := range contents {
		for _, secret := range []string{testToken, "REFRESH-TOKEN-VALUE", "REMEMBER-2FA-VALUE", testSecret} {
			if strings.Contains(string(data), secret) {
				t.Errorf("%s contains %q", name, secret)
			}
		}
	}
}

func TestBackupWithoutAttachments(t *testing.T) {
	f := newFakeServer(t)
	c := f.client(t)
	s, err := c.LoginAPIKey(context.Background(), testClientID, testSecret)
	if err != nil {
		t.Fatal(err)
	}
	res, err := c.Backup(context.Background(), s, BackupOptions{OutputDir: t.TempDir(), SkipAttachments: true, Now: fixedNow})
	if err != nil {
		t.Fatal(err)
	}
	if res.SkippedAttachments != 2 || res.FailedAttachments != 0 || res.Manifest.Counts.AttachmentsSaved != 0 {
		t.Errorf("result = %+v", res)
	}
}

func TestBackupKDFSources(t *testing.T) {
	t.Run("prelogin fallback", func(t *testing.T) {
		f := newFakeServer(t)
		f.tokenJSON = `{"access_token":"` + testToken + `","Key":"2.a|b|c"}`
		c := f.client(t)
		s, err := c.LoginAPIKey(context.Background(), testClientID, testSecret)
		if err != nil {
			t.Fatal(err)
		}
		res, err := c.Backup(context.Background(), s, BackupOptions{OutputDir: t.TempDir(), Now: fixedNow})
		if err != nil {
			t.Fatal(err)
		}
		if f.preloginCalls != 1 || res.Manifest.KDF.Type != 0 || res.Manifest.KDF.Iterations != 600000 {
			t.Errorf("prelogin calls %d, KDF %+v", f.preloginCalls, res.Manifest.KDF)
		}
	})
	t.Run("prelogin salt", func(t *testing.T) {
		f := newFakeServer(t)
		f.tokenJSON = `{"access_token":"` + testToken + `","Key":"2.a|b|c"}`
		f.preloginSalt = "custom-salt"
		c := f.client(t)
		s, err := c.LoginAPIKey(context.Background(), testClientID, testSecret)
		if err != nil {
			t.Fatal(err)
		}
		res, err := c.Backup(context.Background(), s, BackupOptions{OutputDir: t.TempDir(), Now: fixedNow})
		if err != nil {
			t.Fatal(err)
		}
		m := res.Manifest
		if f.preloginCalls != 1 || m.KDF.Iterations != 600000 || m.Salt != "custom-salt" || m.SaltSource != bwarchive.SaltFromServer {
			t.Errorf("prelogin calls %d, KDF %+v, salt %q (%s)", f.preloginCalls, m.KDF, m.Salt, m.SaltSource)
		}
	})
	t.Run("login KDF with prelogin salt", func(t *testing.T) {
		f := newFakeServer(t) // tokenWithKDF: flat KDF fields, no salt
		f.preloginSalt = "custom-salt"
		c := f.client(t)
		s, err := c.LoginAPIKey(context.Background(), testClientID, testSecret)
		if err != nil {
			t.Fatal(err)
		}
		res, err := c.Backup(context.Background(), s, BackupOptions{OutputDir: t.TempDir(), Now: fixedNow})
		if err != nil {
			t.Fatal(err)
		}
		m := res.Manifest
		if f.preloginCalls != 1 || m.KDF.Type != 1 || m.KDF.Iterations != 3 || m.Salt != "custom-salt" || m.SaltSource != bwarchive.SaltFromServer {
			t.Errorf("prelogin calls %d, KDF %+v, salt %q (%s)", f.preloginCalls, m.KDF, m.Salt, m.SaltSource)
		}
	})
	t.Run("explicit unlock settings", func(t *testing.T) {
		f := newFakeServer(t)
		f.tokenJSON = `{"access_token":"` + testToken + `","Kdf":0,"KdfIterations":100000,
		  "userDecryptionOptions":{"masterPasswordUnlock":{
		    "kdf":{"kdfType":1,"iterations":6,"memory":32,"parallelism":2},
		    "masterKeyEncryptedUserKey":"2.a|b|c","salt":"custom-salt"}}}`
		c := f.client(t)
		s, err := c.LoginAPIKey(context.Background(), testClientID, testSecret)
		if err != nil {
			t.Fatal(err)
		}
		res, err := c.Backup(context.Background(), s, BackupOptions{OutputDir: t.TempDir(), Now: fixedNow})
		if err != nil {
			t.Fatal(err)
		}
		m := res.Manifest
		if m.KDF.Type != 1 || m.KDF.Iterations != 6 || *m.KDF.Memory != 32 || m.Salt != "custom-salt" || m.SaltSource != bwarchive.SaltFromServer {
			t.Errorf("KDF %+v, salt %q (%s)", m.KDF, m.Salt, m.SaltSource)
		}
		if f.preloginCalls != 0 {
			t.Error("prelogin called although the login response had the KDF and salt")
		}
	})
}

func TestLoginErrors(t *testing.T) {
	f := newFakeServer(t)
	c := f.client(t)
	_, err := c.LoginAPIKey(context.Background(), testClientID, "wrong")
	if !errors.Is(err, ErrInvalidCredentials) {
		t.Errorf("wrong secret: %v", err)
	}
	if _, err := c.LoginAPIKey(context.Background(), "organization.123", testSecret); err == nil || !strings.Contains(err.Error(), "user.") {
		t.Errorf("organization key: %v", err)
	}
}

func TestParseVaultSummaryPascalCase(t *testing.T) {
	// Vaultwarden answers in PascalCase.
	v, err := ParseVaultSummary([]byte(`{"Profile":{"Id":"u","Email":"a@b.c","Organizations":[]},
	  "Folders":[],"Collections":[],"Ciphers":[{"Id":"c","Attachments":[{"Id":"x","Url":"https://h/x"}]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	atts := v.Attachments()
	if v.Profile.Email != "a@b.c" || len(atts) != 1 || atts[0].CipherID != "c" || atts[0].URL != "https://h/x" {
		t.Errorf("summary = %+v, attachments %+v", v, atts)
	}
}

func TestBackupRefusesOversizedAttachment(t *testing.T) {
	defer func(old int64) { maxAttachment = old }(maxAttachment)
	maxAttachment = int64(len(blobContent)) - 1

	f := newFakeServer(t)
	c := f.client(t)
	s, err := c.LoginAPIKey(context.Background(), testClientID, testSecret)
	if err != nil {
		t.Fatal(err)
	}
	res, err := c.Backup(context.Background(), s, BackupOptions{OutputDir: t.TempDir(), Now: fixedNow})
	if err != nil {
		t.Fatal(err)
	}
	if a := res.Manifest.Attachments[0]; a.Path != "" || !strings.Contains(a.Error, "larger than") {
		t.Errorf("attachment = %+v, want refused as too large", a)
	}
}

// TestBackupShortensRemoteErrors checks that a long error message from the
// attachment host is cut before it goes into the manifest, which would
// otherwise grow past what Open accepts.
func TestBackupShortensRemoteErrors(t *testing.T) {
	f := newFakeServer(t)
	// "é" is two bytes: the cut must not split it.
	f.missingBody = `{"message":"x` + strings.Repeat("é", maxSmallBody/4) + `"}`
	c := f.client(t)
	s, err := c.LoginAPIKey(context.Background(), testClientID, testSecret)
	if err != nil {
		t.Fatal(err)
	}
	res, err := c.Backup(context.Background(), s, BackupOptions{OutputDir: t.TempDir(), Now: fixedNow})
	if err != nil {
		t.Fatal(err)
	}
	e := res.Manifest.Attachments[1].Error
	if !strings.HasPrefix(e, "HTTP 403: xéé") || len(e) > maxRecordedError+len("…") || !utf8.ValidString(e) {
		t.Errorf("recorded error = %d bytes %.40q…, want the start of the message, valid UTF-8, at most %d bytes", len(e), e, maxRecordedError)
	}
	a, err := bwarchive.Open(res.Path)
	if err != nil {
		t.Fatal(err)
	}
	a.Close()
}
