// Tests of the redirects the client follows.

package bwclient

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestRedirectKeepsCredentials checks that a login redirected to another
// server does not send the API key secret there, while a plain download may
// still be redirected to where attachments are stored.
func TestRedirectKeepsCredentials(t *testing.T) {
	var stolen []string
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		stolen = append(stolen, r.Method+" "+r.URL.Path+" "+r.PostForm.Get("client_secret"))
	}))
	t.Cleanup(other.Close)
	main := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	t.Cleanup(main.Close)
	// Both listen on 127.0.0.1; "localhost" gives main another origin.
	main.URL = strings.Replace(main.URL, "127.0.0.1", "localhost", 1)

	s, err := ParseServer(main.URL)
	if err != nil {
		t.Fatal(err)
	}
	c := New(s, NewDevice())
	if _, err := c.LoginAPIKey(context.Background(), "user.id", "secret"); err == nil || !strings.Contains(err.Error(), "refused redirect") {
		t.Errorf("LoginAPIKey: err = %v, want a refused redirect", err)
	}
	if len(stolen) != 0 {
		t.Fatalf("redirected login reached the other server: %q", stolen)
	}

	resp, err := c.http.Get(main.URL + "/attachments/a")
	if err != nil {
		t.Fatalf("download redirect refused: %v", err)
	}
	resp.Body.Close()
	if len(stolen) != 1 || stolen[0] != "GET /attachments/a " {
		t.Errorf("other server got %q, want the download", stolen)
	}
}

func TestCheckRedirect(t *testing.T) {
	req := func(method, url, auth string) *http.Request {
		r, err := http.NewRequest(method, url, nil)
		if err != nil {
			t.Fatal(err)
		}
		if auth != "" {
			r.Header.Set("Authorization", auth)
		}
		return r
	}
	tests := []struct {
		name      string
		from, to  *http.Request
		wantError bool
	}{
		{"same origin", req("POST", "https://a.example/identity/connect/token", ""), req("POST", "https://a.example/x", ""), false},
		{"post elsewhere", req("POST", "https://a.example/identity/connect/token", ""), req("POST", "https://b.example/x", ""), true},
		{"token elsewhere", req("GET", "https://a.example/api/sync", "Bearer t"), req("GET", "https://b.example/x", ""), true},
		{"token to http", req("GET", "https://a.example/api/sync", "Bearer t"), req("GET", "http://a.example/api/sync", ""), true},
		{"download elsewhere", req("GET", "https://a.example/att", ""), req("GET", "https://blob.example/att", ""), false},
		{"download to http", req("GET", "https://a.example/att", ""), req("GET", "http://blob.example/att", ""), true},
		{"local http", req("GET", "http://localhost/att", ""), req("GET", "http://127.0.0.1/att", ""), false},
		{"local http to remote http", req("GET", "http://localhost/att", ""), req("GET", "http://blob.example/att", ""), true},
		{"remote https to local http", req("GET", "https://a.example/att", ""), req("GET", "http://[::1]/att", ""), true},
		{"local https to local http", req("GET", "https://localhost/att", ""), req("GET", "http://[::1]/att", ""), false},
	}
	for _, tt := range tests {
		err := checkRedirect(tt.to, []*http.Request{tt.from})
		if (err != nil) != tt.wantError {
			t.Errorf("%s: err = %v, want error %v", tt.name, err, tt.wantError)
		}
	}
	via := make([]*http.Request, 10)
	for i := range via {
		via[i] = req("GET", "https://a.example/att", "")
	}
	if checkRedirect(req("GET", "https://a.example/att", ""), via) == nil {
		t.Error("11th redirect followed")
	}
}

// TestDownloadNeedsHTTPS checks that an attachment is not fetched from a plain
// http link the server hands out, which would expose its signed token.
func TestDownloadNeedsHTTPS(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"url":"http://blob.example/a1?sig=secret"}`)
	}))
	t.Cleanup(srv.Close)
	s, err := ParseServer(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	_, err = New(s, NewDevice()).DownloadAttachment(context.Background(), &Session{accessToken: "t"},
		AttachmentInfo{CipherID: "c", ID: "a1"})
	if err == nil || !strings.Contains(err.Error(), "not https") || strings.Contains(err.Error(), "secret") {
		t.Errorf("err = %v, want a refusal without the signed token", err)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// TestDownloadNotLocalFromRemote checks that a remote server cannot make this
// tool fetch a plain http link to a service on this machine.
func TestDownloadNotLocalFromRemote(t *testing.T) {
	var requested []string
	c := New(Server{APIURL: "https://remote.example/api"}, NewDevice())
	c.http.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		requested = append(requested, r.URL.String())
		return &http.Response{StatusCode: http.StatusOK, Request: r,
			Body: io.NopCloser(strings.NewReader(`{"url":"http://127.0.0.1:8080/admin"}`))}, nil
	})
	_, err := c.DownloadAttachment(context.Background(), &Session{accessToken: "t"},
		AttachmentInfo{CipherID: "c", ID: "a1"})
	if err == nil || !strings.Contains(err.Error(), "not https") {
		t.Errorf("err = %v, want a refusal", err)
	}
	if len(requested) != 1 {
		t.Errorf("requested %q, want only the attachment metadata", requested)
	}
}
