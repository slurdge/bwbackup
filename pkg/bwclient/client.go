// Package bwclient talks to a Bitwarden-compatible server (bitwarden.com,
// bitwarden.eu, Vaultwarden, self-hosted Bitwarden). It logs in and fetches
// the vault as the server stores it, still encrypted. It never decrypts
// anything: that is the job of package bwcrypto.
package bwclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/slurdge/bwbackup/pkg/bwarchive"
)

// clientName and clientVersion are sent as Bitwarden-Client-Name/-Version.
// The server hides newer item types (SSH keys, for example) from clients that
// report an older version, and a backup must contain everything; the version
// is that of the official CLI whose data formats this tool targets. Keep it at
// or above every *MinimumVersion in bitwarden/server src/Core/Constants.cs
// (applied in SyncController.FilterCiphersUnsupportedByClient): below
// 2026.2.0, bank accounts, driver's licenses and passports are dropped.
const (
	clientName    = "cli"
	clientVersion = "2026.11.2"
)

// Response size limits, to fail cleanly on a misbehaving server.
const (
	maxSmallBody = 4 << 20               // token, prelogin, attachment metadata
	maxSyncBody  = bwarchive.MaxFileSize // the whole vault, stored as one archive file
)

// Client is a Bitwarden API client. Create it with New.
type Client struct {
	server    Server
	device    Device
	http      *http.Client
	userAgent string
}

// Option configures a Client.
type Option func(*Client)

// WithUserAgent sets the User-Agent header.
func WithUserAgent(ua string) Option { return func(c *Client) { c.userAgent = ua } }

// New returns a client for server, identifying itself as device.
func New(server Server, device Device, opts ...Option) *Client {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.ResponseHeaderTimeout = time.Minute
	c := &Client{
		server:    server,
		device:    device,
		http:      &http.Client{Transport: t, CheckRedirect: checkRedirect},
		userAgent: "bwbackup",
	}
	for _, o := range opts {
		o(c)
	}
	return c
}

// checkRedirect refuses a redirect to plain http (except from this machine to
// this machine, see privateURL and localHTTPFrom), and one that takes a
// request carrying credentials (a body, such as the password hash or the API
// key secret, or a bearer token) to another origin: Go would send a 307 or 308
// redirect's body there again.
func checkRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 10 { // the default policy's limit
		return errors.New("stopped after 10 redirects")
	}
	first := via[0]
	if !privateURL(req.URL) || localHTTPFrom(req.URL, first.URL) {
		return fmt.Errorf("refused redirect to %s://%s: not https", req.URL.Scheme, req.URL.Host)
	}
	sensitive := first.Method != http.MethodGet || first.Header.Get("Authorization") != ""
	if sensitive && (req.URL.Scheme != first.URL.Scheme || !strings.EqualFold(req.URL.Host, first.URL.Host)) {
		return fmt.Errorf("refused redirect from %s to another server, %s", first.URL.Host, req.URL.Host)
	}
	return nil
}

// Server returns the server this client talks to.
func (c *Client) Server() Server { return c.server }

// newRequest builds a request to the Bitwarden server itself, with the
// headers the server expects from a client.
func (c *Client) newRequest(ctx context.Context, method, url string, body io.Reader) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, method, url, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", c.userAgent)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Bitwarden-Client-Name", clientName)
	req.Header.Set("Bitwarden-Client-Version", clientVersion)
	req.Header.Set("Device-Type", strconv.Itoa(c.device.Type))
	// Required by send-email-login, which binds the emailed code to the
	// device; Bitwarden's own clients send it on every request.
	req.Header.Set("Device-Identifier", c.device.Identifier)
	return req, nil
}

// do sends req and returns the body of a 2xx response, or an *APIError.
func (c *Client) do(req *http.Request, limit int64) ([]byte, error) {
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, fmt.Errorf("%s %s: %w", req.Method, req.URL.Path, err)
	}
	if int64(len(body)) > limit {
		return nil, fmt.Errorf("%s %s: response larger than %d bytes", req.Method, req.URL.Path, limit)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return nil, parseError(resp.StatusCode, body)
	}
	return body, nil
}

func (c *Client) postForm(ctx context.Context, url string, form url.Values) ([]byte, error) {
	req, err := c.newRequest(ctx, http.MethodPost, url, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
	return c.do(req, maxSmallBody)
}

func (c *Client) postJSON(ctx context.Context, url string, in any) ([]byte, error) {
	data, err := json.Marshal(in)
	if err != nil {
		return nil, err
	}
	req, err := c.newRequest(ctx, http.MethodPost, url, bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	return c.do(req, maxSmallBody)
}

func (c *Client) getAuthorized(ctx context.Context, s *Session, url string, limit int64) ([]byte, error) {
	req, err := c.newRequest(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+s.accessToken)
	return c.do(req, limit)
}
