package bwclient

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"

	"github.com/slurdge/bwbackup/pkg/bwarchive"
)

// maxAttachment is the largest attachment downloaded: what an archive accepts
// to read back. Bitwarden itself stores at most 500 MB. A variable for tests.
var maxAttachment int64 = bwarchive.MaxFileSize

// Sync returns the whole vault exactly as the server sent it (still
// encrypted), so that a backup stays readable by future versions of this
// tool even if the format grows.
func (c *Client) Sync(ctx context.Context, s *Session) ([]byte, error) {
	body, err := c.getAuthorized(ctx, s, c.server.APIURL+"/sync?excludeDomains=true", maxSyncBody)
	if err != nil {
		return nil, fmt.Errorf("sync: %w", err)
	}
	return body, nil
}

// VaultSummary is the small part of a sync response needed to take a backup.
// The JSON decoder matches names case-insensitively, which covers both
// Vaultwarden (PascalCase) and bitwarden.com (camelCase).
type VaultSummary struct {
	Profile struct {
		ID            string `json:"id"`
		Email         string `json:"email"`
		Organizations []struct {
			ID string `json:"id"`
		} `json:"organizations"`
	} `json:"profile"`
	Folders     []json.RawMessage `json:"folders"`
	Collections []json.RawMessage `json:"collections"`
	Ciphers     []struct {
		ID          string           `json:"id"`
		Attachments []AttachmentInfo `json:"attachments"`
	} `json:"ciphers"`
}

// AttachmentInfo locates one attachment of a cipher.
type AttachmentInfo struct {
	CipherID string `json:"-"`
	ID       string `json:"id"`
	URL      string `json:"url"`
}

// ParseVaultSummary extracts a VaultSummary from a sync response.
func ParseVaultSummary(syncJSON []byte) (*VaultSummary, error) {
	var v VaultSummary
	if err := json.Unmarshal(syncJSON, &v); err != nil {
		return nil, fmt.Errorf("sync: invalid response: %w", err)
	}
	if v.Profile.Email == "" {
		return nil, fmt.Errorf("sync: the response has no profile email")
	}
	return &v, nil
}

// Attachments lists every attachment in the vault.
func (v *VaultSummary) Attachments() []AttachmentInfo {
	var out []AttachmentInfo
	for _, c := range v.Ciphers {
		for _, a := range c.Attachments {
			a.CipherID = c.ID
			out = append(out, a)
		}
	}
	return out
}

// DownloadAttachment fetches an attachment's encrypted bytes into a new
// temporary file, positioned at its start. The caller must close and remove
// it. Bitwarden hands out a short-lived download URL (often on another host,
// such as Azure storage), so the URL from the sync response is only a
// fallback; the access token is never sent to the download URL.
func (c *Client) DownloadAttachment(ctx context.Context, s *Session, a AttachmentInfo) (*os.File, error) {
	link := a.URL
	meta, err := c.getAuthorized(ctx, s,
		c.server.APIURL+"/ciphers/"+url.PathEscape(a.CipherID)+"/attachment/"+url.PathEscape(a.ID), maxSmallBody)
	if err == nil {
		var r struct {
			URL string `json:"url"`
		}
		if json.Unmarshal(meta, &r) == nil && r.URL != "" {
			link = r.URL
		}
	} else if link == "" {
		return nil, err
	}
	if link == "" {
		return nil, fmt.Errorf("no download URL")
	}
	u, err := url.Parse(link)
	if err != nil {
		return nil, fmt.Errorf("invalid download URL: %w", err)
	}
	base, err := url.Parse(c.server.APIURL)
	if err != nil {
		return nil, err
	}
	if !u.IsAbs() { // Vaultwarden may return a path relative to the server
		u = base.ResolveReference(u)
	}
	// The query string is often a signed access token.
	if !privateURL(u) || localHTTPFrom(u, base) {
		return nil, fmt.Errorf("refused download URL on %s: not https", u.Host)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", c.userAgent)
	resp, err := c.http.Do(req)
	if err != nil {
		// The URL's query string is often a signed access token: keep it out
		// of logs and of the archive manifest.
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return nil, fmt.Errorf("download from %s: %w", u.Host, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, maxSmallBody))
		return nil, parseError(resp.StatusCode, body)
	}

	f, err := os.CreateTemp("", "bwbackup-attachment-*")
	if err != nil {
		return nil, err
	}
	n, err := io.Copy(f, io.LimitReader(resp.Body, maxAttachment+1))
	if err == nil && n > maxAttachment {
		err = fmt.Errorf("download from %s: larger than %d bytes", u.Host, maxAttachment)
	}
	if err == nil {
		_, err = f.Seek(0, io.SeekStart)
	}
	if err != nil {
		f.Close()
		os.Remove(f.Name())
		return nil, err
	}
	return f, nil
}
