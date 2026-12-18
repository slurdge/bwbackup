package favicon

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// ErrNoIcon means the icons server answered, without an icon bwbackup can
// use: none found, an error page, or an image format it cannot decode. It is
// worth asking again only on request, unlike a failure to reach the server.
var ErrNoIcon = errors.New("no icon")

// Result is the outcome of fetching one host's icon: a PNG, or an error.
type Result struct {
	PNG []byte
	Err error
}

// Fetcher gets icons from a Bitwarden icons server.
type Fetcher struct {
	// BaseURL is the icons server, e.g. https://icons.bitwarden.net; the icon
	// of a host is at <BaseURL>/<host>/icon.png.
	BaseURL   string
	UserAgent string
	Client    *http.Client // nil: a client with timeouts
}

const (
	concurrency = 8
	maxBody     = 1 << 20 // larger is not an icon
)

// defaultClient waits up to 30 s for an answer: the Bitwarden icons server
// fetches unknown sites on demand, and its CDN gives up (503) after 15 s.
var defaultClient = &http.Client{
	Timeout: 60 * time.Second,
	Transport: &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		MaxIdleConnsPerHost:   concurrency,
	},
}

// FetchAll fetches the icons of hosts, a few at a time, and returns a
// Result for each host.
func (f Fetcher) FetchAll(ctx context.Context, hosts []string) map[string]Result {
	out := make(map[string]Result, len(hosts))
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, concurrency)
	for _, h := range hosts {
		wg.Go(func() {
			sem <- struct{}{}
			defer func() { <-sem }()
			png, err := f.Fetch(ctx, h)
			mu.Lock()
			out[h] = Result{png, err}
			mu.Unlock()
		})
	}
	wg.Wait()
	return out
}

// Fetch returns the icon of a host as a PNG of at most MaxSize pixels. Any
// answer but a usable image is ErrNoIcon, except 429 (too many requests);
// other errors mean the server could not be reached.
func (f Fetcher) Fetch(ctx context.Context, host string) ([]byte, error) {
	u := strings.TrimRight(f.BaseURL, "/") + "/" + url.PathEscape(host) + "/icon.png"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	if f.UserAgent != "" {
		req.Header.Set("User-Agent", f.UserAgent)
	}
	c := f.Client
	if c == nil {
		c = defaultClient
	}
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusTooManyRequests:
		return nil, fmt.Errorf("%s: %s", host, resp.Status)
	case resp.StatusCode != http.StatusOK:
		return nil, fmt.Errorf("%s: %s: %w", host, resp.Status, ErrNoIcon)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxBody {
		return nil, fmt.Errorf("%s: larger than %d bytes: %w", host, maxBody, ErrNoIcon)
	}
	png, err := Normalize(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %v: %w", host, err, ErrNoIcon)
	}
	return png, nil
}
