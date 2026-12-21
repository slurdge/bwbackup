package bwclient

import (
	"fmt"
	"net"
	"net/url"
	"strings"

	"github.com/slurdge/bwbackup/pkg/bwarchive"
)

// Server holds the endpoints of a Bitwarden-compatible server.
type Server struct {
	Name        string // short name used in archive file names
	IdentityURL string // no trailing slash
	APIURL      string // no trailing slash
	// IconsURL serves website icons at <IconsURL>/<host>/icon.png.
	IconsURL string
	// WebVaultHost is the host name of the web vault, whose own icon stands
	// for the server.
	WebVaultHost string
}

var (
	// CloudUS is bitwarden.com.
	CloudUS = Server{Name: "bitwarden.com", IdentityURL: "https://identity.bitwarden.com", APIURL: "https://api.bitwarden.com",
		IconsURL: "https://icons.bitwarden.net", WebVaultHost: "vault.bitwarden.com"}
	// CloudEU is bitwarden.eu.
	CloudEU = Server{Name: "bitwarden.eu", IdentityURL: "https://identity.bitwarden.eu", APIURL: "https://api.bitwarden.eu",
		IconsURL: "https://icons.bitwarden.eu", WebVaultHost: "vault.bitwarden.eu"}
)

// The endpoints above are those of bitwarden/clients
// (libs/common/src/platform/services/default-environment.service.ts); a
// self-hosted server serves icons at <base>/icons, as Vaultwarden does.

// ParseServer turns a --server value into endpoints. It accepts "us" (or an
// empty string), "eu", a cloud host name such as vault.bitwarden.com, or the
// base URL of a self-hosted server (Vaultwarden or Bitwarden), whose endpoints
// are then <base>/identity, <base>/api and <base>/icons. Plain http is only
// accepted for this machine (localhost, 127.0.0.0/8, ::1): over a network it
// would expose the API key secret, the password hash and the access token.
func ParseServer(s string) (Server, error) {
	s = strings.TrimSpace(s)
	switch strings.ToLower(s) {
	case "", "us":
		return CloudUS, nil
	case "eu":
		return CloudEU, nil
	}
	if !strings.Contains(s, "://") {
		s = "https://" + s
	}
	u, err := url.Parse(s)
	if err != nil || u.Host == "" {
		return Server{}, fmt.Errorf("invalid server %q: want us, eu or a URL", s)
	}
	if u.Scheme != "https" && u.Scheme != "http" {
		return Server{}, fmt.Errorf("invalid server %q: scheme must be http or https", s)
	}
	if !privateURL(u) {
		return Server{}, fmt.Errorf("invalid server %q: http is only allowed for localhost, use https", s)
	}
	switch strings.ToLower(u.Hostname()) {
	case "bitwarden.com", "vault.bitwarden.com":
		return CloudUS, nil
	case "bitwarden.eu", "vault.bitwarden.eu":
		return CloudEU, nil
	}
	base := strings.TrimRight(u.Scheme+"://"+u.Host+u.Path, "/")
	return Server{
		Name:         strings.ReplaceAll(strings.ToLower(u.Host), ":", "_"),
		IdentityURL:  base + "/identity",
		APIURL:       base + "/api",
		IconsURL:     base + "/icons",
		WebVaultHost: strings.ToLower(u.Hostname()),
	}, nil
}

// privateURL reports whether a request to u is safe from eavesdroppers: it
// uses https, or http to this machine (localhost, 127.0.0.0/8, ::1).
func privateURL(u *url.URL) bool {
	if u.Scheme == "https" {
		return true
	}
	return u.Scheme == "http" && loopbackURL(u)
}

// localHTTPFrom reports whether u, a URL privateURL accepts, is plain http
// (hence to this machine) while origin is elsewhere: a remote server must not
// make this tool send requests to local services. Over https such a request
// fails certificate verification before anything is sent.
func localHTTPFrom(u, origin *url.URL) bool {
	return u.Scheme == "http" && !loopbackURL(origin)
}

// loopbackURL reports whether u names this machine (localhost, 127.0.0.0/8,
// ::1).
func loopbackURL(u *url.URL) bool {
	host := u.Hostname()
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// ServerOf returns the server a backup was taken from, as recorded in its
// archive. Its IconsURL is always empty: the manifest is not authenticated,
// so whoever can alter an archive could otherwise choose where the host names
// of the vault's websites are sent.
func ServerOf(s bwarchive.Server) Server {
	var srv Server
	switch s.Name {
	case CloudUS.Name:
		srv = CloudUS
	case CloudEU.Name:
		srv = CloudEU
	default:
		host := ""
		if u, err := url.Parse(strings.TrimSuffix(s.APIURL, "/api")); err == nil {
			host = strings.ToLower(u.Hostname())
		}
		srv = Server{Name: s.Name, IdentityURL: s.IdentityURL, APIURL: s.APIURL, WebVaultHost: host}
	}
	srv.IconsURL = ""
	return srv
}

func (s Server) archiveInfo() bwarchive.Server {
	return bwarchive.Server{Name: s.Name, IdentityURL: s.IdentityURL, APIURL: s.APIURL}
}
