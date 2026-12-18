// Package favicon finds the website icon Bitwarden shows for a login item,
// fetches it from a Bitwarden icons server, and turns it into a small PNG.
package favicon

import (
	"net/url"
	"strings"
)

// Host returns the host name whose icon Bitwarden shows for a login item
// whose first URI is uri, or "" when it shows none. It follows buildCipherIcon
// (bitwarden/clients libs/common/src/vault/icon/build-cipher-icon.ts):
//   - app URIs (androidapp://, iosapp://) have no icon;
//   - a URI without "://" but with a "." is taken as http://<uri>;
//   - otherwise only a URI starting with "http" and holding a "." has one.
//
// Tor and I2P hosts have none. Bitwarden tests the end of the whole URI, so
// that http://x.onion/ would still be sent to the icons server; this tests the
// host name, so that no such host ever is.
func Host(uri string) string {
	if uri == "" || strings.HasPrefix(uri, "androidapp://") || strings.HasPrefix(uri, "iosapp://") {
		return ""
	}
	switch {
	case !strings.Contains(uri, "://") && strings.Contains(uri, "."):
		uri = "http://" + uri
	case !strings.HasPrefix(uri, "http") || !strings.Contains(uri, "."):
		return ""
	}
	u, err := url.Parse(strings.TrimSpace(uri))
	if err != nil {
		return ""
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if host == "" || strings.HasSuffix(host, ".onion") || strings.HasSuffix(host, ".i2p") {
		return ""
	}
	return host
}
