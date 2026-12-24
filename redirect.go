package access

import (
	"net/url"
	"strings"
)

// maxRedirectURILength is the largest path, in bytes, ValidateRedirectURI
// returns.
const maxRedirectURILength = 2048

// ValidateRedirectURI returns uri when it is a safe relative path of at most
// 2048 bytes holding no ASCII control byte (0x00 to 0x1F, 0x7F) anywhere, its
// fragment included, and "/" otherwise.
func ValidateRedirectURI(uri string) string {
	if uri == "/" || len(uri) > maxRedirectURILength {
		return "/"
	}
	if len(uri) < 2 || uri[0] != '/' || uri[1] == '/' || uri[1] == '\\' {
		return "/"
	}
	if strings.Contains(uri, "://") {
		return "/"
	}
	if strings.Contains(uri, "\\") {
		return "/"
	}
	// url.Parse refuses control bytes only before the '#'.
	if strings.ContainsFunc(uri, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		return "/"
	}
	u, err := url.Parse(uri)
	if err != nil || u.Scheme != "" || u.Host != "" || u.Opaque != "" {
		return "/"
	}
	return uri
}
