// Package bearer holds the one test for whether a request carries a Bearer
// credential, so the mixed-credentials refusal and the cross-origin check
// read the same Authorization lines as one, and the one test for a request
// carrying a session cookie beside it.
package bearer

import (
	"net/http"
	"strings"
)

// Sent reports whether h holds an Authorization line of the Bearer scheme,
// in any position and with any token; RFC 9110 sec. 11.1 makes the scheme
// case-insensitive.
func Sent(h http.Header) bool {
	for _, v := range h.Values("Authorization") {
		if scheme, _, _ := strings.Cut(v, " "); strings.EqualFold(scheme, "Bearer") {
			return true
		}
	}
	return false
}

// Mixed reports whether r carries more than one credential: two or more
// Authorization lines, any scheme (RFC 9110 sec. 11.6.2 gives the field one
// value), or a cookie named cookieName, any count or value, beside an
// Authorization line of the Bearer scheme, any position or token. RFC 6750
// sec. 2 allows one method per request, and counting each credential's
// carrier rather than its verifier's answer keeps a planted cookie or a
// second header line from choosing the principal. It reads the cookies'
// names only, and only once a Bearer line is there, so no credential value
// is parsed before the request is admitted.
func Mixed(r *http.Request, cookieName string) bool {
	if n := len(r.Header.Values("Authorization")); n != 1 {
		return n > 1
	}
	return Sent(r.Header) && cookieNamed(r.Header, cookieName)
}

// cookieNamed reports whether h's Cookie lines hold a pair named name,
// reading each pair's name, all of it when it has no "=" as net/http
// reads it, and never its value.
func cookieNamed(h http.Header, name string) bool {
	for _, line := range h.Values("Cookie") {
		for pair := range strings.SplitSeq(line, ";") {
			if n, _, _ := strings.Cut(pair, "="); strings.Trim(n, " \t") == name {
				return true
			}
		}
	}
	return false
}
