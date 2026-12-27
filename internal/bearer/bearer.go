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

// Mixed reports whether r carries a cookie named cookieName, any count or
// value, and an Authorization line of the Bearer scheme, any position or
// token: RFC 6750 sec. 2 allows one method per request, and counting each
// credential's carrier rather than its verifier's answer keeps a planted
// cookie or a second header line from choosing the principal.
func Mixed(r *http.Request, cookieName string) bool {
	return len(r.CookiesNamed(cookieName)) > 0 && Sent(r.Header)
}
