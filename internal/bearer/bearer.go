// Package bearer holds the one test for whether a request carries a Bearer
// credential, so the mixed-credentials refusal and the cross-origin check
// read the same Authorization lines as one.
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
