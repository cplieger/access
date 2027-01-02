// Package crossorigin is the one cross-origin check every tree serving a
// session cookie runs before an unsafe-method route.
package crossorigin

import (
	"net/http"
	"slices"

	"github.com/cplieger/access/internal/bearer"
	"github.com/cplieger/go/core/urlform"
)

// Guard serves next for a request that proves its origin, and deny for any
// other. A safe method passes. An unsafe one passes on Sec-Fetch-Site
// same-origin; with no Sec-Fetch-Site, on one Origin equal to an origin
// origins answers; with neither header, only on a keyed route and with a
// Bearer credential.
func Guard(next, deny http.Handler, origins func() []urlform.Origin, keyed bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if proven(r, origins, keyed) {
			next.ServeHTTP(w, r)
			return
		}
		deny.ServeHTTP(w, r)
	})
}

// proven is Guard's test, the standard's rule 11.3. Fetch Metadata sec. 2.1
// sends Sec-Fetch-Site on every request a browser makes, so same-site and
// none are refused like cross-site; ParseOrigin canonicalises the Origin, so
// the comparison is RFC 6454 sec. 5's (scheme, host and port). A browser
// attaches no Authorization line by itself and sends one cross-origin only
// after a CORS preflight, so a Bearer request with neither header is a
// client outside a browser; a cookie beside it is Authenticate's refusal.
func proven(r *http.Request, origins func() []urlform.Origin, keyed bool) bool {
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return true
	}
	if site, sent := r.Header["Sec-Fetch-Site"]; sent {
		return slices.Equal(site, []string{"same-origin"})
	}
	if origin, sent := r.Header["Origin"]; sent {
		if len(origin) != 1 {
			return false
		}
		o, err := urlform.ParseOrigin(origin[0])
		return err == nil && slices.Contains(origins(), o)
	}
	return keyed && bearer.Sent(r.Header)
}
