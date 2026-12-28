package accesshttp

import (
	"html/template"
	"net/http"
	"strings"

	"github.com/cplieger/access/internal/admission"
)

// SecurePages serves next, the app's pages, and answers a browser that asks
// for one over plain HTTP with one sentence and a link to the app's HTTPS
// address, status 403, in place of a page that could sign nobody in. The
// address is the first of account.Service.Origins, never the request's; with
// none set the page says who sets it. Only a GET or HEAD that accepts
// text/html and carries no Authorization header gets the page: any other
// request, an API call among them, reaches next, whose access routes and gate
// rows answer auth_https_required.
func (h *Handler) SecurePages(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r, ca := h.acct.Authenticator().ResolveClient(r)
		if ca.Secure || !asksForPage(r) {
			next.ServeHTTP(w, r)
			return
		}
		_ = admission.Plain(h.acct.Authenticator(), r) // logs a TLS proxy the app does not trust
		address := ""
		if origins := h.acct.Origins(); len(origins) != 0 {
			address = origins[0].String()
		}
		head := w.Header()
		head.Set("Content-Type", "text/html; charset=utf-8")
		head.Set("Cache-Control", "no-store")
		head.Set("Content-Security-Policy", "default-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
		head.Set("Referrer-Policy", "no-referrer")
		head.Set("X-Content-Type-Options", "nosniff")
		w.WriteHeader(http.StatusForbidden)
		if r.Method == http.MethodHead {
			return
		}
		if err := plainPage.Execute(w, address); err != nil {
			h.log().DebugContext(r.Context(), "accesshttp: the page for plain HTTP was not sent whole")
		}
	})
}

// asksForPage reports whether r is a browser opening a page. A browser sends
// no Sec-Fetch-Mode over plain HTTP, so its Accept tells it from a script.
func asksForPage(r *http.Request) bool {
	return (r.Method == http.MethodGet || r.Method == http.MethodHead) && len(r.Header.Values("Authorization")) == 0 &&
		strings.Contains(strings.ToLower(strings.Join(r.Header.Values("Accept"), ",")), "text/html")
}

var plainPage = template.Must(template.New("plain").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width">
<meta name="color-scheme" content="light dark">
<title>This app needs HTTPS</title>
</head>
<body>
<main>
<h1>This app needs HTTPS</h1>
{{if .}}<p>You opened it without encryption. Go to <a href="{{.}}">{{.}}</a>.</p>
{{else}}<p>You opened it without encryption, and its HTTPS address is not set. An admin sets it in the settings of the app.</p>
{{end}}<p>If the address already starts with https, the app does not trust the proxy in front of it: an admin adds that proxy to the trusted ones.</p>
</main>
</body>
</html>
`))
