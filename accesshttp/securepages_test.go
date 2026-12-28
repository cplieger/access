package accesshttp

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/cplieger/access/account"
)

// SecurePages answers a browser that opens a page over plain HTTP, with the
// app's own address and nothing of the request's, and nobody else.
func TestSecurePages(t *testing.T) {
	t.Parallel()
	const address = "https://app.example:8443"
	browser := http.Header{"Accept": {"text/html,application/xhtml+xml,*/*;q=0.8"}}
	withKey := browser.Clone()
	withKey.Set("Authorization", "Bearer ak_x")
	for name, tc := range map[string]struct {
		rules  func(*account.Rules)
		head   http.Header
		method string
		url    string
		page   bool   // the page for plain HTTP, else the app's own
		holds  string // in the page
	}{
		"browser":              {rules: func(r *account.Rules) { r.HTTPSOrigin = address }, head: browser, page: true, holds: `<a href="` + address + `">`},
		"browser_proxy_origin": {rules: func(r *account.Rules) { r.Origins = []string{address} }, head: browser, page: true, holds: `<a href="` + address + `">`},
		"browser_no_address":   {head: browser, page: true, holds: "An admin sets it"},
		"head":                 {head: browser, method: http.MethodHead, page: true},
		"over_tls":             {head: browser, url: "https://evil.example/library"},
		"script":               {head: http.Header{"Accept": {"*/*"}}},
		"no_accept":            {head: http.Header{}},
		"api_key":              {head: withKey},
		"write":                {head: browser, method: http.MethodPost},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t, envOptions{rules: tc.rules})
			reached := false
			h := e.h.SecurePages(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached = true }))
			method, url := tc.method, tc.url
			if method == "" {
				method = http.MethodGet
			}
			if url == "" {
				url = "http://evil.example/library?next=//evil.example"
			}
			r := httptest.NewRequest(method, url, http.NoBody)
			r.Header = tc.head.Clone()
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if reached == tc.page {
				t.Fatalf("the app's page served %t, want %t", reached, !tc.page)
			}
			if !tc.page {
				return
			}
			if w.Code != http.StatusForbidden || w.Header().Get("Cache-Control") != "no-store" || !strings.Contains(w.Header().Get("Content-Security-Policy"), "default-src 'none'") {
				t.Errorf("status %d, headers %v", w.Code, w.Header())
			}
			body := w.Body.String()
			if method == http.MethodHead != (body == "") || !strings.Contains(body, tc.holds) || strings.Contains(body, "evil") {
				t.Errorf("body %q, want %q and nothing of the request", body, tc.holds)
			}
		})
	}
}
