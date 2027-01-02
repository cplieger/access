package crossorigin

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/cplieger/go/core/urlform"
)

func mustOrigin(t *testing.T, raw string) urlform.Origin {
	t.Helper()
	o, err := urlform.ParseOrigin(raw)
	if err != nil {
		t.Fatalf("ParseOrigin(%q): %v", raw, err)
	}
	return o
}

// TestGuardExactOrigin follows the standard's rule 11.3: an unsafe request
// passes on Sec-Fetch-Site same-origin (Fetch Metadata Request Headers sec.
// 2.1) or, with no Sec-Fetch-Site, on an Origin equal to a configured origin
// as RFC 6454 sec. 5 compares them (scheme, host and port, the default port
// elided); a request with neither header passes only as a Bearer credential
// on a route that authenticates one (RFC 6750 sec. 2.1), which a browser
// attaches to no request by itself.
func TestGuardExactOrigin(t *testing.T) {
	t.Parallel()
	configured := []urlform.Origin{mustOrigin(t, "https://app.example"), mustOrigin(t, "https://192.0.2.10:8443")}
	bearer := map[string][]string{"Authorization": {"Bearer ak_test-key"}}
	for _, tc := range []struct {
		name    string
		method  string
		headers map[string][]string
		keyed   bool
		none    bool // no configured origin
		want    bool
	}{
		{name: "neither", method: http.MethodPost},
		{name: "neither_keyed_route", method: http.MethodPost, keyed: true},
		{name: "neither_cookie", method: http.MethodPost, keyed: true, headers: map[string][]string{"Cookie": {"session=v"}}},
		{name: "neither_bearer", method: http.MethodPost, keyed: true, headers: bearer, want: true},
		{name: "neither_bearer_lowercase", method: http.MethodPost, keyed: true, headers: map[string][]string{"Authorization": {"bearer ak_test-key"}}, want: true},
		{name: "neither_bearer_public_route", method: http.MethodPost, headers: bearer},
		{name: "neither_basic", method: http.MethodPost, keyed: true, headers: map[string][]string{"Authorization": {"Basic dTpw"}}},
		{name: "same_origin", method: http.MethodPost, headers: map[string][]string{"Sec-Fetch-Site": {"same-origin"}}, want: true},
		{name: "same_origin_any_origin", method: http.MethodPost, headers: map[string][]string{"Sec-Fetch-Site": {"same-origin"}, "Origin": {"https://evil.example"}}, want: true},
		{name: "same_site", method: http.MethodPost, headers: map[string][]string{"Sec-Fetch-Site": {"same-site"}, "Origin": {"https://app.example"}}},
		{name: "fetch_site_none", method: http.MethodPost, headers: map[string][]string{"Sec-Fetch-Site": {"none"}}},
		{name: "cross_site", method: http.MethodPost, headers: map[string][]string{"Sec-Fetch-Site": {"cross-site"}}},
		{name: "fetch_site_empty", method: http.MethodPost, headers: map[string][]string{"Sec-Fetch-Site": {""}}},
		{name: "fetch_site_twice", method: http.MethodPost, headers: map[string][]string{"Sec-Fetch-Site": {"same-origin", "cross-site"}}},
		{name: "cross_site_bearer", method: http.MethodPost, keyed: true, headers: map[string][]string{"Sec-Fetch-Site": {"cross-site"}, "Authorization": {"Bearer ak_test-key"}}},
		{name: "origin_configured", method: http.MethodPost, headers: map[string][]string{"Origin": {"https://app.example"}}, want: true},
		{name: "origin_default_port", method: http.MethodPost, headers: map[string][]string{"Origin": {"https://app.example:443"}}, want: true},
		{name: "origin_case_folded", method: http.MethodPost, headers: map[string][]string{"Origin": {"HTTPS://APP.EXAMPLE"}}, want: true},
		{name: "origin_second_configured", method: http.MethodPost, headers: map[string][]string{"Origin": {"https://192.0.2.10:8443"}}, want: true},
		{name: "origin_http_scheme", method: http.MethodPost, headers: map[string][]string{"Origin": {"http://app.example"}}},
		{name: "origin_other_port", method: http.MethodPost, headers: map[string][]string{"Origin": {"https://app.example:8443"}}},
		{name: "origin_other_host", method: http.MethodPost, headers: map[string][]string{"Origin": {"https://evil.example"}}},
		{name: "origin_subdomain", method: http.MethodPost, headers: map[string][]string{"Origin": {"https://sub.app.example"}}},
		{name: "origin_null", method: http.MethodPost, headers: map[string][]string{"Origin": {"null"}}},
		{name: "origin_with_path", method: http.MethodPost, headers: map[string][]string{"Origin": {"https://app.example/x"}}},
		{name: "origin_twice", method: http.MethodPost, headers: map[string][]string{"Origin": {"https://app.example", "https://evil.example"}}},
		{name: "origin_foreign_bearer", method: http.MethodPost, keyed: true, headers: map[string][]string{"Origin": {"https://evil.example"}, "Authorization": {"Bearer ak_test-key"}}},
		{name: "origin_with_none_configured", method: http.MethodPost, none: true, headers: map[string][]string{"Origin": {"https://app.example"}}},
		{name: "same_origin_with_none_configured", method: http.MethodPost, none: true, headers: map[string][]string{"Sec-Fetch-Site": {"same-origin"}}, want: true},
		{name: "put_neither", method: http.MethodPut},
		{name: "patch_neither", method: http.MethodPatch},
		{name: "delete_neither", method: http.MethodDelete},
		{name: "get_cross_site", method: http.MethodGet, headers: map[string][]string{"Sec-Fetch-Site": {"cross-site"}}, want: true},
		{name: "head_neither", method: http.MethodHead, want: true},
		{name: "options_neither", method: http.MethodOptions, want: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			origins := func() []urlform.Origin { return configured }
			if tc.none {
				origins = func() []urlform.Origin { return nil }
			}
			var served, denied bool
			next := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { served = true })
			deny := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { denied = true })
			r := httptest.NewRequest(tc.method, "https://app.example/write", nil)
			for k, vs := range tc.headers {
				for _, v := range vs {
					r.Header.Add(k, v)
				}
			}
			Guard(next, deny, origins, tc.keyed).ServeHTTP(httptest.NewRecorder(), r)
			if served != tc.want || denied == tc.want {
				t.Errorf("served %t denied %t, want served %t", served, denied, tc.want)
			}
		})
	}
}
