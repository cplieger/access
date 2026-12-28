package accesshttp

import (
	"net/http"
	"net/url"
	"strconv"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
)

// The standard's rule 11.3, with Fetch Metadata Request Headers sec. 2.1
// and RFC 6454 sec. 5: an unsafe auth route admits Sec-Fetch-Site
// same-origin, or with no Sec-Fetch-Site an Origin equal to
// Rules.HTTPSOrigin or one of Rules.Origins, and refuses every other
// request, one with neither header included, but an authenticating
// route's Bearer key, which no browser attaches by itself.
func TestExactOriginMounted(t *testing.T) {
	const ipOrigin = "https://192.0.2.10:8443"
	e := newEnv(t, envOptions{
		rules: func(r *account.Rules) {
			r.HTTPSOrigin, r.Origins, r.Scopes = ipOrigin, []string{testOrigin}, []string{scopeKeysName}
		},
		edit: func(cfg *account.Config) { cfg.CreateKeysScope = scopeKeysName },
	})
	e.createUser(t, "alice@home", access.RoleUser)
	e.createUser(t, "root@home", access.RoleAdmin)
	cookie := e.sessionCookie(t, "alice@home")
	key := e.mintKey(t, "root@home", account.NewKey{Label: "cli", Scopes: []string{scopeKeysName}})
	type target struct {
		route, path, body string
		creds             func(*http.Request)
	}
	profile := target{route: "authProfile", body: jsonBody(t, ProfileRequest{DisplayName: "Alice"}), creds: func(r *http.Request) { r.AddCookie(cookie) }}
	login := target{route: "authLoginPassword", body: jsonBody(t, LoginRequest{Username: "alice@home", Password: testPassword}), creds: func(*http.Request) {}}
	keyRename := target{
		route: "authKeyRename", path: "/api/auth/apikeys/" + strconv.FormatInt(key.Key.ID, 10) + "/rename",
		body: jsonBody(t, NameRequest{Name: "renamed@home"}), creds: func(r *http.Request) { withBearer(r, key.Plaintext) },
	}
	loginWithKey := login
	loginWithKey.creds = func(r *http.Request) { withBearer(r, key.Plaintext) }
	cases := []struct {
		name     string
		target   target
		site     string // "" sends no Sec-Fetch-Site
		origin   string // "" sends no Origin
		admitted bool
	}{
		{"cookie_neither", profile, "", "", false},
		{"cookie_origin_http", profile, "", "http://app.example.com", false},
		{"cookie_origin_other_port", profile, "", "https://app.example.com:444", false},
		{"cookie_origin_foreign", profile, "", evilOrigin, false},
		{"cookie_same_site", profile, "same-site", testOrigin, false},
		{"cookie_none", profile, "none", testOrigin, false},
		{"cookie_cross_site", profile, "cross-site", evilOrigin, false},
		{"cookie_same_origin", profile, "same-origin", testOrigin, true},
		{"cookie_origin_listed", profile, "", testOrigin, true},
		{"cookie_origin_default_port", profile, "", "https://app.example.com:443", true},
		{"cookie_origin_https_address", profile, "", ipOrigin, true},
		{"sign_in_neither", login, "", "", false},
		{"sign_in_origin_http", login, "", "http://app.example.com", false},
		{"sign_in_none", login, "none", testOrigin, false},
		{"sign_in_same_origin", login, "same-origin", testOrigin, true},
		{"sign_in_origin_listed", login, "", testOrigin, true},
		{"sign_in_key_neither", loginWithKey, "", "", false},
		{"key_neither", keyRename, "", "", true},
		{"key_cross_site", keyRename, "cross-site", evilOrigin, false},
		{"key_origin_foreign", keyRename, "", evilOrigin, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rt := e.route(t, tc.target.route)
			r := request(rt, tc.target.body)
			if tc.target.path != "" {
				r = requestAt(testOrigin, tc.target.path, rt, tc.target.body)
			}
			tc.target.creds(r)
			r.Header.Del("Sec-Fetch-Site")
			r.Header.Del("Origin")
			if tc.site != "" {
				r.Header.Set("Sec-Fetch-Site", tc.site)
			}
			if tc.origin != "" {
				r.Header.Set("Origin", tc.origin)
			}
			before := len(e.errs.all())
			w := do(rt, r)
			errs := e.errs.all()[before:]
			refused := w.Code == http.StatusForbidden && len(errs) == 1 && errs[0].Code == access.CodeCrossOrigin
			if want := specNamed(t, rt.Name).success; tc.admitted && w.Code != want {
				t.Errorf("status %d errors %+v, want %d", w.Code, errs, want)
			}
			if !tc.admitted && !refused {
				t.Errorf("status %d errors %+v, want 403 auth_cross_origin", w.Code, errs)
			}
			if !tc.admitted && w.Header().Get("Set-Cookie") != "" {
				t.Errorf("Set-Cookie %q on a refused request", w.Header().Get("Set-Cookie"))
			}
		})
	}
}

// The standard's rule 11.3 and 1.10: the single sign-on callback, a GET,
// is the one cross-site request accepted; it never answers
// auth_cross_origin.
func TestCallbackAcceptedCrossSite(t *testing.T) {
	e := newEnv(t, envOptions{})
	rt := e.route(t, routeOIDCCallback)
	r := get(rt, "code=c&state=s")
	r.Header.Set("Sec-Fetch-Site", "cross-site")
	r.Header.Set("Origin", evilOrigin)
	w := do(rt, r)
	loc, err := url.Parse(w.Header().Get("Location"))
	if w.Code != http.StatusFound || err != nil {
		t.Fatalf("status %d Location %q, want a redirect", w.Code, w.Header().Get("Location"))
	}
	if got := loc.Query().Get(markerError); got == string(access.CodeCrossOrigin) {
		t.Errorf("auth_error %q, want the callback's own outcome", got)
	}
}
