package accesshttp

import (
	"net/http"
	"net/url"
	"slices"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/go/core/errcode"
	"github.com/cplieger/go/core/sealed"
)

// RFC 6749 §10.12 binds the callback to the browser's flow state: a callback
// that finds no flow cookie it can open, whether absent, sealed under
// another key, truncated or expired, has no flow to finish, so it lands on
// SignInPath with auth_oidc_state_lost and clears the cookie; a good cookie
// answered with another flow's state keeps auth_oidc_failed and the cookie.
// Every auth_error the callback writes is one its descriptor declares.
func TestCallbackStateLost(t *testing.T) {
	foreign, err := sealed.NewEphemeral().SealAtRest("access/oidc-flow", []byte("x"))
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	for _, tc := range []struct {
		name    string
		cookie  func(value string) string // "" sends no flow cookie
		state   func(state string) string
		want    errcode.Code
		cleared bool
	}{
		{"no_cookie", func(string) string { return "" }, keep, access.CodeOIDCStateLost, true},
		{"another_key", func(string) string { return foreign }, keep, access.CodeOIDCStateLost, true},
		{"truncated", func(v string) string { return v[:len(v)/2] }, keep, access.CodeOIDCStateLost, true},
		{"state_mismatch", keep, func(string) string { return "another-flow" }, access.CodeOIDCFailed, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, envOptions{})
			idp := e.useIdP(t, accesstest.IdPOptions{}, nil)
			b := newBrowser(t)
			cb := authorize(t, idp, e.startSignIn(t, b, "/home"))
			i := slices.IndexFunc(b.jar.Cookies(b.app), func(c *http.Cookie) bool { return c.Name == e.flowCookieName() })
			if i < 0 {
				t.Fatal("the start set no flow cookie")
			}
			flow := b.jar.Cookies(b.app)[i]
			q := cb.URL.Query()
			q.Set("state", tc.state(q.Get("state")))
			r := get(e.route(t, routeOIDCCallback), q.Encode())
			if v := tc.cookie(flow.Value); v != "" {
				r.AddCookie(&http.Cookie{Name: flow.Name, Value: v})
			}
			w := do(e.route(t, routeOIDCCallback), r)
			loc, err := url.Parse(location(t, w))
			if err != nil {
				t.Fatal(err)
			}
			got := loc.Query().Get(markerError)
			if loc.Path != "/signin" || got != string(tc.want) {
				t.Errorf("Location %s, want /signin?auth_error=%s", loc, tc.want)
			}
			if fc := cookieNamed(w, flow.Name); tc.cleared != (fc != nil && fc.MaxAge < 0) || (!tc.cleared && fc != nil) {
				t.Errorf("flow cookie %v, want cleared %t and otherwise untouched", fc, tc.cleared)
			}
			if !declaresMarker(e.route(t, routeOIDCCallback).Descriptor, markerError, got) {
				t.Errorf("auth_error=%s is not one of the callback's declared markers", got)
			}
		})
	}
}

// TestCallbackMarkersDeclared: the callback's descriptor declares each oidc
// outcome it redirects with and, under auth_error, every code it answers.
func TestCallbackMarkersDeclared(t *testing.T) {
	e := newEnv(t, envOptions{})
	d := e.route(t, routeOIDCCallback).Descriptor
	want := map[string][]string{
		markerOIDC:  {oidcConfirmed, oidcLink, oidcNotLinked, oidcSteppedUp},
		markerError: reasonStrings(d.Codes),
	}
	if len(d.Markers) != len(want) {
		t.Fatalf("markers %v, want keys %v", d.Markers, want)
	}
	for _, m := range d.Markers {
		if !slices.Equal(m.Values, want[m.Key]) {
			t.Errorf("marker %s = %v, want %v", m.Key, m.Values, want[m.Key])
		}
	}
	if !slices.Contains(d.Codes, access.CodeOIDCStateLost) {
		t.Errorf("callback codes %v lack %s", d.Codes, access.CodeOIDCStateLost)
	}
}

func keep(s string) string { return s }

func declaresMarker(d Descriptor, key, value string) bool {
	return slices.ContainsFunc(d.Markers, func(m Marker) bool { return m.Key == key && slices.Contains(m.Values, value) })
}
