package conformance

import (
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesshttp"
	"github.com/cplieger/access/accesstest"
)

// declared reports whether loc's query uses only the markers rt declares:
// each key one of rt.Markers, each value one that marker lists.
func declared(t testing.TB, w *world, route, loc string) bool {
	t.Helper()
	u, err := url.Parse(loc)
	if err != nil {
		t.Fatalf("Location %q: %v", loc, err)
	}
	markers := w.route(t, route).Markers
	for key, vals := range u.Query() {
		i := slices.IndexFunc(markers, func(m accesshttp.Marker) bool { return m.Key == key })
		if i < 0 || len(vals) != 1 || !slices.Contains(markers[i].Values, vals[0]) {
			return false
		}
	}
	return true
}

// TestRedirectRoutesByNavigation follows each redirect route as a browser
// navigation does and reads its Location, never a JSON body, under both
// policies (RFC 6749 sec. 4.1.2 and OpenID Connect Core 1.0 sec. 3.1.2.5
// for the callback; the W3C change-password URL for its well-known route):
// a sign-in returns to its local return path with a session and the flow
// cookie cleared; an identity no account holds, a provider's refusal and a
// callback with no flow cookie each land on the sign-in page with a marker
// the callback declares.
func TestRedirectRoutesByNavigation(t *testing.T) {
	t.Parallel()
	for _, pol := range policies {
		t.Run(pol.name+"/signed_in", func(t *testing.T) {
			t.Parallel()
			w := newWorld(t, pol, options{owner: true})
			idp := w.useIdP(t)
			root := w.user(t, "root@home")
			root.OIDC = access.OIDCIdentity{Issuer: idp.Issuer(), Subject: accesstest.DefaultIdPSubject}
			if err := w.mem.UpdateUser(t.Context(), root); err != nil {
				t.Fatalf("UpdateUser: %v", err)
			}
			b := w.browser(t, cred{})
			cb := b.signIn(t, "/dash?tab=1")
			if cb.status != http.StatusFound || cb.header.Get("Location") != "/dash?tab=1" || cb.header.Get("Content-Type") == "application/json" {
				t.Errorf("callback %d Location %q, want 302 to /dash?tab=1", cb.status, cb.header.Get("Location"))
			}
			if !w.authenticates(t, sessionCred(w.sessionFrom(t, cb))) {
				t.Error("the callback's session does not authenticate")
			}
			if b.holds(w.flowCookieName()) {
				t.Error("the flow cookie outlived the sign-in")
			}
		})
		t.Run(pol.name+"/not_linked", func(t *testing.T) {
			t.Parallel()
			w := newWorld(t, pol, options{owner: true})
			w.useIdP(t)
			loc := w.browser(t, cred{}).signIn(t, "/dash").header.Get("Location")
			want := "/signin?oidc=not_linked"
			if pol.make.SingleUser() {
				want = "/signin?auth_error=" + string(access.CodeInvalidCredentials)
			}
			if loc != want || !declared(t, w, "authOIDCCallback", loc) {
				t.Errorf("Location %q, want %q with declared markers", loc, want)
			}
		})
		t.Run(pol.name+"/provider_refused", func(t *testing.T) {
			t.Parallel()
			w := newWorld(t, pol, options{owner: true})
			w.useIdP(t)
			b := w.browser(t, cred{})
			var out struct {
				URL string `json:"url"`
			}
			b.call(t, "authOIDCStartSignIn", "{}").decode(t, &out)
			if !b.holds(w.flowCookieName()) {
				t.Fatal("the start set no flow cookie")
			}
			u, _ := url.Parse(out.URL)
			cb, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, origin+"/api/auth/oidc/callback?error=access_denied&state="+url.QueryEscape(u.Query().Get("state")), http.NoBody)
			a := b.send(t, cb)
			loc := a.header.Get("Location")
			if a.status != http.StatusFound || !strings.HasPrefix(loc, "/signin?auth_error=") || !declared(t, w, "authOIDCCallback", loc) {
				t.Errorf("callback %d Location %q, want 302 to /signin with a declared auth_error", a.status, loc)
			}
			if b.holds(w.flowCookieName()) {
				t.Error("the refused flow kept its cookie")
			}
		})
		t.Run(pol.name+"/state_lost", func(t *testing.T) {
			t.Parallel()
			w := newWorld(t, pol, options{owner: true})
			w.useIdP(t)
			r, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, origin+"/api/auth/oidc/callback?code=x&state=y", http.NoBody)
			a := w.browser(t, cred{}).send(t, r)
			want := "/signin?auth_error=" + string(access.CodeOIDCStateLost)
			if loc := a.header.Get("Location"); a.status != http.StatusFound || loc != want || !declared(t, w, "authOIDCCallback", loc) {
				t.Errorf("callback %d Location %q, want 302 to %s", a.status, loc, want)
			}
		})
		t.Run(pol.name+"/change_password", func(t *testing.T) {
			t.Parallel()
			w := newWorld(t, pol, options{owner: true})
			r, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, origin+"/.well-known/change-password", http.NoBody)
			a := w.browser(t, cred{}).send(t, r)
			if loc := a.header.Get("Location"); a.status != http.StatusFound || loc != "/account/password" {
				t.Errorf("change-password %d Location %q, want 302 to /account/password", a.status, loc)
			}
		})
	}
}
