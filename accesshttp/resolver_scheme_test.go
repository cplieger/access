package accesshttp

import (
	"net/http"
	"net/netip"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
)

// RFC 9110 sec. 4.2.2: a request the client sent over "http" crossed the
// network in clear. Through a trusted proxy that reaches the app over TLS
// and says X-Forwarded-Proto: http, httpserver's Ports.Visitor reads it plain,
// so a sign-in is refused before its body is read and the temporary
// password it carried is neither verified nor spent.
func TestProxySchemeRefusesPlainSignIn(t *testing.T) {
	t.Parallel()
	resolver := func(_ *env, c *access.Config) {
		c.Cookie = access.CookieConfig{Name: "app_session"}
		c.ClientAddr = func(*http.Request) access.ClientAddr {
			return access.ClientAddr{Peer: netip.MustParseAddr("192.0.2.1"), Forwarded: netip.MustParseAddr("203.0.113.9")}
		}
	}
	e := newEnv(t, envOptions{authn: resolver})
	e.createUser(t, "root@home", adminRights)
	e.createUser(t, "alice@home", userRights)
	alice := e.user(t, "alice@home")
	issued, err := e.svc.SetTemporaryPassword(t.Context(), account.OutOfBand("cli"), alice.ID, account.TemporaryPasswordOptions{})
	if err != nil {
		t.Fatalf("SetTemporaryPassword = %v", err)
	}
	rt := e.route(t, "authLoginPassword")
	r := requestAt(testOrigin, rt.Path, rt, jsonBody(t, LoginRequest{Username: "alice@home", Password: issued.Password.Reveal()}))
	r.Header.Set("X-Forwarded-Proto", "http")
	if r.TLS == nil {
		t.Fatal("the request reached the app without TLS, want the proxy's TLS hop")
	}
	held, _, err := e.mem.TemporaryPasswordByUserID(t.Context(), alice.ID)
	if err != nil {
		t.Fatalf("TemporaryPasswordByUserID: %v", err)
	}
	before := len(e.errs.all())
	w := do(rt, r)
	e.requireStatus(t, w, http.StatusForbidden)
	if errs := e.errs.all()[before:]; len(errs) != 1 || errs[0].Code != access.CodeHTTPSRequired || errs[0].Reason != "" {
		t.Errorf("errors = %+v, want one auth_https_required with no reason", errs)
	}
	if rec, found, err := e.mem.TemporaryPasswordByUserID(t.Context(), alice.ID); err != nil || !found || !rec.Hash.Equal(held.Hash) {
		t.Errorf("alice's temporary password after a plain entry: found %t, %v; want it untouched", found, err)
	}
}
