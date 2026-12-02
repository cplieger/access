package accesshttp

import (
	"net/http"
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"

	"github.com/cplieger/access"
)

// countingClient answers the client 203.0.113.n on its nth call, so a
// reader that resolves again reads another address.
func countingClient(calls *atomic.Int32) func(*http.Request) access.ClientAddr {
	return func(*http.Request) access.ClientAddr {
		n := calls.Add(1)
		return access.ClientAddr{Peer: netip.MustParseAddr("10.0.0.1"), Forwarded: netip.AddrFrom4([4]byte{203, 0, 113, byte(n)}), Via: access.ViaProxy, Secure: true}
	}
}

// RFC 7239 §5.2 and access.Config.ClientAddr: one request has one client.
// A mounted route resolves it once, and the guard, account's Client, the
// limiter, the session's last IP, the audit event and the app's
// ErrorWriter all read that one answer.
func TestHandlerResolvesClientOnce(t *testing.T) {
	const first = "203.0.113.1"
	for _, tc := range []struct {
		name      string
		route     string
		body      func(t *testing.T) string
		session   bool
		crossSite bool
		status    int
		audit     bool
	}{
		{name: "sign_in", route: "authLoginPassword", body: func(t *testing.T) string { return signInBody(t, "alice") }, status: http.StatusOK, audit: true},
		{name: "wrong_password", route: "authLoginPassword", body: func(t *testing.T) string {
			return jsonBody(t, LoginRequest{Username: "alice", Password: "not-the-password-at-all"})
		}, status: http.StatusUnauthorized, audit: true},
		{name: "session_route", route: "authMe", session: true, status: http.StatusOK},
		{name: "cross_origin", route: "authLogout", session: true, crossSite: true, status: http.StatusForbidden},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			var seen []string
			e := newEnv(t, envOptions{
				authn: func(_ *env, c *access.Config) { c.ClientAddr = countingClient(&calls) },
				writer: func(e *env) access.ErrorWriter {
					return func(w http.ResponseWriter, r *http.Request, ae access.Error) {
						seen = append(seen, "errors="+e.authn.ClientAddr(r).IP().String())
						e.errs.add(ae)
						w.WriteHeader(ae.Status)
					}
				},
			})
			e.createUser(t, "alice", access.RoleUser)
			var cookies []*http.Cookie
			if tc.session {
				cookies = append(cookies, e.sessionCookie(t, "alice"))
			}
			body := ""
			if tc.body != nil {
				body = tc.body(t)
			}
			r := e.post(t, tc.route, body, cookies...)
			if tc.crossSite {
				r.Header.Set("Sec-Fetch-Site", "cross-site")
			}
			calls.Store(0)
			w := do(e.route(t, tc.route), r)
			if w.Code != tc.status {
				t.Fatalf("status %d, errors %+v, want %d", w.Code, e.errs.all(), tc.status)
			}
			for _, s := range seen {
				if s != "errors="+first {
					t.Errorf("%s, want %s", s, first)
				}
			}
			if events := e.audits.all(); tc.audit && (len(events) != 1 || events[0].IP != first) {
				t.Errorf("audit %+v, want one event from %s", events, first)
			}
			if ips := e.lastIPs(t, "alice"); slices.ContainsFunc(ips, func(ip string) bool { return ip != "" && ip != first }) {
				t.Errorf("session LastIPs %v, want only %s", ips, first)
			}
			if n := calls.Load(); n != 1 {
				t.Errorf("resolver called %d times, want 1", n)
			}
		})
	}
}
