package accesshttp

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/go/core/urlform"
)

// countingClient answers the client 203.0.113.n on its nth call, so a
// reader that resolves again reads another address.
func countingClient(calls *atomic.Int32) func(*http.Request) access.ClientAddr {
	return func(*http.Request) access.ClientAddr {
		n := calls.Add(1)
		return access.ClientAddr{Peer: netip.MustParseAddr("10.0.0.1"), Forwarded: netip.AddrFrom4([4]byte{203, 0, 113, byte(n)}), Secure: true}
	}
}

// WebAuthn Level 3 §5.1.3: account's Client carries the page origin the
// browser names in a ceremony, so the passkey offer checks what the start
// checks: http on a direct request with no TLS (a loopback origin a
// resolver may mark secure), https over TLS or through a trusted proxy, the
// Host's case and default port normalised, and none for a Host no origin
// has.
func TestClientCarriesThePageOrigin(t *testing.T) {
	direct := access.ClientAddr{Peer: netip.MustParseAddr("127.0.0.1"), Direct: true, Secure: true}
	proxied := access.ClientAddr{Peer: netip.MustParseAddr("10.0.0.1"), Forwarded: netip.MustParseAddr("192.0.2.7"), Secure: true}
	for _, tc := range []struct {
		name, url, host string
		addr            access.ClientAddr
		want            string
	}{
		{name: "direct_tls", url: "https://app.example/x", addr: direct, want: "https://app.example"},
		{name: "direct_plain_loopback", url: "http://localhost:8080/x", addr: direct, want: "http://localhost:8080"},
		{name: "proxied", url: "http://app.example/x", addr: proxied, want: "https://app.example"},
		{name: "default_port", url: "https://APP.example:443/x", addr: direct, want: "https://app.example"},
		{name: "no_origin_host", url: "https://app.example/x", host: "app.example/evil", addr: direct},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, envOptions{authn: func(_ *env, c *access.Config) {
				c.ClientAddr = func(*http.Request) access.ClientAddr { return tc.addr }
			}})
			r := httptest.NewRequest(http.MethodGet, tc.url, nil)
			if tc.host != "" {
				r.Host = tc.host
			}
			got := e.h.client(r).Origin
			if tc.want == "" && got != (urlform.Origin{}) || tc.want != "" && got.String() != tc.want {
				t.Errorf("client(%s).Origin = %+v, want %q (empty: the zero Origin)", tc.url, got, tc.want)
			}
		})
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
		{name: "sign_in", route: "authLoginPassword", body: func(t *testing.T) string { return signInBody(t, "alice@home") }, status: http.StatusOK, audit: true},
		{name: "wrong_password", route: "authLoginPassword", body: func(t *testing.T) string {
			return jsonBody(t, LoginRequest{Username: "alice@home", Password: "not-the-password-at-all"})
		}, status: http.StatusForbidden, audit: true},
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
			e.createUser(t, "alice@home", userRights)
			var cookies []*http.Cookie
			if tc.session {
				cookies = append(cookies, e.sessionCookie(t, "alice@home"))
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
			if ips := e.lastIPs(t, "alice@home"); slices.ContainsFunc(ips, func(ip string) bool { return ip != "" && ip != first }) {
				t.Errorf("session LastIPs %v, want only %s", ips, first)
			}
			if n := calls.Load(); n != 1 {
				t.Errorf("resolver called %d times, want 1", n)
			}
		})
	}
}

// A forwarding header never makes a request Secure by itself: a Client is
// Secure only where the app's resolver says so (access.Config.ClientAddr).
// A plain request carrying X-Forwarded-Proto: https stays plain under the
// default resolver and from a peer the app's resolver does not trust, so
// authState offers no passkey and the begin answers https_required; from
// the trusted proxy it is Secure, and the offer and the begin agree. Two
// X-Forwarded-Proto lines from that proxy are ambiguous and stay plain.
func TestForwardedProtoNeedsTrustedProxy(t *testing.T) {
	t.Parallel()
	proxy := netip.MustParseAddr("198.51.100.1")
	// trusting honours the header from proxy alone, and only as one line
	// (app-security-standard.md rule 5.1), as a resolver should.
	trusting := func(r *http.Request) access.ClientAddr {
		peer := netip.MustParseAddrPort(r.RemoteAddr).Addr()
		if peer != proxy {
			return access.ClientAddr{Peer: peer, Secure: r.TLS != nil}
		}
		proto := r.Header.Values("X-Forwarded-Proto")
		return access.ClientAddr{Peer: peer, Forwarded: netip.MustParseAddr("192.0.2.7"), Secure: len(proto) == 1 && proto[0] == "https"}
	}
	for _, tc := range []struct {
		name     string
		resolver func(*http.Request) access.ClientAddr
		peer     string
		proto    []string
		secure   bool
	}{
		{name: "default_resolver_ignores_the_header", peer: "198.51.100.1:4444", proto: []string{"https"}, secure: false},
		{name: "untrusted_peer", resolver: trusting, peer: "192.0.2.9:4444", proto: []string{"https"}, secure: false},
		{name: "trusted_proxy", resolver: trusting, peer: "198.51.100.1:4444", proto: []string{"https"}, secure: true},
		{name: "trusted_proxy_two_lines", resolver: trusting, peer: "198.51.100.1:4444", proto: []string{"https", "http"}, secure: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t, envOptions{passkeys: true, authn: func(_ *env, c *access.Config) { c.ClientAddr = tc.resolver }})
			forwarded := func(rt Route) *http.Request {
				r := httptest.NewRequestWithContext(t.Context(), rt.Method, "http://app.example.com"+rt.Path, http.NoBody)
				r.RemoteAddr = tc.peer
				for _, v := range tc.proto {
					r.Header.Add("X-Forwarded-Proto", v)
				}
				r.Header.Set("Origin", testOrigin)
				r.Header.Set("Sec-Fetch-Site", "same-origin")
				return r
			}
			if got := e.h.client(forwarded(e.route(t, "authState"))); got.Secure != tc.secure {
				t.Fatalf("Client.Secure = %t, want %t", got.Secure, tc.secure)
			}
			state := e.route(t, "authState")
			w := do(state, forwarded(state))
			var st StateResponse
			if err := json.Unmarshal(w.Body.Bytes(), &st); w.Code != http.StatusOK || err != nil {
				t.Fatalf("authState = %d %s, want 200", w.Code, w.Body)
			}
			begin := e.route(t, "authLoginPasskeyBegin")
			bw := do(begin, forwarded(begin))
			if st.Passkeys != tc.secure || (bw.Code == http.StatusOK) != tc.secure {
				t.Errorf("passkeys offered %t, begin answered %d; want both %t", st.Passkeys, bw.Code, tc.secure)
			}
			if !tc.secure {
				e.requireRefused(t, bw, access.CodeHTTPSRequired)
			}
		})
	}
}
