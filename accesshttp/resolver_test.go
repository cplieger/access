package accesshttp

import (
	"net/http"
	"net/netip"
	"testing"

	"github.com/cplieger/access"
)

// fixedResolver answers addr for every request.
func fixedResolver(addr access.ClientAddr) func(*http.Request) access.ClientAddr {
	return func(*http.Request) access.ClientAddr { return addr }
}

// lastIPs are the LastIP of every session name holds. A test reads them
// before requireSignedIn, whose own authenticated request records activity
// that would overwrite the IP the minting request stored.
func (e *env) lastIPs(t testing.TB, name string) []string {
	t.Helper()
	sessions, err := e.mem.SessionsByUserID(t.Context(), e.user(t, name).ID)
	if err != nil {
		t.Fatalf("SessionsByUserID: %v", err)
	}
	ips := make([]string, 0, len(sessions))
	for i := range sessions {
		ips = append(ips, sessions[i].LastIP)
	}
	return ips
}

func TestOneResolver(t *testing.T) {
	// Forwarded, Peer and httptest's RemoteAddr all differ, so each
	// consumer shows which of them it read.
	resolved := access.ClientAddr{Peer: netip.MustParseAddr("10.0.0.1"), Forwarded: netip.MustParseAddr("203.0.113.9"), Via: access.ViaProxy, Secure: true}
	resolver := func(_ *env, c *access.Config) { c.ClientAddr = fixedResolver(resolved) }

	t.Run("setup_session", func(t *testing.T) {
		e := newEnv(t, envOptions{authn: resolver})
		w := do(e.route(t, "authSetupPassword"), e.post(t, "authSetupPassword", setupPasswordBody(t, e.setupToken(t))))
		if ips := e.lastIPs(t, "owner"); len(ips) != 1 || ips[0] != "203.0.113.9" {
			t.Errorf("setup session LastIP %v, want the resolved 203.0.113.9", ips)
		}
		e.requireLoggedIn(t, w, "owner")
	})
	t.Run("sign_in_session", func(t *testing.T) {
		e := newEnv(t, envOptions{authn: resolver})
		e.createUser(t, "alice", access.RoleUser)
		w := do(e.route(t, "authLoginPassword"), e.post(t, "authLoginPassword", signInBody(t, "alice")))
		if ips := e.lastIPs(t, "alice"); len(ips) != 1 || ips[0] != "203.0.113.9" {
			t.Errorf("sign-in session LastIP %v, want the resolved 203.0.113.9", ips)
		}
		e.requireLoggedIn(t, w, "alice")
	})
	t.Run("limiter_ip_key", func(t *testing.T) {
		for _, tc := range []struct {
			name  string
			spent netip.Addr
			want  int
		}{
			{"resolved_ip_spent", resolved.IP(), http.StatusTooManyRequests},
			{"peer_spent", resolved.Peer, http.StatusOK},
			{"remote_addr_spent", testClientIP, http.StatusOK},
		} {
			t.Run(tc.name, func(t *testing.T) {
				e := newEnv(t, envOptions{authn: resolver, limits: ipLimit})
				e.createUser(t, "alice", access.RoleUser)
				e.spendAttemptOf(t, tc.spent)
				if w := do(e.route(t, "authLoginPassword"), e.post(t, "authLoginPassword", signInBody(t, "alice"))); w.Code != tc.want {
					t.Errorf("sign-in after spending %s's attempt answered %d, errors %+v; want %d", tc.spent, w.Code, e.errs.all(), tc.want)
				}
			})
		}
	})
	t.Run("default_resolver", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		r := e.post(t, "authSetupPassword", setupPasswordBody(t, e.setupToken(t)))
		r.RemoteAddr = "10.0.0.5:4711"
		r.Header.Set("X-Forwarded-For", "203.0.113.9")
		w := do(e.route(t, "authSetupPassword"), r)
		if ips := e.lastIPs(t, "owner"); len(ips) != 1 || ips[0] != "10.0.0.5" {
			t.Errorf("setup session LastIP %v, want the socket peer 10.0.0.5", ips)
		}
		e.requireLoggedIn(t, w, "owner")
	})
}
