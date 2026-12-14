package account_test

import (
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
)

// rpHosts are Host headers against the relying party ID example.com
// (WebAuthn Level 3, RP ID: the ID is the origin's effective domain or a
// registrable suffix of it, so a ceremony runs only on the ID or a name
// under it).
var rpHosts = []struct {
	host string
	on   bool
}{
	{"example.com", true},
	{"example.com:8443", true},
	{"app.example.com", true},
	{"APP.Example.COM:443", true},
	{"a.b.example.com", true},
	{"badexample.com", false},
	{"example.com.evil.test", false},
	{"example.co", false},
	{"example.com.", false},
	{"192.168.1.5:8443", false},
	{"[2001:db8::1]:8443", false},
	{"localhost", false},
	{"", false},
}

// TestPasskeyOffRPHost_WebAuthnL3RPID: the pending answer's Methods leave
// out passkey on a host that is neither the relying party ID nor a name
// under it, where a browser refuses the ceremony (standard rule 1.9).
func TestPasskeyOffRPHost_WebAuthnL3RPID(t *testing.T) {
	t.Parallel()
	rule := account.Rules{RequireSecondFactor: true, HTTPSOrigin: testHTTPSOrigin}
	for _, h := range rpHosts {
		t.Run("second_factor_"+h.host, func(t *testing.T) {
			t.Parallel()
			f := newSF(t, account.Rules{HTTPSOrigin: testHTTPSOrigin}, pwOptions{})
			u := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
			storeTOTP(t, f.mem, u)
			addPasskey(t, f.mem, u, f.rp.ID())
			c := clientAt(1)
			c.Host = h.host
			out, err := f.step1(t.Context(), c, "alice", goodPassword)
			want := []access.Method{access.MethodTOTP}
			if h.on {
				want = append(want, access.MethodPasskey)
			}
			pending(t, out, err, account.NextSecondFactor, want...)
		})
		t.Run("enrol_"+h.host, func(t *testing.T) {
			t.Parallel()
			f := newSF(t, rule, pwOptions{})
			passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
			c := clientAt(1)
			c.Host, c.Device = h.host, f.knownDevice("alice")
			out, err := f.step1(t.Context(), c, "alice", goodPassword)
			want := []access.Method{access.MethodTOTP}
			if h.on {
				want = append(want, access.MethodPasskey)
			}
			pending(t, out, err, account.NextEnrol, want...)
		})
	}
}

// TestStatePasskeysOffRPHost_WebAuthnL3RPID: State offers passkeys over
// HTTPS only on the relying party ID or a name under it; over plain HTTP
// they stay in HTTPSRequired, which names what the HTTPS origin offers.
func TestStatePasskeysOffRPHost_WebAuthnL3RPID(t *testing.T) {
	t.Parallel()
	for _, h := range rpHosts {
		t.Run(h.host, func(t *testing.T) {
			t.Parallel()
			f := stateFixture(t, stateConfig{passkeys: true, setupDone: true})
			c := localClient
			c.Host = h.host
			got, err := f.svc.State(t.Context(), c)
			if err != nil {
				t.Fatalf("State: %v", err)
			}
			if got.Passkeys != h.on {
				t.Errorf("State.Passkeys on %q = %t, want %t", h.host, got.Passkeys, h.on)
			}
			c.Secure = false
			plain, err := f.svc.State(t.Context(), c)
			if err != nil {
				t.Fatalf("State: %v", err)
			}
			if plain.Passkeys || len(plain.HTTPSRequired) != 2 || plain.HTTPSRequired[1] != account.HTTPSPasskeys {
				t.Errorf("plain State on %q = Passkeys %t, HTTPSRequired %v, want false and [password passkeys]", h.host, plain.Passkeys, plain.HTTPSRequired)
			}
		})
	}
}
