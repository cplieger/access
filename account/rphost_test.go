package account_test

import (
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/webauthn"
	"github.com/cplieger/go/core/urlform"
)

// originOf is raw as an origin, or the zero Origin, which a transport
// answers for a Host no origin has.
func originOf(raw string) urlform.Origin {
	o, err := urlform.ParseOrigin(raw)
	if err != nil {
		return urlform.Origin{}
	}
	return o
}

// TestStatePasskeysAtThePageOrigin_WebAuthnL3: a loopback page served over
// plain http, which a resolver may mark secure (configuration.md), is offered
// a passkey only where the relying party accepts that http origin, since the
// ceremony start checks the origin the browser sends, not an https one
// (WebAuthn Level 3 §5.1.3; standard rule 1.9).
func TestStatePasskeysAtThePageOrigin_WebAuthnL3(t *testing.T) {
	t.Parallel()
	rp, err := webauthn.New(webauthn.RPConfig{ID: "localhost", DisplayName: "Example", Origins: []string{"https://localhost"}})
	if err != nil {
		t.Fatalf("webauthn.New: %v", err)
	}
	f := stateFixture(t, stateConfig{passkeys: true, setupDone: true, rp: rp})
	c := localClient
	c.Host = "localhost"
	for _, tc := range []struct {
		origin string
		want   bool
	}{
		{"https://localhost", true},
		{"http://localhost", false},
	} {
		c.Origin = originOf(tc.origin)
		got, err := f.svc.State(t.Context(), c)
		if err != nil {
			t.Fatalf("State: %v", err)
		}
		if got.Passkeys != tc.want {
			t.Errorf("State.Passkeys from a page at %s = %t, want %t", tc.origin, got.Passkeys, tc.want)
		}
	}
}

// rpHosts are Host headers of an HTTPS request against the relying party ID
// example.com, with whether https://<host> is an origin it accepts: exact
// under its default exact origin (RPConfig without Origins), subdomains
// under RPConfig.AllowSubdomains. A browser runs a ceremony only on the ID
// or a name under it (WebAuthn Level 3, RP ID), and the relying party
// accepts only the origins its config lists
// (WebAuthn Level 3 §7.1 step 9, §7.2 step 13), so the offer follows the
// same check as the ceremony start.
var rpHosts = []struct {
	host              string
	exact, subdomains bool
}{
	{"example.com", true, true},
	{"EXAMPLE.com:443", true, true},
	{"example.com:8443", false, true},
	{"app.example.com", false, true},
	{"APP.Example.COM:443", false, true},
	{"a.b.example.com", false, true},
	{"badexample.com", false, false},
	{"example.com.evil.test", false, false},
	{"example.co", false, false},
	{"example.com.", false, false},
	{"192.168.1.5:8443", false, false},
	{"[2001:db8::1]:8443", false, false},
	{"localhost", false, false},
	{"", false, false},
}

// rpConfigs are the two relying parties rpHosts is judged against.
func rpConfigs(t *testing.T) []struct {
	name string
	rp   *webauthn.RelyingParty
	on   func(exact, subdomains bool) bool
} {
	t.Helper()
	wide, err := webauthn.New(webauthn.RPConfig{ID: rpID, DisplayName: "Example", AllowSubdomains: true})
	if err != nil {
		t.Fatalf("webauthn.New: %v", err)
	}
	return []struct {
		name string
		rp   *webauthn.RelyingParty
		on   func(exact, subdomains bool) bool
	}{
		{"exact", newRP(t), func(exact, _ bool) bool { return exact }},
		{"subdomains", wide, func(_, subdomains bool) bool { return subdomains }},
	}
}

// TestPasskeyOffRPOrigin_WebAuthnL3RPID: the pending answer's Methods leave
// out passkey at an origin the relying party refuses, where its ceremony
// start would refuse too (standard rule 1.9).
func TestPasskeyOffRPOrigin_WebAuthnL3RPID(t *testing.T) {
	t.Parallel()
	for _, cfg := range rpConfigs(t) {
		withRP := func(c *account.Config) {
			setPasskeys(c, func() *webauthn.RelyingParty { return cfg.rp })
		}
		for _, h := range rpHosts {
			on := cfg.on(h.exact, h.subdomains)
			t.Run(cfg.name+"/second_factor_"+h.host, func(t *testing.T) {
				t.Parallel()
				f := newSF(t, account.Rules{HTTPSOrigin: testHTTPSOrigin}, pwOptions{edit: withRP})
				u := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
				storeTOTP(t, f.mem, u)
				addPasskey(t, f.mem, u, cfg.rp.ID())
				c := clientAt(1)
				c.Host, c.Origin = h.host, originOf("https://"+h.host)
				out, err := f.step1(t.Context(), c, "alice@home", goodPassword)
				want := []access.Method{access.MethodTOTP}
				if on {
					want = append(want, access.MethodPasskey)
				}
				pending(t, out, err, account.NextSecondFactor, want...)
			})
			t.Run(cfg.name+"/enrol_"+h.host, func(t *testing.T) {
				t.Parallel()
				f := newSF(t, account.Rules{RequireSecondFactor: true, HTTPSOrigin: testHTTPSOrigin}, pwOptions{edit: withRP})
				passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
				c := clientAt(1)
				c.Host, c.Origin, c.Device = h.host, originOf("https://"+h.host), f.knownDevice("alice@home")
				out, err := f.step1(t.Context(), c, "alice@home", goodPassword)
				want := []access.Method{access.MethodTOTP}
				if on {
					want = append(want, access.MethodPasskey)
				}
				pending(t, out, err, account.NextEnrol, want...)
			})
		}
	}
}

// TestStatePasskeysOffRPOrigin_WebAuthnL3RPID: State offers passkeys over
// HTTPS only at an origin the relying party accepts; over plain HTTP they
// stay in HTTPSRequired, which names what the HTTPS origin offers.
func TestStatePasskeysOffRPOrigin_WebAuthnL3RPID(t *testing.T) {
	t.Parallel()
	for _, cfg := range rpConfigs(t) {
		for _, h := range rpHosts {
			on := cfg.on(h.exact, h.subdomains)
			t.Run(cfg.name+"/"+h.host, func(t *testing.T) {
				t.Parallel()
				f := stateFixture(t, stateConfig{passkeys: true, setupDone: true, rp: cfg.rp})
				c := localClient
				c.Host, c.Origin = h.host, originOf("https://"+h.host)
				got, err := f.svc.State(t.Context(), c)
				if err != nil {
					t.Fatalf("State: %v", err)
				}
				if got.Passkeys != on {
					t.Errorf("State.Passkeys on %q = %t, want %t", h.host, got.Passkeys, on)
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
}
