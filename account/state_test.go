package account_test

import (
	"reflect"
	"slices"
	"sync/atomic"
	"testing"

	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/oidc"
	"github.com/cplieger/access/webauthn"
)

// stateConfig is what a State fixture offers.
type stateConfig struct {
	passkeys  bool
	oidc      bool
	setupDone bool // a user exists
	rule      bool // Rules.RequireSecondFactor
	// rp is the relying party when passkeys is set; nil is newRP's.
	rp *webauthn.RelyingParty
}

func stateFixture(t *testing.T, sc stateConfig) *fixture {
	t.Helper()
	o := options{rules: func() account.Rules {
		return account.Rules{HTTPSOrigin: testHTTPSOrigin, RequireSecondFactor: sc.rule}
	}}
	rp := sc.rp
	if rp == nil {
		rp = newRP(t)
	}
	var provider *oidc.Provider
	if sc.oidc {
		provider = newOIDCRig(t, accesstest.IdPOptions{}).provider
	}
	o.edit = func(c *account.Config) {
		if sc.passkeys {
			setPasskeys(c, func() *webauthn.RelyingParty { return rp })
		}
		if sc.oidc {
			setOIDC(c, func() *oidc.Provider { return provider })
		}
	}
	f := newFixture(t, o)
	if sc.setupDone {
		mustUser(t, f.mem, "root@home", adminRights)
	}
	return f
}

// requireState fails unless got equals want, HTTPSRequired compared as a
// list so nil and empty agree.
func requireState(t *testing.T, got, want account.State) {
	t.Helper()
	gotList, wantList := got.HTTPSRequired, want.HTTPSRequired
	got.HTTPSRequired, want.HTTPSRequired = nil, nil
	if !slices.Equal(gotList, wantList) || !reflect.DeepEqual(got, want) {
		got.HTTPSRequired, want.HTTPSRequired = gotList, wantList
		t.Errorf("State = %+v, want %+v", got, want)
	}
}

// TestStateTransport is State's answer per transport: a secure request is
// offered what the app offers, and a plain one is admitted nothing and
// told what HTTPS would add (RFC 9110 sec. 4.2.2: a credential sent over
// "http" crosses the network in clear).
func TestStateTransport(t *testing.T) {
	t.Parallel()
	plain, secure := localClient, localClient
	plain.Secure = false
	everything := stateConfig{passkeys: true, oidc: true}
	all := []account.HTTPSFeature{account.HTTPSPassword, account.HTTPSSetup, account.HTTPSPasskeys, account.HTTPSOIDC}
	for name, tc := range map[string]struct {
		config stateConfig
		client account.Client
		want   account.State
	}{
		"secure": {
			config: everything, client: secure,
			want: account.State{SetupRequired: true, SetupTokenRequired: true, Passkeys: true, OIDCProvider: "Authelia", Secure: true},
		},
		"secure_rule": {
			config: stateConfig{passkeys: true, rule: true}, client: secure,
			want: account.State{SetupRequired: true, SetupTokenRequired: true, Passkeys: true, Secure: true},
		},
		"plain_setup_required": {
			config: everything, client: plain,
			want: account.State{SetupRequired: true, SetupTokenRequired: true, HTTPSRequired: all, HTTPSOrigin: testHTTPSOrigin, OIDCProvider: "Authelia"},
		},
		"plain_setup_done": {
			config: stateConfig{setupDone: true, oidc: true}, client: plain,
			want: account.State{
				HTTPSRequired: []account.HTTPSFeature{account.HTTPSPassword, account.HTTPSOIDC}, HTTPSOrigin: testHTTPSOrigin,
				OIDCProvider: "Authelia",
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := stateFixture(t, tc.config).svc.State(t.Context(), tc.client)
			if err != nil {
				t.Fatalf("State: %v", err)
			}
			requireState(t, got, tc.want)
		})
	}
}

// A provider that is set up and cannot be reached is named as that, so the page can say
// so in place of its button.
func TestStateOfAProviderThatIsAway(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		oidc account.OIDCMethod
		want string
	}{
		"not_reached_yet": {oidc.Unreached(&oidc.Config{IssuerURL: "https://login.example", Name: "Authentik"}), "Authentik"},
		"off":             {oidc.Method(nil), ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newPW(t, pwOptions{rules: func() account.Rules { return account.Rules{OIDC: tc.oidc} }})
			st, err := f.svc.State(t.Context(), localClient)
			if err != nil || st.OIDCProvider != "" || st.OIDCUnreachable != tc.want {
				t.Errorf("State names %q, and %q as away, %v; want none, and %q", st.OIDCProvider, st.OIDCUnreachable, err, tc.want)
			}
		})
	}
}

// TestStatePasskeyLogin: the passkey button is for a page where a passkey works,
// once somebody in the app has one for this app's address.
func TestStatePasskeyLogin(t *testing.T) {
	t.Parallel()
	plain := localClient
	plain.Secure = false
	for name, tc := range map[string]struct {
		config stateConfig
		client account.Client
		holds  string // the relying party of the one passkey somebody has
		mode   account.SSOMode
		want   bool
	}{
		"nobody_has_one":         {config: stateConfig{setupDone: true, passkeys: true}, client: localClient},
		"somebody_has_one":       {config: stateConfig{setupDone: true, passkeys: true}, client: localClient, holds: rpID, want: true},
		"for_an_earlier_address": {config: stateConfig{setupDone: true, passkeys: true}, client: localClient, holds: "old.example"},
		"dormant_under_the_mode": {config: stateConfig{setupDone: true, passkeys: true}, client: localClient, holds: rpID, mode: account.SSOOnly},
		"over_plain_http":        {config: stateConfig{setupDone: true, passkeys: true}, client: plain, holds: rpID},
		"passkeys_not_wired":     {config: stateConfig{setupDone: true}, client: localClient, holds: rpID},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := stateFixture(t, tc.config)
			storeMode(t, f.mem, tc.mode)
			if tc.holds != "" {
				addPasskey(t, f.mem, mustUser(t, f.mem, "alice@home", userRights), tc.holds)
			}
			if st, err := f.svc.State(t.Context(), tc.client); err != nil || st.PasskeyLogin != tc.want {
				t.Errorf("State = %+v, %v; want PasskeyLogin %t", st, err, tc.want)
			}
		})
	}
}

// TestStateOIDCProvider_RFC8266_2_3: State names the provider by its
// enforced oidc.Config.Name whenever single sign-on is wired and the
// provider is built, on either transport. A plain request lists it in
// HTTPSRequired, since the flow cookie is __Host- (RFC 6265bis §4.1.3.2).
func TestStateOIDCProvider_RFC8266_2_3(t *testing.T) {
	t.Parallel()
	plain := localClient
	plain.Secure = false
	authelia := newOIDCRig(t, accesstest.IdPOptions{}).provider
	padded := newNamedRig(t, accesstest.IdPOptions{}, "  Authelia  ").provider
	wire := func(p *oidc.Provider) func(*account.Config) {
		return func(c *account.Config) { setOIDC(c, func() *oidc.Provider { return p }) }
	}
	for name, tc := range map[string]struct {
		edit     func(*account.Config)
		want     string
		required []account.HTTPSFeature
		client   account.Client
	}{
		"unwired_secure": {edit: func(*account.Config) {}, client: localClient},
		"unwired_plain":  {edit: func(*account.Config) {}, client: plain, required: []account.HTTPSFeature{account.HTTPSPassword}},
		"off_now_secure": {edit: wire(nil), client: localClient},
		"off_now_plain":  {edit: wire(nil), client: plain, required: []account.HTTPSFeature{account.HTTPSPassword}},
		"built_secure":   {edit: wire(authelia), client: localClient, want: "Authelia"},
		"built_plain": {
			edit: wire(authelia), client: plain, want: "Authelia",
			required: []account.HTTPSFeature{account.HTTPSPassword, account.HTTPSOIDC},
		},
		"enforced_form": {edit: wire(padded), client: localClient, want: "Authelia"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t, options{edit: tc.edit})
			mustUser(t, f.mem, "root@home", adminRights) // setup done, so HTTPSRequired lists only methods
			st, err := f.svc.State(t.Context(), tc.client)
			if err != nil {
				t.Fatalf("State: %v", err)
			}
			if st.OIDCProvider != tc.want {
				t.Errorf("OIDCProvider = %q, want %q", st.OIDCProvider, tc.want)
			}
			if !slices.Equal(st.HTTPSRequired, tc.required) {
				t.Errorf("HTTPSRequired = %v, want %v", st.HTTPSRequired, tc.required)
			}
		})
	}
}

// TestStateRulesSwap: State reads Rules.HTTPSOrigin on every call, so a
// swapped Rules answers its origin on the next plain request.
func TestStateRulesSwap(t *testing.T) {
	t.Parallel()
	var origin atomic.Value
	origin.Store("https://first.example")
	f := newFixture(t, options{rules: func() account.Rules {
		return account.Rules{HTTPSOrigin: origin.Load().(string)}
	}})
	plain := localClient
	plain.Secure = false
	for _, want := range []string{"https://first.example", "https://second.example:8443"} {
		origin.Store(want)
		st, err := f.svc.State(t.Context(), plain)
		if err != nil || st.HTTPSOrigin != want {
			t.Errorf("plain State().HTTPSOrigin = %q, %v; want %q", st.HTTPSOrigin, err, want)
		}
	}
	if st, err := f.svc.State(t.Context(), localClient); err != nil || st.HTTPSOrigin != "" {
		t.Errorf("secure State().HTTPSOrigin = %q, %v; want none", st.HTTPSOrigin, err)
	}
}
