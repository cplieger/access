package account_test

import (
	"reflect"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/oidc"
	"github.com/cplieger/access/webauthn"
)

// stateConfig is what a State fixture offers.
type stateConfig struct {
	timeouts   *access.SessionTimeouts // nil: the Authenticator's default
	posture    access.CookiePosture
	noPassword bool // Rules.DisablePasswordLogin
	passkeys   bool
	oidc       bool
	setupDone  bool // a user exists
	rule       bool // Rules.RequireSecondFactor
}

func stateFixture(t *testing.T, sc stateConfig) *fixture {
	t.Helper()
	o := options{posture: sc.posture, rules: func() account.Rules {
		return account.Rules{DisablePasswordLogin: sc.noPassword, HTTPSOrigin: testHTTPSOrigin, RequireSecondFactor: sc.rule}
	}}
	if sc.timeouts != nil {
		o.timeouts = func() access.SessionTimeouts { return *sc.timeouts }
	}
	rp := newRP(t)
	var provider *oidc.Provider
	if sc.oidc {
		provider = newOIDCRig(t, accesstest.IdPOptions{}).provider
	}
	o.edit = func(c *account.Config) {
		if sc.passkeys {
			c.Passkeys = webauthn.Method(func() *webauthn.RelyingParty { return rp })
		}
		if sc.oidc {
			c.OIDC = oidc.Method(func() *oidc.Provider { return provider })
		}
	}
	f := newFixture(t, o)
	if sc.setupDone {
		mustUser(t, f.mem, "root", access.RoleAdmin)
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
		t.Errorf("State = %+v (plain session %v), want %+v (plain session %v)", got, got.PlainSession, want, want.PlainSession)
	}
}

// TestStateTransport is State's answer per posture and transport:
// docs/plain-http.md's sign-in screen states.
func TestStateTransport(t *testing.T) {
	t.Parallel()
	plain, secure := localClient, localClient
	plain.Secure = false
	everything := stateConfig{passkeys: true, oidc: true}
	defaultPlain := &access.SessionTimeouts{Idle: access.PlainSessionIdle, Absolute: access.PlainSessionAbsolute}
	all := []account.HTTPSFeature{account.HTTPSPassword, account.HTTPSSetup, account.HTTPSPasskeys, account.HTTPSOIDC}
	for name, tc := range map[string]struct {
		config stateConfig
		client account.Client
		want   account.State
	}{
		"per_request_secure": {
			config: underPosture(everything, access.PosturePerRequest), client: secure,
			want: account.State{SetupRequired: true, PasswordLogin: true, Passkeys: true, OIDCProvider: "Authelia", Secure: true},
		},
		"posture_secure_secure": {
			config: underPosture(everything, access.PostureSecure), client: secure,
			want: account.State{SetupRequired: true, PasswordLogin: true, Passkeys: true, OIDCProvider: "Authelia", Secure: true},
		},
		"per_request_plain": {
			config: underPosture(everything, access.PosturePerRequest), client: plain,
			want: account.State{
				SetupRequired: true, PasswordLogin: true, PlainSession: defaultPlain, OIDCProvider: "Authelia",
				HTTPSRequired: []account.HTTPSFeature{account.HTTPSPasskeys, account.HTTPSOIDC}, HTTPSOrigin: testHTTPSOrigin,
			},
		},
		// Under the rule setup enrols a second factor, which
		// plain HTTP refuses, so the plain screen offers no setup.
		"per_request_plain_rule_setup_needs_https": {
			config: stateConfig{posture: access.PosturePerRequest, passkeys: true, rule: true}, client: plain,
			want: account.State{
				SetupRequired: true, PasswordLogin: true, PlainSession: defaultPlain,
				HTTPSRequired: []account.HTTPSFeature{account.HTTPSSetup, account.HTTPSPasskeys}, HTTPSOrigin: testHTTPSOrigin,
				TemporaryPasswordHTTPSOnly: true,
			},
		},
		"per_request_plain_oidc_unconfigured": {
			config: stateConfig{posture: access.PosturePerRequest, passkeys: true}, client: plain,
			want: account.State{
				SetupRequired: true, PasswordLogin: true, PlainSession: defaultPlain,
				HTTPSRequired: []account.HTTPSFeature{account.HTTPSPasskeys}, HTTPSOrigin: testHTTPSOrigin,
			},
		},
		"per_request_plain_password_only": {
			config: stateConfig{posture: access.PosturePerRequest, setupDone: true}, client: plain,
			want: account.State{PasswordLogin: true, PlainSession: defaultPlain, HTTPSOrigin: testHTTPSOrigin},
		},
		"per_request_plain_password_off": {
			config: stateConfig{posture: access.PosturePerRequest, noPassword: true, passkeys: true, setupDone: true}, client: plain,
			want: account.State{
				PlainSession: defaultPlain, HTTPSRequired: []account.HTTPSFeature{account.HTTPSPasskeys}, HTTPSOrigin: testHTTPSOrigin,
				TemporaryPasswordHTTPSOnly: true,
			},
		},
		"per_request_plain_15_minute_idle": {
			config: stateConfig{posture: access.PosturePerRequest, timeouts: &access.SessionTimeouts{Idle: 15 * time.Minute, Absolute: 7 * 24 * time.Hour}},
			client: plain,
			want: account.State{
				SetupRequired: true, PasswordLogin: true, HTTPSOrigin: testHTTPSOrigin,
				PlainSession: &access.SessionTimeouts{Idle: 15 * time.Minute, Absolute: access.PlainSessionAbsolute},
			},
		},
		"per_request_plain_short_absolute": {
			config: stateConfig{posture: access.PosturePerRequest, timeouts: &access.SessionTimeouts{Idle: time.Hour, Absolute: 2 * time.Hour}},
			client: plain,
			want: account.State{
				SetupRequired: true, PasswordLogin: true, HTTPSOrigin: testHTTPSOrigin,
				PlainSession: &access.SessionTimeouts{Idle: access.PlainSessionIdle, Absolute: 2 * time.Hour},
			},
		},
		"posture_secure_plain_setup_required": {
			config: underPosture(everything, access.PostureSecure), client: plain,
			want: account.State{SetupRequired: true, HTTPSRequired: all, HTTPSOrigin: testHTTPSOrigin, OIDCProvider: "Authelia"},
		},
		"posture_secure_plain_setup_done": {
			config: stateConfig{posture: access.PostureSecure, setupDone: true, oidc: true}, client: plain,
			want: account.State{
				HTTPSRequired: []account.HTTPSFeature{account.HTTPSPassword, account.HTTPSOIDC}, HTTPSOrigin: testHTTPSOrigin,
				OIDCProvider: "Authelia",
			},
		},
		"posture_secure_plain_password_off": {
			config: stateConfig{posture: access.PostureSecure, setupDone: true, noPassword: true, passkeys: true}, client: plain,
			want: account.State{HTTPSRequired: []account.HTTPSFeature{account.HTTPSPasskeys}, HTTPSOrigin: testHTTPSOrigin, TemporaryPasswordHTTPSOnly: true},
		},
		"posture_secure_plain_setup_password_off": {
			config: stateConfig{posture: access.PostureSecure, noPassword: true}, client: plain,
			want: account.State{SetupRequired: true, HTTPSRequired: []account.HTTPSFeature{account.HTTPSSetup}, HTTPSOrigin: testHTTPSOrigin, TemporaryPasswordHTTPSOnly: true},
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
		return func(c *account.Config) { c.OIDC = oidc.Method(func() *oidc.Provider { return p }) }
	}
	for name, tc := range map[string]struct {
		edit     func(*account.Config)
		want     string
		required []account.HTTPSFeature
		client   account.Client
	}{
		"unwired_secure": {edit: func(*account.Config) {}, client: localClient},
		"unwired_plain":  {edit: func(*account.Config) {}, client: plain},
		"off_now_secure": {edit: wire(nil), client: localClient},
		"off_now_plain":  {edit: wire(nil), client: plain},
		"built_secure":   {edit: wire(authelia), client: localClient, want: "Authelia"},
		"built_plain": {
			edit: wire(authelia), client: plain, want: "Authelia",
			required: []account.HTTPSFeature{account.HTTPSOIDC},
		},
		"enforced_form": {edit: wire(padded), client: localClient, want: "Authelia"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t, options{posture: access.PosturePerRequest, edit: tc.edit})
			mustUser(t, f.mem, "root", access.RoleAdmin) // setup done, so HTTPSRequired lists only methods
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

// underPosture is sc under posture.
func underPosture(sc stateConfig, posture access.CookiePosture) stateConfig {
	sc.posture = posture
	return sc
}

// TestStateRulesSwap: State reads Rules.HTTPSOrigin on every call, so a
// swapped Rules answers its origin on the next plain request.
func TestStateRulesSwap(t *testing.T) {
	t.Parallel()
	var origin atomic.Value
	origin.Store("https://first.example")
	f := newFixture(t, options{posture: access.PosturePerRequest, rules: func() account.Rules {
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
