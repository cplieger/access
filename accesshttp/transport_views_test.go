package accesshttp

import (
	"bytes"
	"encoding/json"
	"net/http"
	"reflect"
	"testing"

	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
)

// TestStateRoute is authState's answer per transport, with passkeys and an
// HTTPS origin configured, and OIDC unless a row says unwired: a plain
// request is offered nothing and told what HTTPS adds.
func TestStateRoute(t *testing.T) {
	const origin = "https://grelot.example"
	for _, tc := range []struct {
		name    string
		opts    envOptions
		origin  string
		want    StateResponse
		raw     []string // substrings the body must hold
		absent  []string // keys the body must not hold
		unwired bool     // no single sign-on provider
	}{
		{
			name: "secure", origin: testOrigin,
			want:   StateResponse{SSO: account.SSONameAlongside, Registration: account.RegistrationNameOff, SetupRequired: true, PasswordLogin: true, Passkeys: true, OIDCProvider: "Authelia", Secure: true, HTTPSRequired: []account.HTTPSFeature{}},
			raw:    []string{`"https_required":[]`, `"oidc_provider":"Authelia"`},
			absent: []string{`"https_origin"`, `"oidc":`},
		},
		{
			name: "plain@home", origin: plainOrigin,
			want: StateResponse{
				SSO:           account.SSONameAlongside,
				Registration:  account.RegistrationNameOff,
				SetupRequired: true, HTTPSOrigin: origin, OIDCProvider: "Authelia",
				HTTPSRequired: []account.HTTPSFeature{account.HTTPSPassword, account.HTTPSSetup, account.HTTPSPasskeys, account.HTTPSOIDC},
			},
			raw: []string{`"https_required":["password","setup","passkeys","oidc"]`, `"secure":false`, `"password_login":false`, `"oidc_provider":"Authelia"`},
		},
		{
			name: "secure_password_login_off", opts: envOptions{rules: func(r *account.Rules) { r.DisablePasswordLogin = true }}, origin: testOrigin,
			want: StateResponse{SSO: account.SSONameAlongside, Registration: account.RegistrationNameOff, SetupRequired: true, Passkeys: true, OIDCProvider: "Authelia", Secure: true, HTTPSRequired: []account.HTTPSFeature{}},
		},
		{
			name: "plain_oidc_unwired", origin: plainOrigin, unwired: true,
			want: StateResponse{
				SSO:           account.SSONameAlongside,
				Registration:  account.RegistrationNameOff,
				SetupRequired: true, HTTPSOrigin: origin,
				HTTPSRequired: []account.HTTPSFeature{account.HTTPSPassword, account.HTTPSSetup, account.HTTPSPasskeys},
			},
			absent: []string{`"oidc_provider"`, `"oidc"`},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, with(passkeys, tc.opts, envOptions{rules: func(r *account.Rules) { r.HTTPSOrigin = origin }}))
			if !tc.unwired {
				e.useIdP(t, accesstest.IdPOptions{}, nil)
			}
			rt := e.route(t, "authState")
			w := do(rt, requestAt(tc.origin, rt.Path, rt, ""))
			var got StateResponse
			if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &got) != nil {
				t.Fatalf("status %d body %q, want 200 StateResponse", w.Code, w.Body.String())
			}
			tc.want.PasswordLength = passwordBounds // the same on every transport
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("state %+v, want %+v", got, tc.want)
			}
			for _, s := range tc.raw {
				if !bytes.Contains(w.Body.Bytes(), []byte(s)) {
					t.Errorf("body %s lacks %s", w.Body.Bytes(), s)
				}
			}
			for _, s := range tc.absent {
				if bytes.Contains(w.Body.Bytes(), []byte(s)) {
					t.Errorf("body %s holds %s", w.Body.Bytes(), s)
				}
			}
		})
	}
}
