package oidc_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/oidc"
	"github.com/cplieger/go/core/masked"
)

// RFC 6749 section 5.2: invalid_grant is about the code, so the client is known, and
// invalid_client is about the client. unauthorized_client is about a client that is known
// and may not redeem codes, but Keycloak says it with 401 for another secret.
func TestCheckClient(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		answer http.HandlerFunc // the token endpoint's, the IdP's own when nil
		secret string
		want   oidc.ClientCheck
	}{
		"the_right_secret":           {nil, accesstest.DefaultIdPClientSecret, oidc.ClientKnown},
		"another_secret":             {nil, "wrong", oidc.ClientRefused},
		"unauthorized_client":        {answers401(`{"error":"unauthorized_client"}`), "x", oidc.ClientRefused},
		"a_client_without_the_grant": {answersWith(http.StatusBadRequest, `{"error":"unauthorized_client"}`), "x", oidc.ClientUnclear},
		"the_code_before_the_secret": {answersWith(http.StatusBadRequest, `{"error":"invalid_grant"}`), "x", oidc.ClientUnclear},
		"no_secret":                  {answersWith(http.StatusBadRequest, `{"error":"invalid_grant"}`), "", oidc.ClientKnown},
		"only_a_status":              {answers401(`no`), "x", oidc.ClientUnclear},
		"it_fails":                   {func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusInternalServerError) }, "x", oidc.ClientUnreached},
		"nobody_there":               {nil, "x", oidc.ClientUnreached},
		"a_token_for_a_made_up": {func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"access_token":"a","token_type":"Bearer"}`))
		}, "x", oidc.ClientUnclear},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			o := accesstest.IdPOptions{}
			if tc.answer != nil {
				srv := httptest.NewServer(tc.answer)
				t.Cleanup(srv.Close)
				o.TokenEndpoint = srv.URL
			}
			if name == "nobody_there" {
				srv := httptest.NewServer(http.NotFoundHandler())
				o.TokenEndpoint = srv.URL
				srv.Close()
			}
			cfg := configFor(accesstest.NewIdP(t, o))
			cfg.ClientSecret = masked.NewSecret(tc.secret)
			if got := mustProvider(t, cfg).CheckClient(t.Context()); got != tc.want {
				t.Errorf("CheckClient = %q, want %q", got, tc.want)
			}
		})
	}
}

// OpenID Connect Discovery 1.0 section 3: scopes_supported is what a provider chooses
// to name.
func TestLists(t *testing.T) {
	t.Parallel()
	all := accesstest.NewIdP(t, accesstest.IdPOptions{LastingKeys: true, GroupsNeedScope: true, Groups: []string{"family"}})
	few := accesstest.NewIdP(t, accesstest.IdPOptions{})
	own := configFor(all)
	own.Scopes = []string{"openid"}
	for name, tc := range map[string]struct {
		cfg             oidc.Config
		groups, lasting bool
	}{"both": {configFor(all), true, true}, "neither": {configFor(few), false, false}, "with_scopes_of_the_apps_own": {own, false, true}} {
		p := mustProvider(t, tc.cfg)
		if g, l := p.Lists("groups"), p.Lists("offline_access"); g != tc.groups || l != tc.lasting {
			t.Errorf("%s: Lists = groups %t, offline_access %t; want %t, %t", name, g, l, tc.groups, tc.lasting)
		}
	}
}

func answers401(body string) http.HandlerFunc { return answersWith(http.StatusUnauthorized, body) }

func answersWith(status int, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}
}
