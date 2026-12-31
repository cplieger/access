package oidc

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/internal/wiring"
	"golang.org/x/oauth2"
)

// TestUserInfoNeedsABearerToken: RFC 6749 §7.1: a client uses no access token of
// a type it does not know, so nothing is sent. A provider that names no UserInfo
// endpoint is asked nothing, and a rule finds its claim absent.
func TestUserInfoNeedsABearerToken(t *testing.T) {
	t.Parallel()
	asked := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		asked++
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"sub":"kim","groups":["family"]}`))
	}))
	t.Cleanup(srv.Close)
	p := &Provider{userInfo: srv.URL, cfg: Config{HTTPClient: srv.Client()}}
	try := func(p *Provider, token *oauth2.Token) ([]string, error) {
		c := wiring.OIDCClaims{Identity: access.OIDCIdentity{Subject: "kim"}, Strings: map[string][]string{}}
		_, err := p.complement(t.Context(), token, nil, []string{"groups"}, &c)
		return c.Strings["groups"], err
	}
	for name, token := range map[string]*oauth2.Token{"dpop": {AccessToken: "t", TokenType: "DPoP"}, "none": {TokenType: "Bearer"}} {
		if got, err := try(p, token); !errors.Is(err, access.ErrOIDCDiscovery) || got != nil || asked != 0 {
			t.Errorf("%s: groups %v, %v after %d requests; want ErrOIDCDiscovery and none", name, got, err, asked)
		}
	}
	if got, err := try(p, &oauth2.Token{AccessToken: "t", TokenType: "bearer"}); err != nil || len(got) != 1 || asked != 1 {
		t.Errorf("a token of type bearer: groups %v, %v after %d requests; want them", got, err, asked)
	}
	if got, err := try(&Provider{cfg: p.cfg}, &oauth2.Token{AccessToken: "t"}); err != nil || got != nil || asked != 1 {
		t.Errorf("a provider with no UserInfo endpoint: groups %v, %v after %d requests; want none and no error", got, err, asked)
	}
}
