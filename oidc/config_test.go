package oidc_test

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/internal/wiring"
	"github.com/cplieger/access/oidc"
)

// TestConfigName_RFC8266 checks Config.Name, the provider's display name,
// against RFC 8266 §2.3's enforcement of the Nickname profile over RFC 8264's
// FreeformClass, required and at most 64 code points of its enforced form, the
// limit RFC 8266 §4 leaves to the application: Validate refuses any other
// name as ErrConfigInvalid, and NewProvider refuses it before any request.
func TestConfigName_RFC8266(t *testing.T) {
	t.Parallel()
	discovery := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		t.Errorf("NewProvider asked for %s, want a refusal before any request", r.URL.Path)
	}))
	t.Cleanup(discovery.Close)
	refused := []struct{ name, value string }{
		{"RFC 8266 §2.3 empty is refused", ""},
		{"RFC 8266 §2.1 rule 2b spaces only map to empty", "   "},
		{"RFC 8266 §4 65 Han code points are over the limit", strings.Repeat("\u8a8d", 65)},
		{"RFC 3629 §3 invalid UTF-8", "Auth\xffelia"},
		{"RFC 8264 §9.12 a line feed is a control", "Auth\nelia"},
		{"RFC 8264 §9.13 a bidi override U+202E", "Auth\u202eelia"},
		{"RFC 8264 §9.13 a zero width space U+200B", "Auth\u200belia"},
	}
	for _, tc := range refused {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cfg := oidc.Config{IssuerURL: discovery.URL, ClientID: "client", RedirectURL: appCallback, Name: tc.value}
			if err := cfg.Validate(); !errors.Is(err, oidc.ErrConfigInvalid) {
				t.Errorf("Validate with Name %+q = %v, want ErrConfigInvalid", tc.value, err)
			}
			if p, err := oidc.NewProvider(t.Context(), cfg); p != nil || !errors.Is(err, oidc.ErrConfigInvalid) {
				t.Errorf("NewProvider with Name %+q = %v, %v; want nil, ErrConfigInvalid", tc.value, p, err)
			}
		})
	}
	for _, tc := range []struct{ name, value string }{
		{"RFC 8266 §4 64 Han code points are the limit", strings.Repeat("\u8a8d", 64)},
		{"RFC 8264 §4.3.1 Latin letters and spaces", "Microsoft Entra ID"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cfg := oidc.Config{IssuerURL: discovery.URL, ClientID: "client", RedirectURL: appCallback, Name: tc.value}
			if err := cfg.Validate(); err != nil {
				t.Errorf("Validate with Name %+q = %v, want nil", tc.value, err)
			}
		})
	}
}

// TestConfigRefusesFlowSealerWithoutAKey checks that Validate and NewProvider
// refuse a FlowSealer holding no key, the zero access.Sealer, as
// ErrConfigInvalid, NewProvider before any request.
func TestConfigRefusesFlowSealerWithoutAKey(t *testing.T) {
	t.Parallel()
	discovery := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		t.Errorf("NewProvider asked for %s, want a refusal before any request", r.URL.Path)
	}))
	t.Cleanup(discovery.Close)
	cfg := oidc.Config{IssuerURL: discovery.URL, ClientID: "client", RedirectURL: appCallback, Name: "Authelia", FlowSealer: new(access.Sealer)}
	if err := cfg.Validate(); !errors.Is(err, oidc.ErrConfigInvalid) {
		t.Errorf("Validate with a zero FlowSealer = %v, want ErrConfigInvalid", err)
	}
	if p, err := oidc.NewProvider(t.Context(), cfg); p != nil || !errors.Is(err, oidc.ErrConfigInvalid) {
		t.Errorf("NewProvider with a zero FlowSealer = %v, %v; want nil, ErrConfigInvalid", p, err)
	}
}

// TestConfigName_enforcedForm checks that the provider keeps the name
// enforced as RFC 8266 §2.3 states, here with RFC 8266 §2.1 rule 2b's spaces
// removed, and gives it to account through the operation set.
func TestConfigName_enforcedForm(t *testing.T) {
	t.Parallel()
	idp := accesstest.NewIdP(t, accesstest.IdPOptions{})
	cfg := configFor(idp)
	cfg.Name = "  Authelia  "
	p := mustProvider(t, cfg)
	set, ok := wiring.ResolveOIDC(oidc.Method(func() *oidc.Provider { return p }))
	if !ok || set.Name != "Authelia" {
		t.Errorf("the set's Name = %+q, %t; want \"Authelia\", true", set.Name, ok)
	}
}
