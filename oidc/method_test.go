package oidc_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/internal/wiring"
	"github.com/cplieger/access/oidc"
)

// TestMethod_carriesTheProvider checks that Method answers the operation set of
// the provider it is given, and that a nil *Provider is wired and off, the set
// being built only after the nil check (The Go Programming Language
// Specification, Selectors: evaluating a field of a nil pointer panics).
func TestMethod_carriesTheProvider(t *testing.T) {
	t.Parallel()
	idpA, idpB := accesstest.NewIdP(t, accesstest.IdPOptions{}), accesstest.NewIdP(t, accesstest.IdPOptions{})
	cfgB := configFor(idpB)
	cfgB.Name = "Keycloak"
	for _, tc := range []struct {
		provider     *oidc.Provider
		issuer, name string
	}{
		{mustProvider(t, configFor(idpA)), idpA.Issuer(), "Authelia"},
		{mustProvider(t, cfgB), idpB.Issuer(), "Keycloak"},
		{},
	} {
		m := oidc.Method(tc.provider)
		set, on := wiring.ResolveOIDC(m)
		if want := tc.provider != nil; !wiring.OIDCWired(m) || on != want || set.Issuer != tc.issuer || set.Name != tc.name || (set.Begin != nil && set.Finish != nil) != want {
			t.Errorf("wired %t, on %t, issuer %q, name %q; want wired, on %t, issuer %q, name %q", wiring.OIDCWired(m), on, set.Issuer, set.Name, want, tc.issuer, tc.name)
		}
	}
}

// TestMethod_OIDCCore3_1_intents runs each intent's flow through the set's
// Begin and Finish, the authorization code flow of
// OpenID Connect Core 1.0 §3.1: the flow Finish opens is the one Begin
// sealed, and the claims are the IdP's user's.
func TestMethod_OIDCCore3_1_intents(t *testing.T) {
	t.Parallel()
	for name, req := range map[string]wiring.OIDCBegin{
		"signin": {Intent: wiring.OIDCSignIn, Redirect: "/home?tab=1"},
		"link":   {Intent: wiring.OIDCLink, SessionID: "session-1", SessionDigest: []byte("digest-1"), UserID: 7, Redirect: "/settings"},
		"stepup": {Intent: wiring.OIDCStepUp, SessionID: "session-2", SessionDigest: []byte("digest-2"), UserID: 9, Redirect: "/keys?new=1"},
		"invite": {Intent: wiring.OIDCInvite, InviteHash: []byte(strings.Repeat("0f", 32)), Redirect: "/welcome"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			idp := accesstest.NewIdP(t, accesstest.IdPOptions{})
			p := mustProvider(t, configFor(idp))
			set, ok := wiring.ResolveOIDC(oidc.Method(p))
			if !ok {
				t.Fatal("ResolveOIDC(Method(p)) = false, want the set")
			}
			b := newBrowser(t)
			began := httptest.NewRecorder()
			authURL, err := set.Begin(began, httptest.NewRequest(http.MethodPost, b.app.String()+"auth/start", nil), b.session, req)
			if err != nil {
				t.Fatalf("Begin: %v", err)
			}
			b.jar.SetCookies(b.app, began.Result().Cookies())
			cb, loc := b.authorize(idp, authURL)
			back := httptest.NewRequest(http.MethodGet, loc.String(), nil)
			for _, c := range b.jar.Cookies(b.app) {
				back.AddCookie(c)
			}
			flow, claims, err := set.Finish(httptest.NewRecorder(), back, b.session, cb, nil)
			if err != nil {
				t.Fatalf("Finish: %v", err)
			}
			if flow.Intent != req.Intent || flow.SessionID != req.SessionID || flow.UserID != req.UserID || flow.Redirect != req.Redirect || !bytes.Equal(flow.InviteHash, req.InviteHash) || flow.BeganAt.IsZero() {
				t.Errorf("flow = %+v, want the sealed %+v", flow, req)
			}
			if want := (access.OIDCIdentity{Issuer: idp.Issuer(), Subject: accesstest.DefaultIdPSubject}); claims.Identity != want {
				t.Errorf("Identity = %+v, want %+v", claims.Identity, want)
			}
			if claims.Email != accesstest.DefaultIdPEmail || !claims.EmailVerified || claims.PreferredUsername != accesstest.DefaultIdPUsername {
				t.Errorf("claims = %+v, want the IdP's user", claims)
			}
			if got := claims.Strings["sub"]; !slices.Equal(got, []string{accesstest.DefaultIdPSubject}) {
				t.Errorf("Strings[sub] = %q, want the IdP's subject", got)
			}
		})
	}
}

// TestMethod_binding: the binding is the SHA-256 over the issuer, client ID
// and redirect URL, each length-prefixed, the three values a flow cookie must
// carry (RFC 9700 §4.4, mix-up: a response is tied to the client and the
// provider it was requested from). It moves with each and not with the
// display name.
func TestMethod_binding(t *testing.T) {
	t.Parallel()
	idp := accesstest.NewIdP(t, accesstest.IdPOptions{})
	base := configFor(idp)
	bindingOf := func(edit func(*oidc.Config)) []byte {
		cfg := base
		edit(&cfg)
		return opsOf(t, mustProvider(t, cfg)).Binding
	}
	got := bindingOf(func(*oidc.Config) {})
	var frame []byte
	for _, v := range []string{base.IssuerURL, base.ClientID, base.RedirectURL} {
		frame = binary.AppendUvarint(frame, uint64(len(v)))
		frame = append(frame, v...)
	}
	if want := sha256.Sum256(frame); !bytes.Equal(got, want[:]) {
		t.Errorf("Binding = %x, want %x", got, want)
	}
	for name, edit := range map[string]func(*oidc.Config){
		"client ID":    func(c *oidc.Config) { c.ClientID += "-b" },
		"redirect URL": func(c *oidc.Config) { c.RedirectURL += "?b" },
		"name kept":    func(c *oidc.Config) { c.Name = "Other" },
	} {
		other := bindingOf(edit)
		if same := bytes.Equal(other, got); same != (name == "name kept") {
			t.Errorf("%s: binding equal = %t", name, same)
		}
	}
}
