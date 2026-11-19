package oidc_test

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/internal/wiring"
	"github.com/cplieger/access/oidc"
)

// TestMethod_nilIsTheZeroValue checks that a nil func wires nothing: Method
// answers the carrier's zero value (The Go Programming Language
// Specification, The zero value), which reads unwired and resolves to no
// set.
func TestMethod_nilIsTheZeroValue(t *testing.T) {
	t.Parallel()
	m := oidc.Method(nil)
	if !reflect.DeepEqual(m, wiring.OIDC{}) || wiring.OIDCWired(m) {
		t.Errorf("Method(nil) = %+v, wired %t; want the zero value, unwired", m, wiring.OIDCWired(m))
	}
	if _, ok := wiring.ResolveOIDC(m); ok {
		t.Error("ResolveOIDC(Method(nil)) = true, want false")
	}
}

// TestMethod_resolvesCurrentOnce checks that each resolution calls current
// once and builds the set over the provider it answers then, and that a nil
// *Provider reads wired and resolves to no set, the set being built only
// after the nil check (The Go Programming Language Specification, Selectors:
// evaluating a field of a nil pointer panics).
func TestMethod_resolvesCurrentOnce(t *testing.T) {
	t.Parallel()
	idpA, idpB := accesstest.NewIdP(t, accesstest.IdPOptions{}), accesstest.NewIdP(t, accesstest.IdPOptions{})
	cfgB := configFor(idpB)
	cfgB.Name = "Keycloak"
	a, b := mustProvider(t, configFor(idpA)), mustProvider(t, cfgB)
	var current *oidc.Provider
	calls := 0
	m := oidc.Method(func() *oidc.Provider {
		calls++
		return current
	})
	for i, step := range []struct {
		provider *oidc.Provider
		issuer   string
		name     string
		on       bool
	}{
		{a, idpA.Issuer(), "Authelia", true},
		{b, idpB.Issuer(), "Keycloak", true},
		{nil, "", "", false},
	} {
		current = step.provider
		before := calls
		set, ok := wiring.ResolveOIDC(m)
		if !wiring.OIDCWired(m) || ok != step.on || set.Issuer != step.issuer || set.Name != step.name || calls != before+1 {
			t.Errorf("resolution %d = issuer %q, name %q, %t after %d calls, wired %t; want issuer %q, name %q, %t after 1, wired",
				i+1, set.Issuer, set.Name, ok, calls-before, wiring.OIDCWired(m), step.issuer, step.name, step.on)
		}
		if ok != (set.Begin != nil && set.Finish != nil) {
			t.Errorf("resolution %d answered %t with Begin set %t and Finish set %t", i+1, ok, set.Begin != nil, set.Finish != nil)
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
		"link":   {Intent: wiring.OIDCLink, SessionID: "session-1", UserID: 7, Redirect: "/settings"},
		"stepup": {Intent: wiring.OIDCStepUp, SessionID: "session-2", UserID: 9, Redirect: "/keys?new=1"},
		"invite": {Intent: wiring.OIDCInvite, InviteHash: []byte(strings.Repeat("0f", 32)), Redirect: "/welcome"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			idp := accesstest.NewIdP(t, accesstest.IdPOptions{})
			p := mustProvider(t, configFor(idp))
			set, ok := wiring.ResolveOIDC(oidc.Method(func() *oidc.Provider { return p }))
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
			flow, claims, err := set.Finish(httptest.NewRecorder(), back, b.session, cb)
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
