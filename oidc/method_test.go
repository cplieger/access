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
// Specification, The zero value), which resolves to no set.
func TestMethod_nilIsTheZeroValue(t *testing.T) {
	t.Parallel()
	m := oidc.Method(nil)
	if !reflect.DeepEqual(m, wiring.OIDC{}) {
		t.Errorf("Method(nil) = %+v, want the zero value", m)
	}
	if _, ok := wiring.ResolveOIDC(m); ok {
		t.Error("ResolveOIDC(Method(nil)) = true, want false")
	}
}

// TestMethod_resolvesCurrentOnce checks that each resolution calls current
// once and builds the set over the provider it answers then, and that a nil
// *Provider resolves to no set, the set being built only
// after the nil check (The Go Programming Language Specification, Selectors:
// evaluating a field of a nil pointer panics).
func TestMethod_resolvesCurrentOnce(t *testing.T) {
	t.Parallel()
	idpA, idpB := accesstest.NewIdP(t, accesstest.IdPOptions{}), accesstest.NewIdP(t, accesstest.IdPOptions{})
	a, b := mustProvider(t, configFor(idpA)), mustProvider(t, configFor(idpB))
	app := newBrowser(t)
	var current *oidc.Provider
	calls := 0
	m := oidc.Method(func() *oidc.Provider {
		calls++
		return current
	})
	for i, step := range []struct {
		provider *oidc.Provider
		issuer   string
	}{
		{a, idpA.Issuer()},
		{b, idpB.Issuer()},
		{nil, ""},
	} {
		current = step.provider
		before := calls
		set, ok := wiring.ResolveOIDC(m)
		if on := step.provider != nil; ok != on || on != (set.Begin != nil && set.Finish != nil) || calls != before+1 {
			t.Errorf("resolution %d = %t with Begin set %t and Finish set %t after %d calls; want %t after 1", i+1, ok, set.Begin != nil, set.Finish != nil, calls-before, on)
		}
		if !ok {
			continue
		}
		start := httptest.NewRequest(http.MethodPost, app.app.String()+"auth/start", nil)
		url, err := set.Begin(httptest.NewRecorder(), start, app.session, wiring.OIDCBegin{Intent: wiring.OIDCSignIn, Redirect: "/"})
		if err != nil || !strings.HasPrefix(url, step.issuer) {
			t.Errorf("resolution %d begins at %q (%v), want at %s", i+1, url, err, step.issuer)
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
