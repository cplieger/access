package accesswire_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/accesswire"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/oidc"
)

// The user, 27 December: the app shows an admin days before that the login service
// cannot be asked.
func TestConditions(t *testing.T) {
	t.Parallel()
	idp := accesstest.NewIdP(t, accesstest.IdPOptions{LastingKeys: true, Refresh: func(w http.ResponseWriter, _ *http.Request, _ http.Handler) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"unauthorized_client"}`)) // RFC 6749 section 5.2
	}})
	provider, err := oidc.NewProvider(t.Context(), oidc.Config{
		IssuerURL: idp.Issuer(), ClientID: idp.ClientID(), ClientSecret: access.NewSecret(idp.ClientSecret()), Name: "Authelia",
		RedirectURL: "https://app.example/callback", HTTPClient: idp.Client(), LastingKeys: access.NewEphemeralSealer(),
	})
	if err != nil {
		t.Fatal(err)
	}
	f := newFixture(t, setup{rules: func() account.Rules { return account.Rules{OIDC: oidc.Method(provider)} }})
	codes := func(want ...string) {
		t.Helper()
		got, err := accesswire.Conditions(t.Context(), f.accounts)
		if err != nil || len(got) != len(want) {
			t.Fatalf("Conditions = %+v, %v; want %q", got, err, want)
		}
		for i := range want {
			if err := accesswire.ConditionCodes().Check(got[i]); err != nil {
				t.Error(err)
			}
			if got[i].Code != want[i] {
				t.Errorf("condition %d = %s, want %s", i, got[i].Code, want[i])
			}
		}
	}
	codes()
	people := map[string]time.Duration{accesstest.DefaultIdPSubject: 0, "b@home": 2 * 24 * time.Hour, "c@home": 4 * 24 * time.Hour, "d@home": 5 * 24 * time.Hour}
	now := time.Now()
	for name, silent := range people {
		u := &access.User{Username: name, Enabled: true, OIDC: access.OIDCIdentity{Issuer: idp.Issuer(), Subject: name}, WebAuthnHandle: access.GenerateWebAuthnHandle()}
		if err := f.store.CreateUser(t.Context(), u); err != nil {
			t.Fatal(err)
		}
		rec := account.ProviderCheck{UserID: u.ID, SignedInAt: now, GoodAt: now}
		if silent > 0 {
			rec.SilentSince = now.Add(-silent)
		}
		if err := f.store.SetProviderCheck(t.Context(), rec); err != nil {
			t.Fatal(err)
		}
	}
	codes("login_service_silent")
	got, _ := accesswire.Conditions(t.Context(), f.accounts)
	if n, _ := got[0].Facts.Number("people_count"); n != 2 {
		t.Errorf("people_count = %v, want the two of four and five days", n)
	}
	if at, _ := got[0].Facts.Instant("signed_out_at"); at.Sub(now.Add(2*24*time.Hour)).Abs() > time.Second {
		t.Errorf("signed_out_at = %v, want a week after the first silence", at)
	}
	signInThrough(t, f.accounts, idp)
	for end := time.Now().Add(20 * time.Second); time.Now().Before(end); time.Sleep(time.Millisecond) {
		if s, err := f.accounts.ProviderSilence(t.Context(), 0); err != nil || !s.Denied.IsZero() {
			break
		}
	}
	codes("login_service_silent", "login_service_not_asked")
}

// signInThrough signs in an account through idp, whose question right after it is
// refused.
func signInThrough(t *testing.T, svc *account.Service, idp *accesstest.IdP) {
	t.Helper()
	ctx := context.Background()
	client := account.Client{ClientAddr: access.ClientAddr{Peer: netip.MustParseAddr("192.0.2.1"), Direct: true, Secure: true}}
	rec := httptest.NewRecorder()
	authURL, err := svc.OIDCStart(client, rec, httptest.NewRequestWithContext(ctx, http.MethodPost, "https://app.example/start", http.NoBody), "/")
	if err != nil {
		t.Fatal(err)
	}
	browser := &http.Client{Transport: idp.Client().Transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := browser.Get(authURL)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	loc, err := resp.Location()
	if err != nil {
		t.Fatal(err)
	}
	back := httptest.NewRequestWithContext(ctx, http.MethodGet, loc.String(), http.NoBody)
	for _, c := range rec.Result().Cookies() {
		back.AddCookie(c)
	}
	q := loc.Query()
	if _, _, err := svc.OIDCFinish(ctx, client, access.Principal{}, httptest.NewRecorder(), back, access.OIDCCallback{State: q.Get("state"), Code: q.Get("code")}); err != nil {
		t.Fatalf("OIDCFinish = %v", err)
	}
}
