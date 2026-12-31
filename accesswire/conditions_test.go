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
	"github.com/cplieger/go/core/masked"
	"github.com/cplieger/go/core/sealed"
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
		IssuerURL: idp.Issuer(), ClientID: idp.ClientID(), ClientSecret: masked.NewSecret(idp.ClientSecret()), Name: "Authelia",
		RedirectURL: "https://app.example/callback", HTTPClient: idp.Client(), LastingKeys: sealed.NewEphemeral(),
	})
	if err != nil {
		t.Fatal(err)
	}
	f := newFixture(t, setup{rules: func() account.Rules { return account.Rules{OIDC: oidc.Method(provider)} }})
	codes := func(want ...string) {
		t.Helper()
		want = append(want, "second_factor_off") // the fixture asks for none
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
	now := time.Now()
	const day = 24 * time.Hour
	for name, p := range map[string]struct{ good, silent, asked time.Duration }{
		accesstest.DefaultIdPSubject: {asked: time.Hour},
		"b@home":                     {good: 9 * day, silent: 2 * day},
		"c@home":                     {good: 5 * day, silent: 4 * day},
		"d@home":                     {good: 5 * day}, // whose key is lost
		"on holiday":                 {good: 30 * day, silent: 30 * day, asked: 30 * day},
	} {
		u := &access.User{Username: name, Enabled: true, OIDC: access.OIDCIdentity{Issuer: idp.Issuer(), Subject: name}, WebAuthnHandle: access.GenerateWebAuthnHandle()}
		if err := f.store.CreateUser(t.Context(), u); err != nil {
			t.Fatal(err)
		}
		rec := account.ProviderCheck{UserID: u.ID, SignedInAt: now, GoodAt: now.Add(-p.good), AskedAt: now.Add(-p.asked)}
		if p.silent > 0 {
			rec.SilentSince = now.Add(-p.silent)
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
	client := account.Client{Peer: netip.MustParseAddr("192.168.1.20"), Direct: true, Secure: true}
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

// Rule 1.4 of the security standard: a sign-in from the internet while nobody has to have a
// second factor is a problem that names the person.
func TestConditionsOfASecondFactorThatIsOff(t *testing.T) {
	t.Parallel()
	f := newFixture(t, setup{})
	u := &access.User{Username: "alice@home", Enabled: true, WebAuthnHandle: access.GenerateWebAuthnHandle()}
	if err := f.store.CreateUser(t.Context(), u); err != nil {
		t.Fatal(err)
	}
	const day = 24 * time.Hour
	first := time.Now().UTC().Truncate(time.Second).Add(-60 * day)
	off := account.FactorOff{Since: first.Add(-time.Hour), First: first, Last: first.Add(31 * day), UserID: u.ID}
	if err := f.store.SetFactorOff(t.Context(), off); err != nil {
		t.Fatal(err)
	}
	got, err := accesswire.Conditions(t.Context(), f.accounts)
	if err != nil || len(got) != 2 {
		t.Fatalf("Conditions = %+v, %v; want two", got, err)
	}
	for i := range got {
		if err := accesswire.ConditionCodes().Check(got[i]); err != nil {
			t.Error(err)
		}
	}
	who, _ := got[1].Facts.Text("person")
	last, _ := got[1].Facts.Instant("last_at")
	if got[0].Code != "second_factor_off" || !got[0].Since.Equal(off.Since) || got[1].Code != "second_factor_off_outside" || !got[1].Since.Equal(first) || who != "alice@home" || !last.Equal(off.Last) {
		t.Errorf("Conditions = %+v, want the warning and the problem that names alice", got)
	}
	off.Last = first.Add(30 * day)
	if err := f.store.SetFactorOff(t.Context(), off); err != nil {
		t.Fatal(err)
	}
	if got, err := accesswire.Conditions(t.Context(), f.accounts); err != nil || len(got) != 1 || got[0].Code != "second_factor_off" {
		t.Errorf("Conditions 30 days after the last one = %+v, %v; want the warning alone", got, err)
	}
	if err := f.store.SetFactorOff(t.Context(), account.FactorOff{}); err != nil {
		t.Fatal(err)
	}
	if got, err := accesswire.Conditions(t.Context(), f.accounts); err != nil || len(got) != 0 {
		t.Errorf("Conditions with the factor on = %+v, %v; want none", got, err)
	}
}
