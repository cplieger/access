package accesswire_test

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/accesswire"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/ratelimit"
	"github.com/cplieger/go/core/errcode"
	"github.com/cplieger/go/core/masked"
	"github.com/cplieger/go/httpserver/v3"
	"github.com/cplieger/go/httpwire"
)

// setupApp is an app nobody has set up, with one call for its first setup.
type setupApp struct {
	logs     syncBuffer
	store    accesstest.DirectStore
	accounts *account.Service
	guard    *accesswire.Guard
	api      *httpwire.API
	code     string
	heard    []access.AuditEvent
	ran      int
}

func newSetupApp(t *testing.T, rules account.Rules, edits ...func(*httpwire.Endpoint)) *setupApp {
	t.Helper()
	a := &setupApp{store: accesstest.Direct(accesstest.NewMemStore())}
	authn, err := access.New(a.store, access.Config{Logger: slog.New(slog.DiscardHandler), Cookie: access.CookieConfig{Name: "setup_session"}})
	if err != nil {
		t.Fatal(err)
	}
	a.accounts = newService(t, a.store, authn, func() account.Rules { return rules }, func(c *account.Config) {
		limits := ratelimit.DefaultConfig()
		limits.IP.Limit = 3
		limiter, err := ratelimit.New(t.Context(), limits)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = limiter.Shutdown(context.Background()) })
		c.Limiter = limiter
	}, slog.New(slog.DiscardHandler))
	code, err := a.accounts.IssueSetupToken(t.Context(), account.OutOfBand("cli"), 0)
	if err != nil {
		t.Fatal(err)
	}
	a.code = code.Reveal()
	if a.guard, err = accesswire.New(accesswire.Config{Accounts: a.accounts, Logger: slog.New(slog.NewTextHandler(&a.logs, nil)), Audit: func(_ *http.Request, e access.AuditEvent) { a.heard = append(a.heard, e) }}); err != nil {
		t.Fatal(err)
	}
	catalog, err := httpwire.NewCatalog(accesswire.Specs())
	if err != nil {
		t.Fatal(err)
	}
	table := &httpwire.Table{Catalog: catalog, Prefix: "/api", Schemes: []httpwire.Scheme{accesswire.SetupScheme()}, Endpoints: []httpwire.Endpoint{{
		Name: "backups.runs", Method: http.MethodGet, Path: "/backups/runs", Summary: "Read the backups", Description: "Reads the backups, in the first setup.",
		Access: accesswire.SetupAccess(),
	}}}
	for _, edit := range edits {
		edit(&table.Endpoints[0])
	}
	table.Areas = areas(table.Endpoints)
	keyRate, err := httpserver.NewKeyedRateLimiter(httpserver.KeyedRate{})
	if err != nil {
		t.Fatal(err)
	}
	list := func(ctx context.Context, _ call) (httpwire.None, error) {
		if _, ok := accesswire.Principal(ctx); ok {
			t.Error("the call has a person or a key, want nobody")
		}
		a.ran++
		return httpwire.None{}, nil
	}
	if a.api, err = httpwire.New(table, []httpwire.Binding{httpwire.Bind("backups.runs", list)}, httpwire.WithGuard(a.guard), httpwire.WithSchema([]byte(`{"openapi":"3.1.0"}`)),
		httpwire.WithKeyRate(keyRate), httpwire.WithCursorOwner(func(p httpwire.Principal) string { return p.Credential() })); err != nil {
		t.Fatal(err)
	}
	return a
}

// ask makes the call with code, and answers its status, code and reason.
func (a *setupApp) ask(t *testing.T, scheme, code string) (status int, refused errcode.Code, reason string) {
	t.Helper()
	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, scheme+"://192.0.2.1/api/backups/runs", http.NoBody)
	if code != "" {
		r.Header.Set(accesswire.SetupTokenHeader, code)
	}
	rec := httptest.NewRecorder()
	a.api.ServeHTTP(rec, r)
	if rec.Code < 400 {
		return rec.Code, "", ""
	}
	env, err := httpwire.DecodeEnvelope(rec.Body.Bytes())
	if err != nil {
		t.Fatalf("the answer %d is no envelope: %v", rec.Code, err)
	}
	return rec.Code, env.Code, env.Reason
}

// A call of the first setup runs for whoever has the code, which it does not
// spend, and for nobody else, in an app that asks no code for the setup too.
func TestSetupRow(t *testing.T) {
	for name, rules := range map[string]account.Rules{
		"asks_a_code_always": {},
		"asks_none_at_home":  {SetupTokenRequired: func(context.Context, account.Client) bool { return false }},
	} {
		t.Run(name, func(t *testing.T) {
			a := newSetupApp(t, rules)
			for i, tc := range []struct {
				scheme, code string
				want         errcode.Code
				reason       string
				status       int
			}{
				{"https", a.code, "", "", http.StatusNoContent},
				{"https", "", accesswire.CodeSetupRefused, accesswire.ReasonSetupTokenRequired, http.StatusForbidden},
				{"https", "not-the-code", accesswire.CodeSetupRefused, accesswire.ReasonSetupTokenInvalid, http.StatusForbidden},
				{"http", a.code, accesswire.CodeSetupRefused, accesswire.ReasonSetupNeedsHTTPS, http.StatusForbidden},
				{"https", a.code, "", "", http.StatusNoContent},
			} {
				if status, code, reason := a.ask(t, tc.scheme, tc.code); status != tc.status || code != tc.want || reason != tc.reason {
					t.Errorf("call %d = %d %s %s, want %d %s %s", i, status, code, reason, tc.status, tc.want, tc.reason)
				}
			}
			if n := strings.Count(a.logs.String(), "msg=auth.setup.refused reason=setup_refused client_ip=192.0.2.1 route=backups.runs"); n != 3 {
				t.Errorf("%d lines for three refused calls:\n%s", n, a.logs.String())
			}
			if a.ran != 2 {
				t.Errorf("the call ran %d times, want 2", a.ran)
			}
			client := account.Client{Secure: true}
			if _, err := a.accounts.SetupWithPassword(t.Context(), client, account.SetupPassword{Token: masked.NewSecret(a.code), Username: "owner@example.org", Password: masked.NewSecret("a-long-owner-password-9")}); err != nil {
				t.Fatalf("the setup with the same code = %v", err)
			}
			for _, sent := range []string{a.code, ""} {
				if _, code, reason := a.ask(t, "https", sent); code != accesswire.CodeSetupRefused || reason != accesswire.ReasonSetupComplete {
					t.Errorf("after the setup = %s %s, want %s", code, reason, accesswire.ReasonSetupComplete)
				}
			}
		})
	}
}

// Wrong codes count against the address, and the right one waits too then.
func TestSetupRowCountsWrongCodes(t *testing.T) {
	a := newSetupApp(t, account.Rules{})
	for range 3 {
		if _, code, reason := a.ask(t, "https", "not-the-code"); code != accesswire.CodeSetupRefused || reason != accesswire.ReasonSetupTokenInvalid {
			t.Fatalf("a wrong code = %s %s", code, reason)
		}
	}
	elsewhere := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://192.0.2.1/api/backups/runs", http.NoBody)
	elsewhere.RemoteAddr = "192.0.2.77:4711"
	elsewhere.Header.Set(accesswire.SetupTokenHeader, a.code)
	rec := httptest.NewRecorder()
	if a.api.ServeHTTP(rec, elsewhere); rec.Code != http.StatusNoContent {
		t.Errorf("the right code from another address = %d, want 204: only the one that guessed waits", rec.Code)
	}
	for _, code := range []string{"not-the-code", a.code} {
		if _, got, reason := a.ask(t, "https", code); got != accesswire.CodeSetupRefused || reason != accesswire.ReasonSetupTooManyTries {
			t.Errorf("after three wrong ones = %s %s, want %s", got, reason, accesswire.ReasonSetupTooManyTries)
		}
	}
	if len(a.heard) != 5 || a.heard[0].Reason != "setup_refused" || a.heard[0].IP != "192.0.2.1" || a.heard[0].UserID != 0 {
		t.Errorf("the audit heard %+v, want each refusal with its address and nobody's number", a.heard)
	}
	if err := a.accounts.Shutdown(t.Context()); err != nil {
		t.Fatal(err)
	}
	if status, code, _ := a.ask(t, "https", a.code); status != http.StatusServiceUnavailable || code != access.CodeAccountsUnavailable {
		t.Errorf("after Shutdown = %d %s, want 503 %s", status, code, access.CodeAccountsUnavailable)
	}
}

// A call that holds its connection would outlive the setup.
func TestSetupRowHoldsNoConnection(t *testing.T) {
	a := newSetupApp(t, account.Rules{}, func(ep *httpwire.Endpoint) { ep.Held = true })
	if _, code, reason := a.ask(t, "https", a.code); code != accesswire.CodeSetupRefused || reason != accesswire.ReasonSetupHolds || a.ran != 0 {
		t.Errorf("a row that holds = %s %s, ran %d times; want %s and no run", code, reason, a.ran, accesswire.ReasonSetupHolds)
	}
}

// The setup code stands on a row alone, or the app stops at its start.
func TestSetupAccessStandsAlone(t *testing.T) {
	a := newSetupApp(t, account.Rules{})
	for name, edit := range map[string]func(*httpwire.Access){
		"with_a_session": func(x *httpwire.Access) {
			x.Class, x.Schemes = httpwire.Scoped, append(x.Schemes, accesswire.SchemeSession)
		},
		"with_a_key":   func(x *httpwire.Access) { x.Schemes = append(x.Schemes, accesswire.SchemeKey) },
		"with_a_right": func(x *httpwire.Access) { x.Scope = rightRead },
		"as_a_session": func(x *httpwire.Access) { x.Class = httpwire.Session },
	} {
		t.Run(name, func(t *testing.T) {
			x := accesswire.SetupAccess()
			edit(&x)
			defer func() {
				if recover() == nil {
					t.Errorf("Codes(%+v) answered, want a panic", x)
				}
			}()
			a.guard.Codes(x)
		})
	}
}
