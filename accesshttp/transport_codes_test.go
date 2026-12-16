package accesshttp

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strconv"
	"sync/atomic"
	"testing"
	"testing/iotest"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
)

// TestTransportCodeMap holds each transport refusal to the fleet's generic
// code its meaning has (RFC 9110 §15.5.1 400, §15.5.5 404, §15.5.6 405,
// §15.5.14 413, §15.5.16 415; RFC 6585 §4 429) through the mounted handler,
// each with its reason and refused fields: bad_body for a body that is not one JSON value,
// invalid_body for one the request type refuses, bad_query for a refused
// query, not_found for a path value outside its grammar, and bad_request
// for the request as a whole.
func TestTransportCodeMap(t *testing.T) {
	t.Parallel()
	login := func(e *env, body string) *http.Request { return e.post(t, "authLoginPassword", body) }
	cases := []struct {
		name, code, reason, fields string
		opts                       envOptions
		build                      func(t *testing.T, e *env) (string, *http.Request)
	}{
		{name: "text_plain", code: "unsupported_media_type", reason: "content_type", build: func(t *testing.T, e *env) (string, *http.Request) {
			r := login(e, `{"username":"a","password":"p"}`)
			r.Header.Set("Content-Type", "text/plain")
			return "authLoginPassword", r
		}},
		{name: "unreadable", code: "bad_body", reason: "body", build: func(t *testing.T, e *env) (string, *http.Request) {
			r := login(e, `{}`)
			r.Body = readCloser{iotest.ErrReader(errors.New("connection reset"))}
			return "authLoginPassword", r
		}},
		{name: "array", code: "invalid_body", reason: "body", build: func(t *testing.T, e *env) (string, *http.Request) {
			return "authLoginPassword", login(e, `[]`)
		}},
		{name: "repeated_member", code: "bad_body", reason: "malformed_json", fields: "username:malformed", build: func(t *testing.T, e *env) (string, *http.Request) {
			return "authLoginPassword", login(e, `{"username":"a","username":"b","password":"p"}`)
		}},
		{name: "trailing_value", code: "bad_body", reason: "trailing_data", build: func(t *testing.T, e *env) (string, *http.Request) {
			return "authLoginPassword", login(e, `{"username":"a","password":"p"} {}`)
		}},
		{name: "unknown_member", code: "invalid_body", reason: "unknown_field", fields: "admin:unknown", build: func(t *testing.T, e *env) (string, *http.Request) {
			return "authLoginPassword", login(e, `{"username":"a","password":"p","admin":true}`)
		}},
		{name: "mistyped_member", code: "invalid_body", fields: "username:malformed", build: func(t *testing.T, e *env) (string, *http.Request) {
			return "authLoginPassword", login(e, `{"username":7,"password":"p"}`)
		}},
		{name: "missing_ticket", code: "invalid_body", fields: "ticket:required", build: func(t *testing.T, e *env) (string, *http.Request) {
			return "authLoginCode", e.post(t, "authLoginCode", `{"code":"123456"}`)
		}},
		{name: "token_in_query", code: "bad_query", reason: "token_in_query", fields: "token:unknown", build: func(t *testing.T, e *env) (string, *http.Request) {
			r := e.post(t, "authSetupPassword", jsonBody(t, SetupPasswordRequest{Username: "owner", Password: testPassword}))
			r.URL.RawQuery = "token=x"
			return "authSetupPassword", r
		}},
		{name: "path_value", code: "not_found", build: func(t *testing.T, e *env) (string, *http.Request) {
			e.createUser(t, "alice", access.RoleUser)
			return "authKeyRevoke", requestFor(e.route(t, "authKeyRevoke"), "x1", "", e.sessionCookie(t, "alice"))
		}},
		{name: "two_authorization_lines", code: "auth_mixed_credentials", build: func(t *testing.T, e *env) (string, *http.Request) {
			e.createUser(t, "alice", access.RoleUser)
			key := e.mintKey(t, "alice", account.NewKey{Label: "ci"})
			r := withBearer(request(e.route(t, "authMe"), ""), key.Plaintext)
			r.Header.Add("Authorization", "Bearer "+key.Plaintext.Reveal())
			return "authMe", r
		}},
		{name: "cookie_and_bearer", code: "auth_mixed_credentials", build: func(t *testing.T, e *env) (string, *http.Request) {
			e.createUser(t, "alice", access.RoleUser)
			key := e.mintKey(t, "alice", account.NewKey{Label: "ci"})
			return "authMe", withBearer(request(e.route(t, "authMe"), "", e.sessionCookie(t, "alice")), key.Plaintext)
		}},
		{name: "wrong_method", code: "method_not_allowed", build: func(t *testing.T, e *env) (string, *http.Request) {
			r := login(e, "")
			r.Method = http.MethodGet
			return "authLoginPassword", r
		}},
		{name: "over_cap", code: "body_too_large", build: func(t *testing.T, e *env) (string, *http.Request) {
			return "authLoginPassword", login(e, `{"username":"a","password":`+longBody(5<<10)+`}`)
		}},
		{name: "rate_limited", code: "rate_limited", opts: limited, build: func(t *testing.T, e *env) (string, *http.Request) {
			e.createUser(t, "alice", access.RoleUser)
			e.spendAttempt(t)
			return "authLoginPassword", login(e, signInBody(t, "alice"))
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t, tc.opts)
			route, r := tc.build(t, e)
			before := len(e.errs.all())
			w := do(e.route(t, route), r)
			errs := e.errs.all()[before:]
			if len(errs) != 1 || string(errs[0].Code) != tc.code || errs[0].Reason != tc.reason || fieldsText(errs[0]) != tc.fields {
				t.Fatalf("status %d, refusals %+v; want one %s reason %q fields %q", w.Code, errs, tc.code, tc.reason, tc.fields)
			}
			if want := transportStatus[tc.code]; w.Code != want || want == 0 {
				t.Errorf("status %d, want %d", w.Code, want)
			}
		})
	}
}

// transportStatus is each transport code's status from its standard, not
// from access's table: RFC 9110 sections 15.5.1 (400), 15.5.5 (404), 15.5.6
// (405), 15.5.14 (413), 15.5.16 (415), 15.6.1 (500) and 15.6.4 (503), and
// RFC 6585 section 4 (429).
var transportStatus = map[string]int{
	"bad_request": 400, "bad_body": 400, "invalid_body": 400, "bad_query": 400,
	"auth_mixed_credentials": 400, "not_found": 404, "method_not_allowed": 405,
	"body_too_large": 413, "unsupported_media_type": 415, "rate_limited": 429,
	"internal_error": 500, "accounts_unavailable": 503,
}

type readCloser struct{ io.Reader }

func (readCloser) Close() error { return nil }

// failingReads is a store whose every read and write fails while down is
// set, as a store that has lost its database does.
type failingReads struct {
	account.Store
	down *atomic.Bool
}

var errStoreDown = errors.New("test store: down")

func (s failingReads) Update(ctx context.Context, fn func(account.Tx) error) error {
	if s.down.Load() {
		return errStoreDown
	}
	return s.Store.Update(ctx, fn)
}

func (s failingReads) UserByUsername(ctx context.Context, name string) (*access.User, bool, error) {
	if s.down.Load() {
		return nil, false, errStoreDown
	}
	return s.Store.UserByUsername(ctx, name)
}

func (s failingReads) SessionByHash(ctx context.Context, h access.Hash) (*access.Session, bool, error) {
	if s.down.Load() {
		return nil, false, errStoreDown
	}
	return s.Store.SessionByHash(ctx, h)
}

// TestAccountsUnavailableNeverCounted is the standard's rule 12.2 and
// RFC 9110 §15.6.4 with §10.2.3: a store that fails answers 503
// accounts_unavailable with a positive Retry-After, on a sign-in and on a
// session route, and the refusal is no failed attempt: the IP limiter
// still holds its one attempt, and no failure is audited.
func TestAccountsUnavailableNeverCounted(t *testing.T) {
	t.Parallel()
	down := &atomic.Bool{}
	e := newEnv(t, with(limited, envOptions{store: func(m *accesstest.MemStore) account.Store { return failingReads{Store: m, down: down} }}))
	e.createUser(t, "alice", access.RoleUser)
	cookie := e.sessionCookie(t, "alice")
	down.Store(true)
	audits := len(e.audits.all())
	for name, r := range map[string]*http.Request{
		"authLoginPassword": e.post(t, "authLoginPassword", jsonBody(t, LoginRequest{Username: "alice", Password: "wrong-horse-battery-staple-9"})), // gitleaks:allow (test fixture password)
		"authMe":            request(e.route(t, "authMe"), "", cookie),
	} {
		before := len(e.errs.all())
		w := do(e.route(t, name), r)
		errs := e.errs.all()[before:]
		if w.Code != http.StatusServiceUnavailable || len(errs) != 1 || errs[0].Code != "accounts_unavailable" {
			t.Errorf("%s: status %d refusals %+v, want 503 accounts_unavailable", name, w.Code, errs)
		}
		if s, err := strconv.Atoi(w.Header().Get("Retry-After")); err != nil || s <= 0 {
			t.Errorf("%s: Retry-After %q, want a positive number of seconds", name, w.Header().Get("Retry-After"))
		}
	}
	if ev := e.audits.all()[audits:]; len(ev) != 0 {
		t.Errorf("audited %+v, want no failure", ev)
	}
	down.Store(false)
	w := do(e.route(t, "authLoginPassword"), e.post(t, "authLoginPassword", jsonBody(t, LoginRequest{Username: "alice", Password: "wrong-horse-battery-staple-9"}))) // gitleaks:allow (test fixture password)
	if got := e.errs.all(); w.Code != http.StatusUnauthorized || got[len(got)-1].Code != access.CodeInvalidCredentials {
		t.Errorf("the next sign-in = %d %+v, want auth_invalid_credentials: the outage spent the IP's one attempt", w.Code, got[len(got)-1])
	}
}
