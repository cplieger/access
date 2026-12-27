package accesshttp

import (
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
)

// callerHook records each route and principal it sees and answers refuse's
// error, and each account Answering names.
type callerHook struct {
	refuse   func(route string, p access.Principal) error
	seen     []string // "route by who": a session's username, or key:<id owner>
	speaking []string // the username named, "nobody" for nil
	mu       sync.Mutex
}

func (h *callerHook) admit(_ *http.Request, route string, p access.Principal) error {
	who := "nobody"
	if p.User != nil {
		who = p.User.Username
	}
	if p.IsAPIKey() {
		who = "key of " + who
	}
	h.mu.Lock()
	h.seen = append(h.seen, route+" by "+who)
	h.mu.Unlock()
	if h.refuse == nil {
		return nil
	}
	return h.refuse(route, p)
}

func (h *callerHook) answering(_ *http.Request, u *access.User) {
	who := "nobody"
	if u != nil {
		who = u.Username
	}
	h.mu.Lock()
	h.speaking = append(h.speaking, who)
	h.mu.Unlock()
}

// take answers and forgets what the hook saw.
func (h *callerHook) take() (seen, speaking []string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	seen, speaking = h.seen, h.speaking
	h.seen, h.speaking = nil, nil
	return seen, speaking
}

const codeMismatch access.Code = "account_mismatch"

func callerEnv(t *testing.T, hook *callerHook) *env {
	t.Helper()
	o := allScopes
	o.handler = func(c *Config) {
		c.AdmitCaller, c.AdmitCallerCodes = hook.admit, []access.Code{codeMismatch, access.CodeRateLimited}
		c.Answering = hook.answering
	}
	return newEnv(t, o)
}

// TestAdmitCallerDecides: the app decides on the caller access admitted,
// before the request's path value, query or body is read, so the page of one
// person never acts through the session of another. A caller the guard
// refuses, and a route that admits none, never reach it.
func TestAdmitCallerDecides(t *testing.T) {
	t.Parallel()
	mismatch := &access.Error{Status: http.StatusConflict, Code: codeMismatch, Detail: "This page was made for another account."}
	hook := &callerHook{refuse: func(_ string, p access.Principal) error {
		if p.User.Username == "alice" {
			return mismatch
		}
		return nil
	}}
	e := callerEnv(t, hook)
	root := e.rootSession(t) // and alice
	alice := e.sessionCookie(t, "alice")
	profile, revoke := e.route(t, "authProfile"), e.route(t, "authKeyRevoke")
	for name, tc := range map[string]struct {
		rt Route
		r  *http.Request
	}{
		"body_over_cap":  {profile, e.post(t, "authProfile", `{"display_name":"`+strings.Repeat("a", 80<<10)+`"}`, alice)},
		"bad_path_value": {revoke, e.at(t, "authKeyRevoke", "not-a-number", "", alice)},
		"a_change":       {profile, e.post(t, "authProfile", jsonBody(t, ProfileRequest{DisplayName: "Mallory"}), alice)},
	} {
		before := len(e.errs.all())
		w := do(tc.rt, tc.r)
		if errs := e.errs.all()[before:]; w.Code != http.StatusConflict || len(errs) != 1 || errs[0].Code != codeMismatch || errs[0].Detail != mismatch.Detail {
			t.Errorf("%s: %d %+v, want 409 account_mismatch", name, w.Code, errs)
		}
	}
	if u, _, err := e.mem.UserByUsername(t.Context(), "alice"); err != nil || u.DisplayName != "" {
		t.Errorf("alice's display name = %q, %v; want the refused change unwritten", u.DisplayName, err)
	}
	if audits := e.audits.all(); len(audits) != 0 {
		t.Errorf("Audit received %v, want nothing for the hook's refusals", audits)
	}
	hook.take()
	e.requireStatus(t, do(profile, e.post(t, "authProfile", jsonBody(t, ProfileRequest{DisplayName: "Root"}), root)), http.StatusOK)
	k := e.mintKey(t, "root", account.NewKey{Label: "ci", Scopes: []string{scopeKeysName}})
	e.requireStatus(t, do(e.route(t, "authKeys"), withBearer(e.post(t, "authKeys", ""), k.Plaintext)), http.StatusOK)
	if seen, _ := hook.take(); !slices.Equal(seen, []string{"authProfile by root", "authKeys by key of root"}) {
		t.Errorf("the hook saw %q, want each admitted caller once", seen)
	}
	if w := do(profile, e.post(t, "authProfile", jsonBody(t, ProfileRequest{DisplayName: "X"}))); w.Code != http.StatusUnauthorized {
		t.Errorf("no credential answered %d, want 401", w.Code)
	}
	login := e.route(t, "authLoginPassword")
	do(login, request(login, jsonBody(t, LoginRequest{Username: "alice", Password: testPassword})))
	if seen, _ := hook.take(); len(seen) != 0 {
		t.Errorf("the hook saw %q, want nobody for a caller refused and a public route", seen)
	}
}

// TestAdmitCallerRateLimits: RFC 9110 §10.2.3 and RFC 6585 §4. The app's own
// budget for a key answers 429 with Retry-After, though access answers that
// code itself elsewhere.
func TestAdmitCallerRateLimits(t *testing.T) {
	t.Parallel()
	hook := &callerHook{refuse: func(_ string, p access.Principal) error {
		if p.IsAPIKey() {
			return &access.Error{Code: access.CodeRateLimited, RetryAfter: 90 * time.Second}
		}
		return nil
	}}
	e := callerEnv(t, hook)
	e.rootSession(t)
	k := e.mintKey(t, "root", account.NewKey{Label: "ci", Scopes: []string{scopeKeysName}})
	w := do(e.route(t, "authKeys"), withBearer(e.post(t, "authKeys", ""), k.Plaintext))
	if w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") != "90" {
		t.Errorf("a key over its budget = %d, Retry-After %q; want 429 and 90", w.Code, w.Header().Get("Retry-After"))
	}
}

// TestAdmitCallerCodes: every route that admits a caller lists the hook's
// codes, and no other does.
func TestAdmitCallerCodes(t *testing.T) {
	t.Parallel()
	e := callerEnv(t, &callerHook{})
	for _, rt := range e.h.Routes() {
		if got := slices.Contains(rt.Codes, codeMismatch); got != (rt.Class != ClassPublic) {
			t.Errorf("%s (class %v) lists account_mismatch: %t", rt.Name, rt.Class, got)
		}
	}
	build := func(edit func(*Config)) error {
		c := Config{Account: e.svc, Errors: func(http.ResponseWriter, *http.Request, access.Error) {}, Prefix: "/api/auth", OIDCPrefix: "/api/auth/oidc"}
		edit(&c)
		_, err := New(c)
		return err
	}
	admit := func(*http.Request, string, access.Principal) error { return nil }
	for name, edit := range map[string]func(*Config){
		"hook_without_codes": func(c *Config) { c.AdmitCaller = admit },
		"codes_without_hook": func(c *Config) { c.AdmitCallerCodes = []access.Code{codeMismatch} },
		"reserved_code":      func(c *Config) { c.AdmitCaller, c.AdmitCallerCodes = admit, []access.Code{access.CodeNotFound} },
	} {
		if err := build(edit); err == nil || !strings.Contains(err.Error(), "AdmitCaller") {
			t.Errorf("%s: New = %v, want a refusal naming AdmitCaller", name, err)
		}
	}
}

// TestAnsweringNamesTheAccount: a page learns whose account an answer speaks
// for. That is the admitted session's person, the person a sign-in just
// signed in, also from another person's session, and nobody after a
// sign-out. A key and a refused sign-in name none.
func TestAnsweringNamesTheAccount(t *testing.T) {
	t.Parallel()
	hook := &callerHook{}
	e := callerEnv(t, hook)
	root := e.rootSession(t) // and alice
	alice := e.sessionCookie(t, "alice")
	k := e.mintKey(t, "root", account.NewKey{Label: "ci", Scopes: []string{scopeKeysName}})
	login, logout, me := e.route(t, "authLoginPassword"), e.route(t, "authLogout"), e.route(t, "authMe")
	signIn := func(password string, cookies ...*http.Cookie) *http.Request {
		return request(login, jsonBody(t, LoginRequest{Username: "alice", Password: password}), cookies...)
	}
	for _, tc := range []struct {
		name string
		rt   Route
		r    *http.Request
		want []string
	}{
		{"session", me, request(me, "", alice), []string{"alice"}},
		{"sign_in", login, signIn(testPassword), []string{"alice"}},
		{"sign_in_from_another_session", login, signIn(testPassword, root), []string{"alice"}},
		{"refused_sign_in", login, signIn("wrong-horse-battery-1"), nil},
		{"key", e.route(t, "authKeys"), withBearer(e.post(t, "authKeys", ""), k.Plaintext), nil},
		{"sign_out", logout, e.post(t, "authLogout", "", alice), []string{"nobody"}},
	} {
		hook.take()
		do(tc.rt, tc.r)
		if _, speaking := hook.take(); !slices.Equal(speaking, tc.want) {
			t.Errorf("%s: Answering named %q, want %q", tc.name, speaking, tc.want)
		}
	}
}
