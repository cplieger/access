package accesshttp

import (
	"context"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
	"github.com/cplieger/go/core/errcode"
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

// answerKey carries the answer's header to answering, as an app's own
// middleware does.
type answerKey struct{}

func (h *callerHook) answering(r *http.Request, u *access.User, changed bool) {
	who := "nobody"
	if u != nil {
		who = u.Username
	}
	if changed {
		who += "!"
	}
	if header, ok := r.Context().Value(answerKey{}).(http.Header); ok {
		header.Set("Account-Hint", who)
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

const codeMismatch errcode.Code = "account_mismatch"

func callerEnv(t *testing.T, hook *callerHook) *env {
	t.Helper()
	o := envOptions{}
	o.handler = func(c *Config) {
		c.AdmitCaller, c.AdmitCallerCodes = hook.admit, []errcode.Code{codeMismatch, access.CodeRateLimited}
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
	hook := &callerHook{refuse: func(route string, p access.Principal) error {
		if p.User.Username == "alice@home" || route == "authAdminSecurityLog" {
			return mismatch
		}
		return nil
	}}
	e := callerEnv(t, hook)
	root := e.rootSession(t) // and alice
	alice := e.sessionCookie(t, "alice@home")
	profile, revoke, log := e.route(t, "authProfile"), e.route(t, "authKeyRevoke"), e.route(t, "authAdminSecurityLog")
	for name, tc := range map[string]struct {
		rt Route
		r  *http.Request
	}{
		"body_over_cap":  {profile, e.post(t, "authProfile", `{"display_name":"`+strings.Repeat("a", 80<<10)+`"}`, alice)},
		"bad_path_value": {revoke, e.at(t, "authKeyRevoke", "not-a-number", "", alice)},
		"bad_query":      {log, e.securityLog(t, "limit=many", root)},
		"a_change":       {profile, e.post(t, "authProfile", jsonBody(t, ProfileRequest{DisplayName: "Mallory"}), alice)},
	} {
		before := len(e.errs.all())
		w := do(tc.rt, tc.r)
		if errs := e.errs.all()[before:]; w.Code != http.StatusConflict || len(errs) != 1 || errs[0].Code != codeMismatch || errs[0].Detail != mismatch.Detail {
			t.Errorf("%s: %d %+v, want 409 account_mismatch", name, w.Code, errs)
		}
	}
	if u, _, err := e.mem.UserByUsername(t.Context(), "alice@home"); err != nil || u.DisplayName != "" {
		t.Errorf("alice's display name = %q, %v; want the refused change unwritten", u.DisplayName, err)
	}
	audits := e.audits.all()
	if len(audits) != 4 {
		t.Errorf("Audit received %d events, want one for each refusal", len(audits))
	}
	for _, a := range audits { // the standard's rule 10.5
		if a.Success || !strings.HasSuffix(a.Kind, "."+AuditFailure) || a.Reason != string(codeMismatch) || a.UserID == 0 || a.SessionID == "" {
			t.Errorf("Audit received %+v, want a failure naming the session and account_mismatch", a)
		}
	}
	hook.take()
	e.requireStatus(t, do(profile, e.post(t, "authProfile", jsonBody(t, ProfileRequest{DisplayName: "Root"}), root)), http.StatusOK)
	k := e.mintKey(t, "root@home", account.NewKey{Label: "ci", Rights: []string{access.RightAPIKeys}})
	e.requireStatus(t, do(e.route(t, "authKeys"), withBearer(e.post(t, "authKeys", ""), k.Plaintext)), http.StatusOK)
	if seen, _ := hook.take(); !slices.Equal(seen, []string{"authProfile by root@home", "authKeys by key of root@home"}) {
		t.Errorf("the hook saw %q, want each admitted caller once", seen)
	}
	if w := do(profile, e.post(t, "authProfile", jsonBody(t, ProfileRequest{DisplayName: "X"}))); w.Code != http.StatusUnauthorized {
		t.Errorf("no credential answered %d, want 401", w.Code)
	}
	login := e.route(t, "authLoginPassword")
	do(login, request(login, jsonBody(t, LoginRequest{Username: "alice@home", Password: testPassword})))
	if seen, _ := hook.take(); len(seen) != 0 {
		t.Errorf("the hook saw %q, want nobody for a caller refused and a public route", seen)
	}
}

// A hook that asks for a right names it as access does.
func TestAdmitCallerNamesTheRight(t *testing.T) {
	t.Parallel()
	hook := &callerHook{refuse: func(string, access.Principal) error {
		e := access.RightRequired("read", nil)
		return &e
	}}
	e := newEnv(t, envOptions{handler: func(c *Config) {
		c.AdmitCaller, c.AdmitCallerCodes = hook.admit, []errcode.Code{access.CodeRightRequired}
	}})
	got := e.requireRefused(t, do(e.route(t, "authSessions"), e.post(t, "authSessions", "", e.rootSession(t))), access.CodeRightRequired)
	if got.Right != "read" || !strings.Contains(got.Detail, `"read"`) {
		t.Errorf("right %q, detail %q; want read in both", got.Right, got.Detail)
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
	k := e.mintKey(t, "root@home", account.NewKey{Label: "ci", Rights: []string{access.RightAPIKeys}})
	w := do(e.route(t, "authKeys"), withBearer(e.post(t, "authKeys", ""), k.Plaintext))
	if p := e.keyPrincipal(t, k.Plaintext); !p.IsAPIKey() {
		t.Fatalf("the key admits %+v", p)
	}
	keys, err := e.mem.ListAPIKeys(t.Context())
	if err != nil || len(keys) != 1 || !keys[0].LastUsedAt.IsZero() {
		t.Errorf("keys = %+v, %v; want a refused request recorded as no use", keys, err)
	}
	if audits := e.audits.all(); len(audits) != 1 || audits[0].Kind != "authKeys."+AuditFailure || audits[0].Reason != "rate_limited" || audits[0].KeyID == 0 || !slices.Contains(AuditKinds(), audits[0].Kind) {
		t.Errorf("Audit received %+v, want one authKeys.failure naming the key and rate_limited", audits)
	}
	if w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") != "90" {
		t.Errorf("a key over its budget = %d, Retry-After %q; want 429 and 90", w.Code, w.Header().Get("Retry-After"))
	}
}

// TestAdmitCallerSignOut: a page alice left open never ends the session bob
// has in the same browser since, and signs out nobody else either. With no
// session, or one that ended, there is nothing to ask about.
func TestAdmitCallerSignOut(t *testing.T) {
	t.Parallel()
	hook := &callerHook{refuse: func(_ string, p access.Principal) error {
		if p.User.Username == "alice@home" {
			return &access.Error{Status: http.StatusConflict, Code: codeMismatch}
		}
		return nil
	}}
	e := callerEnv(t, hook)
	root := e.rootSession(t) // and alice
	var alice *http.Cookie
	logout := e.route(t, "authLogout")
	// Ten minutes of silence, so that any read that counts as activity would write.
	idle := func(cookie *http.Cookie) time.Time {
		s, found, err := e.mem.SessionByHash(t.Context(), access.SessionHash(cookie.Value))
		if err != nil || !found {
			t.Fatalf("SessionByHash: %v, %v", found, err)
		}
		return s.LastActivity
	}
	alice = e.storedSession(t, "alice@home", 10*time.Minute, 10*time.Minute)
	last := idle(alice)
	w := do(logout, e.post(t, "authLogout", "", alice))
	if got := idle(alice); !got.Equal(last) {
		t.Errorf("a refused sign-out moved the last activity from %v to %v", last, got)
	}
	if w.Code != http.StatusConflict || len(w.Result().Cookies()) != 0 || !e.authenticates(t, alice) {
		t.Errorf("refused sign-out = %d with cookies %v, want 409, no Set-Cookie and the session alive", w.Code, w.Result().Cookies())
	}
	if audits := e.audits.all(); len(audits) != 1 || audits[0].Kind != "authLogout."+AuditFailure || audits[0].UserID == 0 {
		t.Errorf("Audit received %+v, want one authLogout.failure naming alice", audits)
	}
	e.setUser(t, "alice@home", func(u *access.User) { u.Enabled = false })
	hook.take()
	e.requireStatus(t, do(logout, e.post(t, "authLogout", "", alice)), http.StatusNoContent) // it admits nobody any more
	for range 2 {                                                                            // the second time the session is gone
		e.requireStatus(t, do(logout, e.post(t, "authLogout", "", root)), http.StatusNoContent)
	}
	e.requireStatus(t, do(logout, e.post(t, "authLogout", "")), http.StatusNoContent)
	if seen, _ := hook.take(); !slices.Equal(seen, []string{"authLogout by root@home"}) {
		t.Errorf("the hook saw %q, want the one session that ended", seen)
	}
	kept := e.post(t, "authLogout", "", e.sessionCookie(t, "root@home"))
	e.shutdown(t)
	if w := do(logout, kept); w.Code != http.StatusServiceUnavailable || len(w.Result().Cookies()) != 0 {
		t.Errorf("a stopped store = %d with cookies %v, want 503 and no Set-Cookie", w.Code, w.Result().Cookies())
	}
}

// TestAdmitCallerNilError: a hook that returns a nil *access.Error as an
// error answers internal_error, as any other error outside its codes.
func TestAdmitCallerNilError(t *testing.T) {
	t.Parallel()
	hook := &callerHook{refuse: func(string, access.Principal) error {
		var none *access.Error
		return none
	}}
	e := callerEnv(t, hook)
	if w := do(e.route(t, "authMe"), e.post(t, "authMe", "", e.rootSession(t))); w.Code != http.StatusInternalServerError {
		t.Errorf("status %d, want 500", w.Code)
	}
}

// TestAdmitCallerCodes: every route that admits a caller, and the sign-out,
// lists the hook's codes, and no other does.
func TestAdmitCallerCodes(t *testing.T) {
	t.Parallel()
	e := callerEnv(t, &callerHook{})
	for _, rt := range e.h.Routes() {
		if got := slices.Contains(rt.Codes, codeMismatch); got != (rt.Class != ClassPublic || rt.Name == "authLogout") {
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
		"codes_without_hook": func(c *Config) { c.AdmitCallerCodes = []errcode.Code{codeMismatch} },
		"reserved_code":      func(c *Config) { c.AdmitCaller, c.AdmitCallerCodes = admit, []errcode.Code{access.CodeNotFound} },
	} {
		if err := build(edit); err == nil || !strings.Contains(err.Error(), "AdmitCaller") {
			t.Errorf("%s: New = %v, want a refusal naming AdmitCaller", name, err)
		}
	}
}

// TestAnsweringNamesTheAccount: a page learns whose account an answer speaks
// for. That is the admitted session's person, the person a sign-in just
// signed in, also from another person's session (marked "!"), and nobody after a
// sign-out or the end of one's own session. A key and a refused sign-in
// name none. It learns that before the answer's first byte, so a header the
// app sets there arrives.
func TestAnsweringNamesTheAccount(t *testing.T) {
	t.Parallel()
	hook := &callerHook{}
	e := callerEnv(t, hook)
	root := e.rootSession(t) // and alice
	alice, other, third := e.sessionCookie(t, "alice@home"), e.sessionCookie(t, "alice@home"), e.sessionCookie(t, "alice@home")
	k := e.mintKey(t, "root@home", account.NewKey{Label: "ci", Rights: []string{access.RightAPIKeys}})
	login, logout, me := e.route(t, "authLoginPassword"), e.route(t, "authLogout"), e.route(t, "authMe")
	signIn := func(password string, cookies ...*http.Cookie) *http.Request {
		return request(login, jsonBody(t, LoginRequest{Username: "alice@home", Password: password}), cookies...)
	}
	for _, tc := range []struct {
		name string
		rt   Route
		r    *http.Request
		want []string
	}{
		{"session", me, request(me, "", alice), []string{"alice@home"}},
		{"sign_in", login, signIn(testPassword), []string{"alice@home!"}},
		{"sign_in_from_another_session", login, signIn(testPassword, root), []string{"alice@home!"}},
		{"refused_sign_in", login, signIn("wrong-horse-battery-1"), nil},
		{"key", e.route(t, "authKeys"), withBearer(e.post(t, "authKeys", ""), k.Plaintext), nil},
		{"own_session_ended", e.route(t, "authSessionRevoke"), e.at(t, "authSessionRevoke", e.sessionIDOf(t, other), "", other), []string{"alice@home", "nobody!"}},
		{"another_session_ended", e.route(t, "authSessionRevoke"), e.at(t, "authSessionRevoke", e.sessionIDOf(t, third), "", alice), []string{"alice@home"}},
		{"sign_out", logout, e.post(t, "authLogout", "", alice), []string{"alice@home", "nobody!"}},
		{"sign_out_without_a_session", logout, e.post(t, "authLogout", ""), []string{"nobody!"}},
		{"refused_session", e.route(t, "authTOTPBegin"), e.post(t, "authTOTPBegin", "", e.storedSession(t, "alice@home", time.Hour, time.Minute)), []string{"alice@home"}},
	} {
		hook.take()
		next := tc.rt.Handler
		tc.rt.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), answerKey{}, w.Header())))
		})
		w := do(tc.rt, tc.r)
		if !strings.HasPrefix(tc.name, "refused") && w.Code >= 400 {
			t.Errorf("%s: status %d", tc.name, w.Code)
		}
		_, speaking := hook.take()
		if !slices.Equal(speaking, tc.want) {
			t.Errorf("%s: Answering named %q, want %q", tc.name, speaking, tc.want)
		}
		last := ""
		if len(tc.want) > 0 {
			last = tc.want[len(tc.want)-1]
		}
		if got := w.Result().Header.Get("Account-Hint"); got != last {
			t.Errorf("%s: the answer's header names %q, want %q", tc.name, got, last)
		}
	}
}

// TestAHooksWordsStayOutOfTheLog: a hook may put anything into its reason. The app's
// Audit hears it, and the log has the code of the refusal. A hook that ends with the
// request refuses nobody.
func TestAHooksWordsStayOutOfTheLog(t *testing.T) {
	const said = "hunter2"
	var next error
	hook := &callerHook{refuse: func(string, access.Principal) error { return next }}
	e := newEnv(t, envOptions{handler: func(c *Config) {
		c.AdmitCaller, c.AdmitCallerCodes = hook.admit, []errcode.Code{codeMismatch}
	}})
	e.createUser(t, "alice@home", userRights)
	rt := e.route(t, "authMe")
	next = &access.Error{Code: codeMismatch, Status: http.StatusConflict, Reason: said}
	if w := do(rt, request(rt, "", e.sessionCookie(t, "alice@home"))); w.Code != http.StatusConflict {
		t.Fatalf("status %d, want the hook's 409", w.Code)
	}
	lines, events := e.logs.Records("auth.request."), e.audits.all()
	if len(lines) != 1 || len(events) != 1 || events[0].Reason != said {
		t.Fatalf("lines %v and events %+v, want one of each, the event with the hook's reason", lines, events)
	}
	lines[0].Attrs(func(a slog.Attr) bool {
		if a.Key == "reason" && a.Value.String() != string(codeMismatch) || strings.Contains(a.Value.String(), said) {
			t.Errorf("%s = %q, want the code and not the hook's words", a.Key, a.Value)
		}
		return true
	})
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	next = ctx.Err()
	do(rt, request(rt, "", e.sessionCookie(t, "alice@home")).WithContext(ctx))
	if broken, gone := e.logs.CountMsg("access.hook.code_unknown"), len(e.audits.all()); broken != 0 || gone != 1 {
		t.Errorf("%d errors of the hook and %d events in all, want none and the one from before", broken, gone)
	}
}
