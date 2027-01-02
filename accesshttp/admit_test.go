package accesshttp

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/go/core/errcode"
	"github.com/cplieger/go/core/masked"
)

func routeNames(rs []Route) []string {
	out := make([]string, len(rs))
	for i := range rs {
		out[i] = rs[i].Name
	}
	return out
}

// Go's net/http.ServeMux answers 404 for a path nothing is mounted on, so
// a name the app misspells must be refused before it listens, or the route
// it meant to keep or drop is silently mounted or missing. Select is a
// closed surface; Without keeps every route a later version adds.
func TestSelectWithout(t *testing.T) {
	t.Parallel()
	e := newEnv(t, envOptions{})
	all := routeNames(e.h.Routes())
	t.Run("unknown_names_refused", func(t *testing.T) {
		t.Parallel()
		for _, call := range []func(...string) ([]Route, error){e.h.Select, e.h.Without} {
			rs, err := call("authLoginPassword", "nope", "", "nada")
			if err == nil || rs != nil || !strings.Contains(err.Error(), `"nope"`) || !strings.Contains(err.Error(), `""`) || !strings.Contains(err.Error(), `"nada"`) {
				t.Errorf("(%q) = %d routes, %v; want a refusal naming every unknown name", []string{"authLoginPassword", "nope", "", "nada"}, len(rs), err)
			}
		}
	})
	t.Run("repeated_name_refused", func(t *testing.T) {
		t.Parallel()
		for _, call := range []func(...string) ([]Route, error){e.h.Select, e.h.Without} {
			if rs, err := call("authMe", "authMe"); err == nil || rs != nil || !strings.Contains(err.Error(), `"authMe" named twice`) {
				t.Errorf("(authMe, authMe) = %d routes, %v; want a refusal naming authMe", len(rs), err)
			}
		}
	})
	t.Run("select_answers_only_the_named", func(t *testing.T) {
		t.Parallel()
		rs, err := e.h.Select("authMe", "authLoginPassword")
		if got := routeNames(rs); err != nil || !slices.Equal(got, []string{"authLoginPassword", "authMe"}) {
			t.Errorf("Select(authMe, authLoginPassword) = %q, %v; want both in Routes order", got, err)
		}
		if rs, err := e.h.Select(); err != nil || len(rs) != 0 {
			t.Errorf("Select() = %d routes, %v; want none", len(rs), err)
		}
	})
	t.Run("without_answers_every_other", func(t *testing.T) {
		t.Parallel()
		rs, err := e.h.Without("authMe")
		if want := slices.DeleteFunc(slices.Clone(all), func(n string) bool { return n == "authMe" }); err != nil || !slices.Equal(routeNames(rs), want) {
			t.Errorf("Without(authMe) = %d routes, %v; want the %d others", len(rs), err, len(want))
		}
		if rs, err := e.h.Without(); err != nil || !slices.Equal(routeNames(rs), all) {
			t.Errorf("Without() = %d routes, %v; want all %d", len(rs), err, len(all))
		}
	})
	t.Run("a_later_route", func(t *testing.T) {
		t.Parallel()
		later := newEnv(t, envOptions{})
		later.h.routes = append(later.h.routes, Route{Name: "authLater"})
		without, err := later.h.Without("authMe")
		if err != nil || !slices.Contains(routeNames(without), "authLater") {
			t.Errorf("Without(authMe) = %v; want authLater mounted", err)
		}
		selected, err := later.h.Select("authMe")
		if err != nil || slices.Contains(routeNames(selected), "authLater") {
			t.Errorf("Select(authMe) = %q, %v; want authLater left out", routeNames(selected), err)
		}
	})
}

// Routes, Select and Without each answer a copy: editing one changes no
// route the Handler holds or answers next.
func TestRoutesAreCopies(t *testing.T) {
	t.Parallel()
	e := newEnv(t, envOptions{})
	edit := func(rs []Route) {
		for i := range rs {
			rs[i].Codes[0] = "edited"
			rs[i].Answers[0].Reasons = append(rs[i].Answers[0].Reasons[:0], "edited")
			for j := range rs[i].Params {
				rs[i].Params[j].Name = "edited"
			}
			for j := range rs[i].Markers {
				rs[i].Markers[j].Values[0] = "edited"
			}
		}
	}
	edit(e.h.Routes())
	selected, _ := e.h.Select("authAdminUsersDelete", routeOIDCCallback)
	edit(selected)
	without, _ := e.h.Without()
	edit(without)
	want := Descriptors(DescriptorConfig{Prefix: "/api/auth", OIDCPrefix: "/api/auth/oidc"})
	for i, rt := range e.h.Routes() {
		d := want[i]
		if !slices.Equal(rt.Codes, d.Codes) || fmt.Sprint(rt.Answers) != fmt.Sprint(d.Answers) || fmt.Sprint(rt.Params) != fmt.Sprint(d.Params) || fmt.Sprint(rt.Markers) != fmt.Sprint(d.Markers) {
			t.Errorf("%s: an edit of an answered copy reached the Handler", rt.Name)
		}
	}
}

// admitHook records each route it sees and answers refuse's error.
type admitHook struct {
	refuse func(route string) error
	seen   []string
	mu     sync.Mutex
}

func (a *admitHook) admit(_ *http.Request, route string) error {
	a.mu.Lock()
	a.seen = append(a.seen, route)
	a.mu.Unlock()
	return a.refuse(route)
}

func (a *admitHook) calls() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return slices.Clone(a.seen)
}

func hookEnv(t *testing.T, hook *admitHook, codes ...errcode.Code) *env {
	t.Helper()
	return newEnv(t, envOptions{handler: func(c *Config) { c.Admit, c.AdmitCodes = hook.admit, codes }})
}

// The standard's rule 11.3 and rule 5.1 decide the transport first, and
// rule 3.7 refuses a cookie beside a key, so the hook runs after them; it
// runs before any credential or body is read, so its refusal is one rule
// 10.5 sends to the request log and never to the audit.
func TestAdmitOrder(t *testing.T) {
	t.Parallel()
	closed := &access.Error{Code: access.CodeRegistrationClosed}
	t.Run("access_refuses_first", func(t *testing.T) {
		t.Parallel()
		hook := &admitHook{refuse: func(string) error { return closed }}
		e := hookEnv(t, hook, access.CodeRegistrationClosed)
		e.createUser(t, "alice@home", userRights)
		login := e.route(t, "authLoginPassword")
		body := jsonBody(t, LoginRequest{Username: "alice@home", Password: testPassword})
		crossSite := request(login, body)
		crossSite.Header.Set("Sec-Fetch-Site", "cross-site")
		wrongMethod := request(login, "")
		wrongMethod.Method = http.MethodGet
		mixed := withBearer(request(login, body, e.sessionCookie(t, "alice@home")), masked.NewSecret("ak_x"))
		for name, tc := range map[string]struct {
			r    *http.Request
			want errcode.Code
		}{
			"cross_origin":      {crossSite, access.CodeCrossOrigin},
			"method":            {wrongMethod, access.CodeMethodNotAllowed},
			"plain":             {requestAt(plainOrigin, login.Path, login, body), access.CodeHTTPSRequired},
			"cookie_beside_key": {mixed, access.CodeMixedCredentials},
		} {
			if got, _ := e.answer(t, login, tc.r); got != tc.want {
				t.Errorf("%s: answered %s, want %s", name, got, tc.want)
			}
		}
		if calls := hook.calls(); len(calls) != 0 {
			t.Errorf("hook called for %q, want never before access's own refusals", calls)
		}
	})
	t.Run("hook_refuses_before_credential_and_body", func(t *testing.T) {
		t.Parallel()
		hook := &admitHook{refuse: func(string) error { return closed }}
		e := hookEnv(t, hook, access.CodeRegistrationClosed)
		login := e.route(t, "authLoginPassword")
		big := request(login, `{"username":"`+strings.Repeat("a", 5<<10)+`"}`)
		me := e.route(t, "authMe")
		badKey := withBearer(request(me, ""), masked.NewSecret("ak_not_a_key"))
		for _, tc := range []struct {
			name string
			rt   Route
			r    *http.Request
		}{{"body_over_cap", login, big}, {"refused_key", me, badKey}} {
			before := len(e.errs.all())
			w := do(tc.rt, tc.r)
			errs := e.errs.all()[before:]
			if w.Code != http.StatusForbidden || len(errs) != 1 || errs[0].Code != access.CodeRegistrationClosed || errs[0].Detail != "Sign-ups are closed." {
				t.Errorf("%s: %d %v, want 403 auth_registration_closed with access's detail", tc.name, w.Code, errs)
			}
		}
		if got := hook.calls(); !slices.Equal(got, []string{"authLoginPassword", "authMe"}) {
			t.Errorf("hook saw %q, want each route's name", got)
		}
		if audits := e.audits.all(); len(audits) != 0 {
			t.Errorf("Audit received %v, want nothing for a hook refusal", audits)
		}
		if n := e.logs.CountMsg("access.hook.code_unknown"); n != 0 {
			t.Errorf("%d hook-refusal logs, want none for a declared code", n)
		}
	})
	t.Run("admitted_runs_the_route", func(t *testing.T) {
		t.Parallel()
		hook := &admitHook{refuse: func(string) error { return nil }}
		e := hookEnv(t, hook, access.CodeRegistrationClosed)
		e.createUser(t, "alice@home", userRights)
		login := e.route(t, "authLoginPassword")
		if w := do(login, request(login, jsonBody(t, LoginRequest{Username: "alice@home", Password: testPassword}))); w.Code != http.StatusOK {
			t.Errorf("admitted sign-in answered %d, want 200", w.Code)
		}
	})
}

// RFC 9110 §15.5 and §15.6: a refusal is a 4xx or 5xx status. A hook's code
// is one it declared, outside errcode's grammar never, and never one access
// answers at its own stages around the hook; an error it did not declare is
// the server's fault, answered internal_error (500) and logged.
func TestAdmitCodes(t *testing.T) {
	t.Parallel()
	t.Run("new_refuses", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t, envOptions{})
		hook := func(*http.Request, string) error { return nil }
		build := func(admit func(*http.Request, string) error, codes ...errcode.Code) error {
			_, err := New(Config{
				Account: e.svc, Errors: func(http.ResponseWriter, *http.Request, access.Error) {},
				Prefix: "/api/auth", OIDCPrefix: "/api/auth/oidc", Admit: admit, AdmitCodes: codes,
			})
			return err
		}
		for _, tc := range []struct {
			name  string
			codes []errcode.Code
			want  string
		}{
			{"grammar", []errcode.Code{"Bad-Code"}, `"Bad-Code"`},
			{"empty", []errcode.Code{""}, `""`},
			{"repeated", []errcode.Code{"app_x", "app_x"}, `"app_x" is listed twice`},
			{"bad_body", []errcode.Code{access.CodeBadBody}, `"bad_body" is a reserved code`},
			{"bad_request", []errcode.Code{"bad_request"}, `"bad_request" is a reserved code`},
			{"internal_error", []errcode.Code{access.CodeInternalError}, `"internal_error" is a reserved code`},
			{"cross_origin", []errcode.Code{access.CodeCrossOrigin}, `"auth_cross_origin" is a reserved code`},
			{"https", []errcode.Code{access.CodeHTTPSRequired}, `"auth_https_required" is a reserved code`},
			{"rate_limited", []errcode.Code{access.CodeRateLimited}, `"rate_limited" is a reserved code`},
		} {
			if err := build(hook, tc.codes...); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("%s: New = %v, want a refusal naming %s", tc.name, err, tc.want)
			}
		}
		if err := build(hook); err == nil {
			t.Error("New(Admit without AdmitCodes) = nil, want a refusal")
		}
		if err := build(nil, "app_x"); err == nil {
			t.Error("New(AdmitCodes without Admit) = nil, want a refusal")
		}
		if err := build(hook, access.CodeRegistrationClosed, "app_maintenance"); err != nil {
			t.Errorf("New(an access code and an app code) = %v, want nil", err)
		}
	})
	t.Run("answers", func(t *testing.T) {
		t.Parallel()
		var mu sync.Mutex
		var next error
		hook := &admitHook{refuse: func(string) error { mu.Lock(); defer mu.Unlock(); return next }}
		e := hookEnv(t, hook, access.CodeRegistrationClosed, "app_maintenance")
		maintenance := &access.Error{Code: "app_maintenance", Status: http.StatusServiceUnavailable, Detail: "Down for maintenance.", Reason: "nightly", RetryAfter: 30 * time.Second}
		for _, tc := range []struct {
			err                   error
			name                  string
			code                  errcode.Code
			detail, reason, retry string
			status                int
			logged                bool
		}{
			{err: &access.Error{Code: "app_undeclared", Status: http.StatusForbidden}, name: "undeclared", code: access.CodeInternalError, status: 500, detail: "The server could not finish this request. Look into the server's log.", logged: true},
			{err: errors.New("boom"), name: "plain_error", code: access.CodeInternalError, status: 500, detail: "The server could not finish this request. Look into the server's log.", logged: true},
			{err: &access.Error{Code: "app_maintenance", Status: http.StatusOK}, name: "success_status", code: access.CodeInternalError, status: 500, detail: "The server could not finish this request. Look into the server's log.", logged: true},
			{err: maintenance, name: "app_code", code: "app_maintenance", status: 503, detail: "Down for maintenance.", reason: "nightly", retry: "30"},
			{err: fmt.Errorf("wrapped: %w", &access.Error{Code: access.CodeRegistrationClosed, Status: http.StatusOK, Detail: "ignored"}), name: "access_code_wrapped", code: access.CodeRegistrationClosed, status: 403, detail: "Sign-ups are closed."},
		} {
			mu.Lock()
			next = tc.err
			mu.Unlock()
			rt := e.route(t, "authState")
			before, logsBefore := len(e.errs.all()), len(e.logs.Records("access.hook.code_unknown"))
			w := do(rt, request(rt, ""))
			errs := e.errs.all()[before:]
			logs := e.logs.Records("access.hook.code_unknown")[logsBefore:]
			if len(errs) != 1 || w.Code != tc.status || errs[0].Code != tc.code || errs[0].Detail != tc.detail || errs[0].Reason != tc.reason || w.Header().Get("Retry-After") != tc.retry {
				t.Errorf("%s: %d %v Retry-After %q, want %d %s %q reason %q Retry-After %q", tc.name, w.Code, errs, w.Header().Get("Retry-After"), tc.status, tc.code, tc.detail, tc.reason, tc.retry)
			}
			if want := map[bool]int{true: 1}[tc.logged]; len(logs) != want || (want == 1 && logs[0].Level != slog.LevelError) {
				t.Errorf("%s: %d hook-refusal logs, want %d at ERROR", tc.name, len(logs), want)
			}
		}
	})
	t.Run("every_route_lists_them", func(t *testing.T) {
		t.Parallel()
		hook := &admitHook{refuse: func(string) error { return nil }}
		codes := []errcode.Code{"app_maintenance", access.CodeRegistrationClosed, "app_closed"}
		e := hookEnv(t, hook, codes...)
		want := Descriptors(DescriptorConfig{Prefix: "/api/auth", OIDCPrefix: "/api/auth/oidc", AdmitCodes: codes})
		for i, rt := range e.h.Routes() {
			if n := len(rt.Codes); n < 2 || rt.Codes[n-2] != "app_maintenance" || rt.Codes[n-1] != "app_closed" {
				t.Errorf("%s: Codes end %q, want the app codes last in their declared order", rt.Name, rt.Codes)
			}
			for _, c := range []errcode.Code{access.CodeRegistrationClosed, access.CodeInternalError} {
				if !slices.Contains(rt.Codes, c) {
					t.Errorf("%s: Codes lack %s", rt.Name, c)
				}
			}
			for _, a := range rt.Answers {
				if (a.Code == "app_maintenance" || a.Code == access.CodeRegistrationClosed) && !a.Open {
					t.Errorf("%s: %s is not open, want the hook's own reasons admitted", rt.Name, a.Code)
				}
			}
			if !slices.Equal(rt.Codes, want[i].Codes) || fmt.Sprint(rt.Answers) != fmt.Sprint(want[i].Answers) {
				t.Errorf("%s: Routes and Descriptors disagree under the same AdmitCodes", rt.Name)
			}
		}
		for _, d := range Descriptors(DescriptorConfig{Prefix: "/p", OIDCPrefix: "/o"}) {
			if slices.Contains(d.Codes, access.CodeInternalError) {
				t.Errorf("%s: internal_error listed with no hook", d.Name)
			}
		}
	})
}
