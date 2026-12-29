package accesshttp

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
	"github.com/cplieger/go/core/errcode"
)

// testOwner is a FirstOwner answering refuse, recording the choices it saw and
// whom each setup created.
type testOwner struct {
	refuse  atomic.Pointer[error]
	codes   []errcode.Code
	mu      sync.Mutex
	choices []string
	persons []string
}

func (o *testOwner) OwnerCodes() []errcode.Code { return o.codes }

func (o *testOwner) Save(_ context.Context, _ account.Tx, first account.FirstSetup) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.choices, o.persons = append(o.choices, string(first.Choice)), append(o.persons, account.PersonID(first.Owner.ID))
	if p := o.refuse.Load(); p != nil {
		return *p
	}
	return nil
}

func (o *testOwner) refuseWith(err error) { o.refuse.Store(&err) }

var ownerCodes = []errcode.Code{"setup_busy", "setup_choice_invalid"}

func withOwner(o *testOwner) envOptions {
	return envOptions{edit: func(c *account.Config) { c.FirstOwner = o }}
}

const testChoice = `{"name":"backup","digest":"d1","mode":"settings_only"}`

func setupBody(choice string) string {
	b := `{"username":"owner@home","password":"` + testPassword + `"`
	if choice != "" {
		b += `,"setup_choice":` + choice
	}
	return b + "}"
}

// TestFirstOwnerStandalone drives a FirstOwner through the mounted setup route: a refusal carrying a declared code is
// that code's answer and creates no one, any other answers internal_error,
// and the hook sees the request's setup_choice bytes.
func TestFirstOwnerStandalone(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		refuse error
		status int
		code   errcode.Code
	}{
		{name: "declared_conflict", refuse: &access.Error{Code: "setup_busy", Status: http.StatusConflict, Detail: "Another setup is running."}, status: http.StatusConflict, code: "setup_busy"},
		{name: "declared_bad_request", refuse: &access.Error{Code: "setup_choice_invalid", Status: http.StatusBadRequest, Detail: "Pick an export again."}, status: http.StatusBadRequest, code: "setup_choice_invalid"},
		{name: "plain_error", refuse: errors.New("product file locked"), status: http.StatusInternalServerError, code: access.CodeInternalError},
		{name: "undeclared_code", refuse: &access.Error{Code: "setup_other", Status: http.StatusConflict}, status: http.StatusInternalServerError, code: access.CodeInternalError},
		{name: "status_out_of_range", refuse: &access.Error{Code: "setup_busy", Status: http.StatusOK}, status: http.StatusInternalServerError, code: access.CodeInternalError},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			o := &testOwner{codes: ownerCodes}
			o.refuseWith(tc.refuse)
			e := newEnv(t, withOwner(o))
			w := do(e.route(t, "authSetupPassword"), e.post(t, "authSetupPassword", setupBody(testChoice)))
			if w.Code != tc.status {
				t.Errorf("status = %d, want %d", w.Code, tc.status)
			}
			errs := e.errs.all()
			if len(errs) != 1 || errs[0].Code != tc.code {
				t.Fatalf("answered %+v, want %s", errs, tc.code)
			}
			if n, _ := e.mem.UserCount(t.Context()); n != 0 {
				t.Errorf("users = %d after a refused hook, want 0", n)
			}
			if len(e.audits.all()) != 0 {
				t.Errorf("audits = %+v, want none for a hook's refusal", e.audits.all())
			}
		})
	}
	t.Run("admits", func(t *testing.T) {
		t.Parallel()
		o := &testOwner{codes: ownerCodes}
		e := newEnv(t, withOwner(o))
		w := do(e.route(t, "authSetupPassword"), e.post(t, "authSetupPassword", setupBody(testChoice)))
		if w.Code != http.StatusOK {
			t.Fatalf("status = %d, %+v; want 200", w.Code, e.errs.all())
		}
		u, found, err := e.mem.UserByUsername(t.Context(), "owner@home")
		if err != nil || !found {
			t.Fatalf("owner = %v, %t", err, found)
		}
		if !slices.Equal(o.choices, []string{testChoice}) || !slices.Equal(o.persons, []string{account.PersonID(u.ID)}) {
			t.Errorf("hook saw choices %q and the owners %q, want the request's bytes and %q", o.choices, o.persons, account.PersonID(u.ID))
		}
		for _, r := range e.logs.Records("") {
			var b strings.Builder
			b.WriteString(r.Message)
			r.Attrs(func(a slog.Attr) bool { b.WriteString(a.String()); return true })
			if strings.Contains(b.String(), "settings_only") {
				t.Errorf("a log record carries setup_choice: %s", b.String())
			}
		}
	})
	t.Run("draft_runs_at_enrolment", func(t *testing.T) {
		t.Parallel()
		o := &testOwner{codes: ownerCodes}
		e := newEnv(t, with(requireRule, totpOn, withOwner(o)))
		w := do(e.route(t, "authSetupPassword"), e.post(t, "authSetupPassword", setupBody(testChoice)))
		var out SignInOutcome
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatalf("setup body %s: %v", w.Body, err)
		}
		if out.Pending == nil || len(o.choices) != 0 {
			t.Fatalf("setup = %+v, hook ran %d times; want a draft and no hook run", out, len(o.choices))
		}
		o.refuseWith(&access.Error{Code: "setup_busy", Status: http.StatusConflict})
		rt := e.route(t, "authPendingTOTPFinish")
		if w := do(rt, e.pendingTOTPFinish(t, out.Pending.Ticket)); w.Code != http.StatusConflict {
			t.Errorf("finish status = %d, want the hook's 409", w.Code)
		}
		if !slices.Equal(o.choices, []string{testChoice}) {
			t.Errorf("hook saw %q at the finish, want the draft's choice", o.choices)
		}
	})
}

// TestSetupChoiceMember checks the setup_choice member's bounds: a JSON
// object of at most 1 KiB with a hook, and unknown without one.
func TestSetupChoiceMember(t *testing.T) {
	t.Parallel()
	big := `{"pad":"` + strings.Repeat("a", 1<<10) + `"}`
	for _, tc := range []struct {
		name   string
		hook   bool
		choice string
		want   string
	}{
		{name: "no_hook", choice: testChoice, want: "setup_choice:unknown"},
		{name: "not_object", hook: true, choice: `["a"]`, want: "setup_choice:malformed"},
		{name: "string", hook: true, choice: `"a"`, want: "setup_choice:malformed"},
		{name: "null", hook: true, choice: `null`, want: "setup_choice:malformed"},
		{name: "over_1k", hook: true, choice: big, want: "setup_choice:range"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var o envOptions
			if tc.hook {
				o = withOwner(&testOwner{codes: ownerCodes})
			}
			e := newEnv(t, o)
			do(e.route(t, "authSetupPassword"), e.post(t, "authSetupPassword", setupBody(tc.choice)))
			errs := e.errs.all()
			if len(errs) != 1 || errs[0].Code != access.CodeInvalidBody || fieldsText(errs[0]) != tc.want {
				t.Fatalf("answered %+v, want invalid_body %s", errs, tc.want)
			}
			for _, f := range errs[0].Fields {
				if !f.Valid() {
					t.Errorf("field %+v fails errcode's Field.Valid", f)
				}
			}
			if n, _ := e.mem.UserCount(t.Context()); n != 0 {
				t.Errorf("users = %d, want 0", n)
			}
		})
	}
}

// TestOwnerCodesOnDescriptors: the routes that may create the first owner
// list the hook's codes and internal_error, that one for a hook without codes
// too, and no other route does.
func TestOwnerCodesOnDescriptors(t *testing.T) {
	t.Parallel()
	for _, codes := range [][]errcode.Code{ownerCodes, nil} {
		e := newEnv(t, withOwner(&testOwner{codes: codes}))
		for _, rt := range e.h.Routes() {
			owner := slices.Contains([]string{"authSetupPassword", "authPendingTOTPFinish", "authPendingPasskeyFinish"}, rt.Name)
			for _, c := range append([]errcode.Code{access.CodeInternalError}, codes...) {
				if slices.Contains(rt.Codes, c) != owner {
					t.Errorf("%s lists %s: %t, want %t", rt.Name, c, !owner, owner)
				}
			}
		}
	}
}

// TestOwnerCodesCollision: New refuses a hook code the setup routes answer,
// and a reserved one: access's own stages and bad_request.
func TestOwnerCodesCollision(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		code errcode.Code
		want string
	}{
		{"auth_setup_complete", "answers itself"},
		{"auth_token_invalid", "answers itself"},
		{"internal_error", "is a reserved code"},
		{"rate_limited", "is a reserved code"},
		{"bad_request", "is a reserved code"},
	} {
		t.Run(string(tc.code), func(t *testing.T) {
			t.Parallel()
			e := newEnv(t, envOptions{})
			_, err := newHandler(Config{Errors: e.h.errors, Prefix: "/api/auth", OIDCPrefix: "/api/auth/oidc"}, ownerCodesOf{e.svc, []errcode.Code{tc.code}})
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("New with owner code %s = %v, want a refusal saying %q", tc.code, err, tc.want)
			}
		})
	}
}

// ownerCodesOf is svc declaring codes as its FirstOwner's.
type ownerCodesOf struct {
	*account.Service
	codes []errcode.Code
}

func (o ownerCodesOf) OwnerCodes() []errcode.Code { return o.codes }

// TestOwnerCodesAdmitCollision: New refuses a code both the Admit hook and
// the FirstOwner hook declare, which two hooks would answer on one route.
func TestOwnerCodesAdmitCollision(t *testing.T) {
	t.Parallel()
	e := newEnv(t, envOptions{})
	admit := func(*http.Request, string) error { return nil }
	build := func(admitCodes []errcode.Code) error {
		_, err := newHandler(Config{Errors: e.h.errors, Prefix: "/api/auth", OIDCPrefix: "/api/auth/oidc", Admit: admit, AdmitCodes: admitCodes}, ownerCodesOf{e.svc, []errcode.Code{"setup_busy"}})
		return err
	}
	if err := build([]errcode.Code{"setup_busy"}); err == nil {
		t.Error("New with setup_busy in both hooks' codes = nil, want a refusal")
	}
	if err := build([]errcode.Code{"maintenance"}); err != nil {
		t.Errorf("New with distinct hook codes = %v, want nil", err)
	}
}

// TestParallelSetupsOneOwner checks the standard's rule 5.3 at the route:
// two setups spending one token in parallel make one owner, and the other
// is refused as setup complete or the token spent.
func TestParallelSetupsOneOwner(t *testing.T) {
	t.Parallel()
	o := &testOwner{codes: ownerCodes}
	e := newEnv(t, with(withOwner(o), envOptions{rules: func(r *account.Rules) { r.SetupTokenRequired = nil }}))
	tok, err := e.svc.IssueSetupToken(t.Context(), account.OutOfBand("cli"), 0)
	if err != nil {
		t.Fatalf("IssueSetupToken: %v", err)
	}
	rt := e.route(t, "authSetupPassword")
	codes := make([]int, 2)
	var wg sync.WaitGroup
	for i, name := range []string{"owner@home", "other@home"} {
		wg.Go(func() {
			body := `{"token":"` + tok.Reveal() + `","username":"` + name + `","password":"` + testPassword + `"}`
			codes[i] = do(rt, e.post(t, "authSetupPassword", body)).Code
		})
	}
	wg.Wait()
	if n, _ := e.mem.UserCount(t.Context()); n != 1 {
		t.Errorf("users = %d, want 1", n)
	}
	slices.Sort(codes)
	if codes[0] != http.StatusOK || codes[1] == http.StatusOK {
		t.Errorf("statuses = %v, want one 200", codes)
	}
	for _, er := range e.errs.all() {
		if er.Code != access.CodeSetupComplete && er.Code != access.CodeTokenInvalid {
			t.Errorf("the losing setup answered %s, want auth_setup_complete or auth_token_invalid", er.Code)
		}
	}
}
