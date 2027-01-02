package accesshttp

import (
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"net/http"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/internal/ceremonyfail"
	"github.com/cplieger/access/ratelimit"
	"github.com/cplieger/go/core/errcode"
)

// accountSentinels is the code table: each error an account call
// returns, with the code classify must give it; code "" is an error the
// table does not name, a WebAuthn finish's own failure.
// accesshttp's own refusals and the Authenticator's are boundary cases, and
// so is access.ErrPasskeyResponseTooLarge: readCredential refuses a body past
// access.MaxPasskeyResponseBytes before account reads it.
var accountSentinels = []struct {
	err  error
	name string
	code errcode.Code
}{
	{name: "invalid_credentials", err: account.ErrInvalidCredentials, code: access.CodeInvalidCredentials},
	{name: "recent_auth", err: access.ErrRecentAuthRequired, code: access.CodeRecentAuthRequired},
	{name: "https_required", err: access.ErrHTTPSRequired, code: access.CodeHTTPSRequired},
	{name: "person_required", err: account.ErrSessionRequired, code: access.CodePersonRequired},
	{name: "right_required", err: &account.RightError{Right: access.RightUsers}, code: access.CodeRightRequired},
	{name: "policy", err: &account.PolicyError{Op: account.OpCreateUser, Reason: account.ReasonAdminTarget}, code: access.CodeForbidden},
	{name: "rate_limited", err: &ratelimit.RefusedError{Dimension: "ip", RetryAfter: time.Second}, code: access.CodeRateLimited},
	{name: "hash_busy", err: access.ErrHashBusy, code: access.CodeBusy},
	{name: "task_required", err: access.ErrTaskRequired, code: access.CodeTaskRequired},
	{name: "mail_busy", err: account.ErrMailBusy, code: access.CodeMailBusy},
	{name: "mail_off", err: account.ErrMailOff, code: access.CodeMailOff},
	{name: "no_page", err: account.ErrNoPage, code: access.CodeMailOff},
	{name: "backend", err: access.ErrAuthBackend, code: access.CodeAccountsUnavailable},
	{name: "service_closed", err: account.ErrServiceClosed, code: access.CodeAccountsUnavailable},
	{name: "no_owner", err: account.ErrNoOwner, code: access.CodeAccountsUnavailable},
	{name: "not_set_up", err: account.ErrNotSetUp, code: access.CodeAccountsUnavailable},
	{name: "not_single_user", err: account.ErrNotSingleUser, code: access.CodeAccountsUnavailable},
	{name: "rules_invalid", err: &account.RulesError{Field: "Breach", Reason: "no client"}, code: access.CodeAccountsUnavailable},
	{name: "ttl_too_long", err: account.ErrTTLTooLong, code: access.CodeInvalidBody},
	{name: "ttl_negative", err: account.ErrTTLNegative, code: access.CodeInvalidBody},
	{name: "no_change", err: account.ErrNoChange, code: access.CodeInvalidBody},
	{name: "no_rights", err: account.ErrNoRights, code: access.CodeInvalidBody},
	{name: "expiry_invalid", err: account.ErrKeyExpiryInvalid, code: access.CodeInvalidBody},
	{name: "redirect_too_long", err: access.ErrOIDCRedirectTooLong, code: access.CodeInvalidBody},
	{name: "current_password_required", err: account.ErrCurrentPasswordRequired, code: access.CodeInvalidBody},
	{name: "text", err: &account.TextError{Field: account.TextFieldLabel, Reason: account.ReasonTooLong}, code: access.CodeInvalidBody},
	{name: "log_filter", err: &account.LogFilterError{Reason: account.ReasonLogKind}, code: access.CodeBadQuery},
	{name: "username_invalid", err: &account.UsernameError{Reason: account.ReasonTooLong}, code: access.CodeUsernameInvalid},
	{name: "username_taken", err: account.ErrUsernameTaken, code: access.CodeUsernameTaken},
	{name: "key_label_taken", err: account.ErrKeyLabelTaken, code: access.CodeKeyLabelTaken},
	{name: "password_rejected", err: &access.PasswordError{Reason: access.PasswordCommon}, code: access.CodePasswordRejected},
	{name: "breach_unavailable", err: account.ErrBreachCheckUnavailable, code: access.CodeBreachCheckUnavailable},
	{name: "setup_complete", err: account.ErrSetupComplete, code: access.CodeSetupComplete},
	{name: "setup_token_required", err: account.ErrSetupTokenRequired, code: access.CodeSetupTokenRequired},
	{name: "token_invalid", err: access.ErrTokenInvalid, code: access.CodeTokenInvalid},
	{name: "last_method", err: account.ErrLastMethod, code: access.CodeLastMethod},
	{name: "identity_taken", err: account.ErrOIDCIdentityTaken, code: access.CodeIdentityTaken},
	{name: "already_linked", err: account.ErrAlreadyLinked, code: access.CodeAlreadyLinked},
	{name: "tree_changed", err: account.ErrTreeChanged, code: access.CodeTreeChanged},
	{name: "key_required", err: account.ErrKeyRequired, code: access.CodeKeyRequired},
	{name: "duplicate_credential", err: account.ErrDuplicateCredential, code: access.CodeDuplicateCredential},
	{name: "unknown_right", err: account.ErrUnknownRight, code: access.CodeUnknownRight},
	{name: "passkeys_unavailable", err: account.ErrPasskeysUnavailable, code: access.CodePasskeysUnavailable},
	{name: "origin_refused", err: &access.OriginError{Reason: access.OriginRejectNotAllowlisted}, code: access.CodeOriginRefused},
	{name: "ceremony_invalid", err: access.ErrCeremonyInvalid, code: access.CodeCeremonyInvalid},
	{name: "not_discoverable", err: access.ErrNotDiscoverable, code: access.CodeNotDiscoverable},
	{name: "unknown_credential", err: access.ErrUnknownCredential, code: access.CodeUnknownCredential},
	{name: "unclassified", err: errStubbed},
	{name: "ceremony_refusal", err: ceremonyfail.Wrap(errStubbed)},
	{name: "oidc_unavailable", err: account.ErrOIDCUnavailable, code: access.CodeOIDCUnavailable},
	{name: "oidc_exchange", err: access.ErrOIDCExchange, code: access.CodeOIDCFailed},
	{name: "oidc_exchange_error", err: &access.OIDCExchangeError{Code: "invalid_grant", Status: 400}, code: access.CodeOIDCFailed},
	{name: "oidc_provider_error", err: &access.OIDCProviderError{Code: "access_denied"}, code: access.CodeOIDCFailed},
	{name: "oidc_provider_down", err: &access.OIDCProviderError{Code: "server_error"}, code: access.CodeOIDCProviderUnavailable},
	{name: "oidc_stale", err: access.ErrOIDCStaleAuthentication, code: access.CodeOIDCFailed},
	{name: "oidc_state_lost", err: access.ErrOIDCStateLost, code: access.CodeOIDCStateLost},
	{name: "session_gone", err: account.ErrSessionGone, code: access.CodeSessionExpired},
	{name: "pending_too_large", err: account.ErrPendingTooLarge, code: access.CodeOIDCFailed},
	{name: "confirm_required", err: account.ErrConfirmRequired, code: access.CodeOIDCFailed},
	{name: "not_found", err: account.ErrNotFound, code: access.CodeNotFound},
	{name: "code_invalid", err: account.ErrCodeInvalid, code: access.CodeCodeInvalid},
	{name: "code_refused", err: &account.CodeError{Reason: account.ReasonCodeReused}, code: access.CodeCodeInvalid},
	{name: "code_malformed", err: &account.MalformedError{Field: "code"}, code: access.CodeInvalidBody},
	{name: "code_malformed_sentinel", err: account.ErrCodeMalformed, code: access.CodeInvalidBody},
	{name: "task_required", err: account.ErrSecondFactorProofRequired, code: access.CodeInvalidBody},
	{name: "last_second_factor", err: account.ErrLastSecondFactor, code: access.CodeLastMethod},
	{name: "owner_needs_break_glass", err: account.ErrOwnerNeedsBreakGlass, code: access.CodeLastMethod},
	{name: "second_factor_held", err: account.ErrSecondFactorHeld, code: access.CodeSecondFactorRequired},
	{name: "password_required", err: account.ErrPasswordRequired, code: access.CodeForbidden},
	{name: "second_factor_required", err: account.ErrSecondFactorRequired, code: access.CodeSecondFactorRequired},
	{name: "enrol_needs_known_device", err: account.ErrEnrolNeedsKnownDevice, code: access.CodeSecondFactorRequired},
	{name: "reset_leaves_enrolment", err: account.ErrResetLeavesEnrolment, code: access.CodeSecondFactorRequired},
	{name: "enable_without_second_factor", err: account.ErrEnableWithoutSecondFactor, code: access.CodeSecondFactorRequired},
	{name: "no_usable_method", err: account.ErrNoUsableMethod, code: access.CodeForbidden},
	{name: "second_factor_unusable", err: account.ErrSecondFactorUnusable, code: access.CodeForbidden},
	{name: "second_factor_unavailable", err: account.ErrSecondFactorUnavailable, code: access.CodeSecondFactorUnavailable},
	{name: "totp_disabled", err: account.ErrTOTPDisabled, code: access.CodeTOTPDisabled},
	{name: "registration_closed", err: account.ErrRegistrationClosed, code: access.CodeRegistrationClosed},
	{name: "registration_full", err: account.ErrRegistrationFull, code: access.CodeRegistrationClosed},
	{name: "password_owner_only", err: account.ErrPasswordOwnerOnly, code: access.CodePasswordOwnerOnly},
	{name: "sso_only", err: account.ErrSSOOnly, code: access.CodeSSOOnly},
	{name: "sso_linked", err: account.ErrSSOLinked, code: access.CodeSSOOnly},
	{name: "unknown_sso_mode", err: account.ErrUnknownSSOMode, code: access.CodeInvalidBody},
	{name: "not_admitted", err: account.ErrNotAdmitted, code: access.CodeForbidden},
	{name: "provisioning_disabled", err: account.ErrProvisioningDisabled, code: access.CodeForbidden},
}

// finishFailure is the code a WebAuthn finish route answers a refusal of the
// response with (a *ceremonyfail.Error) that the table does not otherwise
// name.
var finishFailure = map[ceremony]errcode.Code{ceremonyAssertion: access.CodeAssertionFailed, ceremonyRegistration: access.CodeRegistrationFailed}

// TestAccountSentinelsCoverAccount parses account's non-test files for its
// exported Err* values and the types whose Is method matches one, and this
// file for accountSentinels' rows. Each Err* has a row, as itself or as a
// type matching it, with the code classify gives it, so a new account
// sentinel cannot reach the census unlisted and answer accounts_unavailable.
func TestAccountSentinelsCoverAccount(t *testing.T) {
	t.Parallel()
	names, err := filepath.Glob("../account/*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	var sentinels []string
	matchedBy := map[string]string{} // a type with an Is method: the Err* it matches
	for _, name := range names {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range f.Decls {
			switch d := d.(type) {
			case *ast.GenDecl:
				if d.Tok != token.VAR {
					continue
				}
				for _, spec := range d.Specs {
					for _, n := range spec.(*ast.ValueSpec).Names {
						if strings.HasPrefix(n.Name, "Err") && n.IsExported() {
							sentinels = append(sentinels, n.Name)
						}
					}
				}
			case *ast.FuncDecl:
				if d.Name.Name != "Is" || d.Recv == nil || len(d.Body.List) != 1 {
					continue
				}
				ret, ok := d.Body.List[0].(*ast.ReturnStmt)
				if !ok || len(ret.Results) != 1 {
					continue
				}
				if cmp, ok := ret.Results[0].(*ast.BinaryExpr); ok && cmp.Op == token.EQL {
					if target, ok := cmp.Y.(*ast.Ident); ok {
						if star, ok := d.Recv.List[0].Type.(*ast.StarExpr); ok {
							matchedBy[star.X.(*ast.Ident).Name] = target.Name
						}
					}
				}
			}
		}
	}
	if len(sentinels) == 0 {
		t.Fatal("found no exported Err* in account")
	}
	f, err := parser.ParseFile(fset, "codes_test.go", nil, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	rows := map[string]int{} // a covered Err*: its accountSentinels index
	ast.Inspect(f, func(n ast.Node) bool {
		vs, ok := n.(*ast.ValueSpec)
		if !ok || len(vs.Names) != 1 || vs.Names[0].Name != "accountSentinels" {
			return true
		}
		for i, row := range vs.Values[0].(*ast.CompositeLit).Elts {
			for _, kv := range row.(*ast.CompositeLit).Elts {
				kv := kv.(*ast.KeyValueExpr)
				if !isIdentNamed(kv.Key, "err") {
					continue
				}
				if name, ok := accountSelector(kv.Value); ok {
					rows[name] = i
				} else if u, ok := kv.Value.(*ast.UnaryExpr); ok {
					if lit, ok := u.X.(*ast.CompositeLit); ok {
						if typ, ok := accountSelector(lit.Type); ok && matchedBy[typ] != "" {
							rows[matchedBy[typ]] = i
						}
					}
				}
			}
		}
		return false
	})
	if len(rows) == 0 {
		t.Fatal("found no account rows in accountSentinels")
	}
	for _, name := range sentinels {
		i, ok := rows[name]
		if !ok {
			t.Errorf("account.%s has no accountSentinels row", name)
			continue
		}
		row := accountSentinels[i]
		if !slices.Contains(access.Codes(), row.code) {
			t.Errorf("account.%s: row %s names code %q, not one of access.Codes()", name, row.name, row.code)
			continue
		}
		if e, ok := classify(row.err, ceremonyNone); !ok || e.Code != row.code {
			t.Errorf("account.%s: classify gives %q, %t; want %s", name, e.Code, ok, row.code)
		}
	}
}

// accountSelector reports the name x in account.x.
func accountSelector(e ast.Expr) (string, bool) {
	sel, ok := e.(*ast.SelectorExpr)
	if !ok || !isIdentNamed(sel.X, "account") {
		return "", false
	}
	return sel.Sel.Name, true
}

// answer serves r on rt and returns the code it refused with, from the
// ErrorWriter or a redirect's auth_error, and the contract breaks it logged.
func (e *env) answer(t *testing.T, rt Route, r *http.Request) (code errcode.Code, breaks int) {
	t.Helper()
	got, _, breaks := e.refusalOf(t, rt, r)
	return got.Code, breaks
}

// refusalOf serves r and returns the refusal it answered, whose Reason only
// the ErrorWriter sees: a redirect carries the code alone.
func (e *env) refusalOf(t *testing.T, rt Route, r *http.Request) (got access.Error, redirected bool, breaks int) {
	t.Helper()
	errsBefore, breaksBefore := len(e.errs.all()), e.logs.CountMsg("access.request.error_unknown")
	w := do(rt, r)
	errs := e.errs.all()[errsBefore:]
	breaks = e.logs.CountMsg("access.request.error_unknown") - breaksBefore
	switch {
	case len(errs) == 1:
		return errs[0], false, breaks
	case len(errs) == 0 && w.Code == http.StatusFound:
		return access.Error{Code: redirectedCode(t, w)}, true, breaks
	default:
		t.Errorf("status %d with %d ErrorWriter calls, want one refusal", w.Code, len(errs))
		return access.Error{}, false, breaks
	}
}

// checkReason fails t when e's Reason is not one rt's answers give its
// code.
func checkReason(t *testing.T, rt *Route, e access.Error) {
	t.Helper()
	rs := specNamed(t, rt.Name).answers().reasons()[e.Code]
	if !rs.admits(e.Code, e.Reason) {
		t.Errorf("answered %s with reason %q, which its answers (listed %q, open %t) do not give", e.Code, e.Reason, rs.listed, rs.open)
	}
}

// boundaryCase is one request the guard or the transport refuses before
// any account operation runs.
type boundaryCase struct {
	// build returns the env and route that serve the case and its request.
	build func(t *testing.T) (*env, Route, *http.Request)
	name  string
	want  errcode.Code
}

// run serves the case and returns the code it answered and the contract
// breaks it logged, failing t on a Reason its route's answers do not give.
func (bc *boundaryCase) run(t *testing.T) (got errcode.Code, breaks int) {
	t.Helper()
	e, rt, r := bc.build(t)
	refusal, redirected, breaks := e.refusalOf(t, rt, r)
	if !redirected && breaks == 0 {
		checkReason(t, &rt, refusal)
	}
	return refusal.Code, breaks
}

// boundaryCases are rt's guard cases, one per census and fault principal
// the guard refuses, and its transport cases, each on a principal that
// passes the guard: a wrong method, a cross-origin request, a body that is
// not JSON, unreadable, not an object or past its cap, a malformed path value, a token in the
// query, a repeated declared query key, and a limiter refusal, where rt
// has each.
func (c *census) boundaryCases(t *testing.T, rt Route) []boundaryCase {
	t.Helper()
	s := specNamed(t, rt.Name)
	path, body := censusPathValue(t, rt), censusBody(t, rt)
	var cases []boundaryCase
	add := func(name string, want errcode.Code, build func() *http.Request) {
		cases = append(cases, boundaryCase{name: name, want: want, build: func(*testing.T) (*env, Route, *http.Request) {
			return c.env, rt, build()
		}})
	}
	as := func(p *censusPrincipal, path, body string) *http.Request {
		r := requestFor(rt, path, body)
		p.send(r)
		return r
	}
	for _, p := range slices.Concat(c.principals, c.faults) {
		if want := p.guardAnswer(&rt.Descriptor); want != "" {
			add(p.name, want, func() *http.Request { return as(&p, path, body) })
		}
	}
	pass := c.passing(t, rt)
	if rt.Class == ClassPublic && !s.plainOK { // any other class meets it as a census fault
		add("plain", access.CodeHTTPSRequired, func() *http.Request {
			r := as(pass, path, body)
			r.TLS = nil
			return r
		})
	}
	add("wrong_method", access.CodeMethodNotAllowed, func() *http.Request {
		r := as(pass, path, body)
		r.Method = http.MethodPatch
		return r
	})
	if rt.Method != http.MethodGet {
		add("cross_origin", access.CodeCrossOrigin, func() *http.Request {
			r := as(pass, path, body)
			r.Header.Set("Origin", evilOrigin)
			r.Header.Set("Sec-Fetch-Site", "cross-site")
			return r
		})
	}
	if limit := bodyLimit(s); limit > 0 {
		add("body_not_json", access.CodeUnsupportedMediaType, func() *http.Request {
			r := as(pass, path, body)
			r.Header.Set("Content-Type", "text/plain")
			return r
		})
		add("body_unreadable", access.CodeBadBody, func() *http.Request {
			r := as(pass, path, body)
			r.Body = readCloser{iotest.ErrReader(errors.New("connection reset"))}
			return r
		})
		add("body_too_large", access.CodeBodyTooLarge, func() *http.Request { return as(pass, path, longBody(limit+1)) })
	}
	if s.request != nil || s.cer != ceremonyNone {
		add("body_not_object", access.CodeInvalidBody, func() *http.Request { return as(pass, path, `[]`) })
	}
	if bad, ok := malformedPathValue[s.pathID]; ok {
		add("path_value", access.CodeNotFound, func() *http.Request { return as(pass, bad, body) })
	}
	if s.tokenBody {
		add("token_in_query", access.CodeBadQuery, func() *http.Request {
			r := as(pass, path, body)
			r.URL.RawQuery = "token=" + "not-a-token"
			return r
		})
	}
	if rt.Query != nil && rt.Kind == KindJSON {
		// A []string key is the one kind that repeats, so the case repeats the
		// first key of another kind.
		var key string
		for f := range rt.Query.Fields() {
			if f.Type.Kind() != reflect.Slice {
				key, _, _ = strings.Cut(f.Tag.Get("json"), ",")
				break
			}
		}
		add("query_repeated", access.CodeBadQuery, func() *http.Request {
			r := as(pass, path, body)
			r.URL.RawQuery = key + "=1&" + key + "=2"
			return r
		})
	}
	if s.limited {
		cases = append(cases, boundaryCase{name: "limiter", want: access.CodeRateLimited, build: func(t *testing.T) (*env, Route, *http.Request) {
			e := newEnv(t, limited)
			e.useIdP(t, accesstest.IdPOptions{}, nil)
			e.spendRequest(t)
			lrt := e.route(t, rt.Name)
			if lrt.Method != http.MethodGet {
				return e, lrt, request(lrt, censusBody(t, lrt))
			}
			return e, lrt, get(lrt, "")
		}})
	}
	return cases
}

// malformedPathValue is a path value each path kind refuses.
var malformedPathValue = map[pathID]string{pathInt: "0", pathSession: "zz", pathInvite: "zz"}

// bodyLimit is the body cap s reads under, 0 for a bodiless route.
func bodyLimit(s *routeSpec) int {
	switch {
	case s.cer != ceremonyNone:
		return access.MaxPasskeyResponseBytes
	case s.name == "authAdminUsersDelete":
		return maxDeletionBytes
	case s.request != nil:
		return maxBodyBytes
	default:
		return 0
	}
}

// passing is a census principal rt's guard admits.
func (c *census) passing(t *testing.T, rt Route) *censusPrincipal {
	t.Helper()
	name := "recent_session"
	if rt.Class == ClassKey {
		name = "admin_key_read"
	}
	p := c.principal(t, name)
	if want := p.guardAnswer(&rt.Descriptor); want != "" {
		t.Fatalf("%s's guard refuses %s with %s", rt.Name, name, want)
	}
	return p
}

// TestDescriptorCodes is the per-route code check over the fake account,
// every route answers its
// boundary cases with their codes, every bypass principal it refuses, and,
// on a principal its guard admits, its account call answering each
// sentinel in turn; a sentinel whose code the route lists answers it, and
// one it does not comes back accounts_unavailable with one contract-break log.
// The codes it answers with no contract break are its Codes exactly.
func TestDescriptorCodes(t *testing.T) {
	c, bypass := newCensus(t, false), newCensus(t, true)
	c.stub.Store(true)
	bypass.stub.Store(true)
	for i, rt := range c.h.Routes() {
		t.Run(rt.Name, func(t *testing.T) {
			answered := map[errcode.Code]bool{}
			expect := func(t *testing.T, want, got errcode.Code, breaks int) {
				t.Helper()
				if breaks == 0 {
					answered[got] = true
				}
				if got != want || breaks != 0 {
					t.Errorf("answered %s with %d contract-break logs, want %s and none", got, breaks, want)
				}
			}
			for _, bc := range c.boundaryCases(t, rt) {
				t.Run(bc.name, func(t *testing.T) {
					got, breaks := bc.run(t)
					expect(t, bc.want, got, breaks)
				})
			}
			brt := bypass.h.Routes()[i]
			for _, p := range bypass.principals {
				if want := p.guardAnswer(&brt.Descriptor); want != "" {
					t.Run(p.name, func(t *testing.T) {
						got, breaks := bypass.answer(t, brt, requestFor(brt, censusPathValue(t, brt), censusBody(t, brt)))
						expect(t, want, got, breaks)
					})
				}
			}
			// authRights lists the Config's rights and asks for no account.
			if rt.Name != "authRights" {
				t.Run("sentinels", func(t *testing.T) { c.sweepSentinels(t, rt, answered) })
			}
			if got := inCodesOrder(slices.Collect(maps.Keys(answered))); !slices.Equal(got, rt.Codes) {
				t.Errorf("answered %v, Codes %v", got, rt.Codes)
			}
		})
	}
}

// sweepSentinels has rt's account call answer each sentinel in turn and
// adds what rt answers with no contract break to answered. A route that
// makes no account call answers from its own state.
func (c *census) sweepSentinels(t *testing.T, rt Route, answered map[errcode.Code]bool) {
	t.Helper()
	s := specNamed(t, rt.Name)
	pass := c.passing(t, rt)
	path, body := censusPathValue(t, rt), censusBody(t, rt)
	defer c.fault.Store(nil)
	for _, sentinel := range accountSentinels {
		c.fault.Store(&sentinel.err)
		reachedBefore := c.reached.Load()
		r := requestFor(rt, path, body)
		pass.send(r)
		got, breaks := c.answer(t, rt, r)
		if breaks == 0 {
			answered[got] = true
		}
		if c.reached.Load() == reachedBefore {
			if breaks != 0 {
				t.Errorf("with no account call: answered %s with %d contract-break logs, want none", got, breaks)
			}
			return
		}
		want := sentinel.code
		if _, refusal := errors.AsType[*ceremonyfail.Error](sentinel.err); refusal {
			want = finishFailure[s.cer]
		}
		switch {
		case want != "" && slices.Contains(rt.Codes, want):
			if got != want || breaks != 0 {
				t.Errorf("%s: answered %s with %d contract-break logs, want %s and none", sentinel.name, got, breaks, want)
			}
		case got != access.CodeAccountsUnavailable || breaks != 1:
			t.Errorf("%s (unlisted %q): answered %s with %d contract-break logs, want accounts_unavailable and one", sentinel.name, want, got, breaks)
		default:
		}
	}
}

// TestDescriptorCodesReached is the per-route code check over the real
// Service: every route's boundary cases, generated per class and route
// shape, and the operation scenarios written with its handler, hold one
// scenario per code its Codes lists, and none for a code it does not list; the operation scenarios hold
// its operation's codes exactly. Each scenario answers exactly its code
// with no contract break.
func TestDescriptorCodesReached(t *testing.T) {
	ops := operationScenarios()
	c := newCensus(t, false)
	for _, rt := range c.h.Routes() {
		t.Run(rt.Name, func(t *testing.T) {
			boundary := map[errcode.Code]boundaryCase{}
			for _, bc := range c.boundaryCases(t, rt) {
				if _, written := ops[scenarioKey{rt.Name, bc.want}]; !written && boundary[bc.want].build == nil {
					boundary[bc.want] = bc
				}
			}
			scenarios := slices.Collect(maps.Keys(boundary))
			for k := range ops {
				if k.route == rt.Name {
					scenarios = append(scenarios, k.code)
				}
			}
			if got := inCodesOrder(scenarios); !slices.Equal(got, rt.Codes) {
				t.Errorf("scenario codes %v, Codes %v", got, rt.Codes)
			}
			for _, code := range inCodesOrder(slices.Collect(maps.Keys(boundary))) {
				t.Run(string(code), func(t *testing.T) {
					bc := boundary[code]
					if got, breaks := bc.run(t); got != code || breaks != 0 {
						t.Errorf("%s answered %s with %d contract-break logs, want %s and none", bc.name, got, breaks, code)
					}
				})
			}
		})
	}
	t.Run("operation", func(t *testing.T) {
		byRoute := map[string][]errcode.Code{}
		for k := range ops {
			byRoute[k.route] = append(byRoute[k.route], k.code)
		}
		for i := range specs {
			route := specs[i].name
			if got, want := inCodesOrder(byRoute[route]), opAnswers[specs[i].op].codes(); !slices.Equal(got, want) {
				t.Errorf("%s: scenario codes %v, operation codes %v", route, got, want)
			}
			delete(byRoute, route)
			t.Run(route, func(t *testing.T) {
				for _, code := range access.Codes() {
					if sc, ok := ops[scenarioKey{route, code}]; ok {
						t.Run(string(code), func(t *testing.T) {
							t.Parallel()
							runScenario(t, route, code, sc)
						})
					}
				}
			})
		}
		for route := range byRoute {
			t.Errorf("scenarios for %s, which no spec names", route)
		}
	})
}

// runScenario runs sc on its own env: route answers exactly code, at its
// table status or as a redirect's auth_error, with no contract break.
func runScenario(t *testing.T, route string, code errcode.Code, sc scenario) {
	t.Helper()
	e := newEnv(t, sc.opts)
	r := sc.arrange(t, e)
	errsBefore, breaksBefore := len(e.errs.all()), e.logs.CountMsg("access.request.error_unknown")
	w := do(e.route(t, route), r)
	errs := e.errs.all()[errsBefore:]
	if w.Code == http.StatusFound {
		if got := redirectedCode(t, w); len(errs) != 0 || got != code {
			t.Errorf("redirect auth_error %q, errors %+v, want %s and no ErrorWriter call", got, errs, code)
		}
	} else if len(errs) != 1 || errs[0].Code != code || w.Code != access.NewError(code, "", nil).Status {
		t.Errorf("status %d, errors %+v, want one %s", w.Code, errs, code)
	} else {
		rt := e.route(t, route)
		checkReason(t, &rt, errs[0])
	}
	if n := e.logs.CountMsg("access.request.error_unknown") - breaksBefore; n != 0 {
		t.Errorf("%d contract-break logs, want none", n)
	}
}
