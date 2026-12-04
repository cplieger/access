package accesshttp

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/internal/failreason"
	"github.com/cplieger/access/ratelimit"
)

// TestErrorCodeTable is classify over every error an account call or the
// transport returns; access's own tests pin each code's status and detail.
func TestErrorCodeTable(t *testing.T) {
	wrapped := func(err error) error { return fmt.Errorf("context: %w", err) }
	rows := []struct {
		err    error
		name   string
		code   access.Code
		reason string
		cer    ceremony
	}{
		{name: "unauthenticated", err: access.ErrUnauthenticated, code: "auth_required"},
		{name: "session_expired", err: fmt.Errorf("%w: %w", access.ErrUnauthenticated, access.ErrSessionExpired), code: "auth_session_expired"},
		{name: "session_not_found", err: fmt.Errorf("%w: %w", access.ErrUnauthenticated, access.ErrSessionNotFound), code: "auth_session_expired"},
		{name: "account_invalid_credentials", err: account.ErrInvalidCredentials, code: "auth_invalid_credentials"},
		{name: "method_locked_stays_invalid_credentials", err: failreason.Wrap(account.ErrInvalidCredentials, failreason.MethodLocked), code: "auth_invalid_credentials"},
		{name: "custom_credential_refused", err: &access.InvalidCredentialError{Method: "agent", Err: access.ErrAccountDisabled}, code: "auth_invalid_credentials"},
		{name: "key_refused", err: &access.InvalidCredentialError{Method: access.MethodAPIKey, Err: access.ErrInvalidAPIKey}, code: "auth_key_invalid"},
		{name: "https_required", err: access.ErrHTTPSRequired, code: "auth_https_required"},
		{name: "recent_auth", err: access.ErrRecentAuthRequired, code: "auth_recent_auth_required"},
		{name: "reenable_needs_other_method", err: failreason.Wrap(access.ErrRecentAuthRequired, failreason.ReenableNeedsOtherMethod), code: "auth_recent_auth_required", reason: "reenable_needs_other_method"},
		{name: "sign_in_again", err: failreason.Wrap(access.ErrRecentAuthRequired, failreason.SignInAgain), code: "auth_recent_auth_required", reason: "sign_in_again"},
		{name: "session_required", err: account.ErrSessionRequired, code: "auth_session_required"},
		{name: "scope_required", err: account.ErrScopeRequired, code: "auth_scope_required"},
		{name: "policy", err: &account.PolicyError{Op: account.OpCreateUser, Reason: "admin_target"}, code: "auth_forbidden", reason: "admin_target"},
		{name: "wrapped_policy", err: wrapped(&account.PolicyError{Reason: "other_user"}), code: "auth_forbidden", reason: "other_user"},
		{name: "rate_limited", err: &ratelimit.RefusedError{Dimension: "ip", RetryAfter: time.Second}, code: "auth_rate_limited"},
		{name: "hash_busy", err: access.ErrHashBusy, code: "auth_busy"},
		{name: "backend", err: fmt.Errorf("%w: %w", access.ErrAuthBackend, errors.New("disk")), code: "auth_unavailable"},
		{name: "service_closed", err: account.ErrServiceClosed, code: "auth_unavailable"},
		{name: "rules_invalid", err: &account.RulesError{Field: "Breach", Reason: "no client"}, code: "auth_unavailable"},
		{name: "decode", err: badRequest("password"), code: "auth_bad_request", reason: "password"},
		{name: "ttl_too_long", err: account.ErrTTLTooLong, code: "auth_bad_request", reason: "ttl_too_long"},
		{name: "ttl_negative", err: account.ErrTTLNegative, code: "auth_bad_request", reason: "ttl_negative"},
		{name: "no_change", err: account.ErrNoChange, code: "auth_bad_request", reason: "no_change"},
		{name: "expiry_invalid", err: account.ErrKeyExpiryInvalid, code: "auth_bad_request", reason: "expiry_invalid"},
		{name: "redirect_too_long", err: access.ErrOIDCRedirectTooLong, code: "auth_bad_request", reason: "redirect_too_long"},
		{name: "current_password_required", err: account.ErrCurrentPasswordRequired, code: "auth_bad_request", reason: "current_password_required"},
		{name: "text_label_too_long", err: &account.TextError{Field: "label", Reason: "too_long"}, code: "auth_bad_request", reason: "label_too_long"},
		{name: "text_display_name_character", err: wrapped(&account.TextError{Field: "display_name", Reason: "disallowed_character"}), code: "auth_bad_request", reason: "display_name_disallowed_character"},
		{name: "log_filter_limit", err: &account.LogFilterError{Reason: "log_limit"}, code: "auth_bad_request", reason: "log_limit"},
		{name: "log_filter_range", err: wrapped(&account.LogFilterError{Reason: "log_range"}), code: "auth_bad_request", reason: "log_range"},
		{name: "log_filter_kind", err: &account.LogFilterError{Reason: "log_kind"}, code: "auth_bad_request", reason: "log_kind"},
		{name: "log_filter_id", err: &account.LogFilterError{Reason: "log_id"}, code: "auth_bad_request", reason: "log_id"},
		{name: "max_bytes", err: &http.MaxBytesError{Limit: 4096}, code: "auth_body_too_large"},
		{name: "response_too_large", err: access.ErrPasskeyResponseTooLarge, code: "auth_body_too_large"},
		{name: "username_invalid", err: &account.UsernameError{Reason: "too_long"}, code: "auth_username_invalid", reason: "too_long"},
		{name: "username_taken", err: account.ErrUsernameTaken, code: "auth_username_taken"},
		{name: "key_label_taken", err: account.ErrKeyLabelTaken, code: "auth_key_label_taken"},
		{name: "label_empty", err: &account.TextError{Field: "label", Reason: "empty"}, code: "auth_bad_request", reason: "label_empty"},
		{name: "password_rejected", err: &access.PasswordError{Reason: "common"}, code: "auth_password_rejected", reason: "common"},
		{name: "breach_unavailable", err: account.ErrBreachCheckUnavailable, code: "auth_breach_check_unavailable"},
		{name: "password_login_disabled", err: account.ErrPasswordLoginDisabled, code: "auth_password_login_disabled"},
		{name: "setup_complete", err: account.ErrSetupComplete, code: "auth_setup_complete"},
		{name: "setup_token_required", err: account.ErrSetupTokenRequired, code: "auth_setup_token_required"},
		{name: "token_invalid", err: access.ErrTokenInvalid, code: "auth_token_invalid"},
		{name: "last_method", err: account.ErrLastMethod, code: "auth_last_method"},
		{name: "identity_taken", err: account.ErrOIDCIdentityTaken, code: "auth_identity_taken"},
		{name: "already_linked", err: account.ErrAlreadyLinked, code: "auth_already_linked"},
		{name: "method_not_locked", err: account.ErrMethodNotLocked, code: "auth_method_not_locked"},
		{name: "cross_origin", err: errCrossOrigin, code: "auth_cross_origin"},
		{name: "duplicate_credential", err: account.ErrDuplicateCredential, code: "auth_duplicate_credential"},
		{name: "unknown_scope", err: account.ErrUnknownScope, code: "auth_unknown_scope"},
		{name: "passkeys_unavailable", err: account.ErrPasskeysUnavailable, code: "auth_passkeys_unavailable"},
		{name: "origin_refused", err: &access.OriginError{Reason: access.OriginRejectNotAllowlisted}, code: "auth_origin_refused", reason: "not_allowlisted"},
		{name: "ceremony_invalid", err: access.ErrCeremonyInvalid, code: "auth_ceremony_invalid"},
		{name: "not_discoverable", err: access.ErrNotDiscoverable, code: "auth_not_discoverable"},
		{name: "unknown_credential", err: access.ErrUnknownCredential, code: "auth_unknown_credential"},
		{name: "assertion_failed", err: errors.New("signature"), cer: ceremonyAssertion, code: "auth_assertion_failed"},
		{name: "registration_failed", err: errors.New("attestation"), cer: ceremonyRegistration, code: "auth_registration_failed"},
		{name: "oidc_unavailable", err: account.ErrOIDCUnavailable, code: "auth_oidc_unavailable"},
		{name: "oidc_exchange", err: access.ErrOIDCExchange, code: "auth_oidc_failed", reason: "exchange_failed"},
		{name: "oidc_exchange_error", err: &access.OIDCExchangeError{Code: "invalid_grant", Status: 400}, code: "auth_oidc_failed", reason: "exchange_failed"},
		{name: "oidc_provider_error", err: &access.OIDCProviderError{Code: "access_denied"}, code: "auth_oidc_failed", reason: "provider_error:access_denied"},
		{name: "session_gone", err: account.ErrSessionGone, code: "auth_session_expired", reason: "session_gone"},
		{name: "pending_too_large", err: account.ErrPendingTooLarge, code: "auth_oidc_failed", reason: "pending_too_large"},
		{name: "confirm_required", err: account.ErrConfirmRequired, code: "auth_oidc_failed", reason: "confirm_required"},
		{name: "confirm_intent_invalid", err: account.ErrConfirmIntentInvalid, code: "auth_bad_request"},
		{name: "oidc_stale", err: access.ErrOIDCStaleAuthentication, code: "auth_oidc_failed", reason: "stale_authentication"},
		{name: "not_found", err: account.ErrNotFound, code: "auth_not_found"},
		{name: "method_not_allowed", err: errMethodNotAllowed, code: "auth_method_not_allowed"},
		{name: "code_invalid", err: account.ErrCodeInvalid, code: "auth_code_invalid"},
		{name: "second_factor_required", err: account.ErrSecondFactorRequired, code: "auth_second_factor_required"},
		{name: "enrol_needs_known_device", err: account.ErrEnrolNeedsKnownDevice, code: "auth_second_factor_required", reason: "enrol_needs_known_device"},
		{name: "no_usable_method", err: account.ErrNoUsableMethod, code: "auth_forbidden", reason: "no_usable_method"},
		{name: "second_factor_unavailable", err: account.ErrSecondFactorUnavailable, code: "auth_second_factor_unavailable"},
		{name: "totp_disabled", err: account.ErrTOTPDisabled, code: "auth_totp_disabled"},
		{name: "registration_closed", err: account.ErrRegistrationClosed, code: "auth_registration_closed"},
		{name: "registration_full", err: account.ErrRegistrationFull, code: "auth_registration_full"},
		{name: "sso_only", err: account.ErrSSOOnly, code: "auth_sso_only"},
		{name: "unknown_sso_mode", err: account.ErrUnknownSSOMode, code: "auth_bad_request"},
	}
	reached := map[access.Code]bool{}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			e, ok := classify(row.err, row.cer)
			if !ok {
				t.Fatalf("classify(%v) is unmapped", row.err)
			}
			reached[e.Code] = true
			if want := access.NewError(row.code, row.reason, row.err); e.Code != want.Code || e.Reason != want.Reason || e.Status != want.Status {
				t.Errorf("classify(%v) = %s %q %d, want %s %q %d", row.err, e.Code, e.Reason, e.Status, want.Code, want.Reason, want.Status)
			}
			if !errors.Is(e.Err, row.err) {
				t.Errorf("Err = %v, want the mapped error", e.Err)
			}
		})
	}
	// auth_key_required is the gate's Key class refusal; no auth route is
	// key-only, so no error classify sees answers it.
	for _, c := range access.Codes() {
		if !reached[c] && c != access.CodeKeyRequired {
			t.Errorf("no row maps to %s", c)
		}
	}
	t.Run("unmapped_error", func(t *testing.T) {
		if _, ok := classify(errors.New("foreign"), ceremonyNone); ok {
			t.Error("a foreign error on a non-ceremony route is mapped, want a contract break")
		}
	})
	t.Run("retry_after_and_no_body", func(t *testing.T) {
		for _, tc := range []struct {
			err  error
			want string
		}{
			{&ratelimit.RefusedError{Dimension: "ip", RetryAfter: 1500 * time.Millisecond}, "2"},
			{&ratelimit.RefusedError{Dimension: "ip"}, ""},
			{access.ErrHashBusy, "1"},
			{access.ErrAuthBackend, "5"},
			{access.ErrBreachCheckUnavailable, "5"},
		} {
			var got access.Error
			h := newEnv(t, envOptions{writer: func(*env) access.ErrorWriter {
				return func(w http.ResponseWriter, _ *http.Request, e access.Error) { got = e; w.WriteHeader(e.Status) }
			}}).h
			w := httptest.NewRecorder()
			s := &routeSpec{name: "test"}
			h.fail(&call{w: w, r: httptest.NewRequest(http.MethodPost, "/", nil), spec: s, desc: &Descriptor{Name: "test", Codes: access.Codes()}}, tc.err)
			if w.Header().Get("Retry-After") != tc.want || w.Code != got.Status || w.Body.Len() != 0 {
				t.Errorf("%v: Retry-After %q status %d body %q, want %q, the writer's status and no body", tc.err, w.Header().Get("Retry-After"), w.Code, w.Body.String(), tc.want)
			}
		}
	})
	// The bounds are StateResponse.password_length; a length
	// refusal keeps its reason and Detail stays the code's own diagnostic.
	t.Run("password_length_not_in_detail", func(t *testing.T) {
		for _, err := range []error{
			&access.PasswordError{Reason: access.PasswordTooShort, Min: 15, Max: 128},
			wrapped(&access.PasswordError{Reason: access.PasswordTooLong, Min: 15, Max: 128}),
			&access.PasswordError{Reason: access.PasswordCommon},
		} {
			pe, _ := errors.AsType[*access.PasswordError](err)
			want := access.NewError(access.CodePasswordRejected, string(pe.Reason), err)
			if e, _ := classify(err, ceremonyNone); e.Detail != want.Detail || e.Reason != string(pe.Reason) || strings.ContainsAny(e.Detail, "0123456789") {
				t.Errorf("classify(%v) = detail %q reason %q, want the code's detail %q with no bounds and reason %q", err, e.Detail, e.Reason, want.Detail, pe.Reason)
			}
		}
	})
}

func TestCodeFilter(t *testing.T) {
	var logged int
	run := func(t *testing.T, codes []access.Code, err error) access.Error {
		t.Helper()
		e := newEnv(t, envOptions{})
		var got access.Error
		e.h.errors = func(w http.ResponseWriter, _ *http.Request, er access.Error) { got = er; w.WriteHeader(er.Status) }
		s := &routeSpec{name: "testRoute", method: http.MethodPost, class: ClassPublic, serve: func(*Handler, *call) error { return err }}
		d := &Descriptor{Name: "testRoute", Method: http.MethodPost, Path: "/test", Class: ClassPublic, Codes: codes}
		before := e.logs.CountMsg("contract break")
		rt := Route{Descriptor: *d, Handler: e.h.mount(s, d)}
		do(rt, request(rt, ""))
		logged = e.logs.CountMsg("contract break") - before
		return got
	}
	t.Run("unlisted_sentinel", func(t *testing.T) {
		got := run(t, []access.Code{access.CodeMethodNotAllowed, access.CodeCrossOrigin}, account.ErrLastMethod)
		if got.Code != access.CodeUnavailable || logged != 1 || !errors.Is(got.Err, account.ErrLastMethod) {
			t.Errorf("got %s with %d ERROR logs, want auth_unavailable and one", got.Code, logged)
		}
	})
	t.Run("listed_sentinel", func(t *testing.T) {
		got := run(t, []access.Code{access.CodeLastMethod}, account.ErrLastMethod)
		if got.Code != access.CodeLastMethod || logged != 0 {
			t.Errorf("got %s with %d ERROR logs, want auth_last_method and none", got.Code, logged)
		}
	})
	t.Run("foreign_error", func(t *testing.T) {
		got := run(t, access.Codes(), errors.New("foreign"))
		if got.Code != access.CodeUnavailable || logged != 1 {
			t.Errorf("got %s with %d ERROR logs, want auth_unavailable and one", got.Code, logged)
		}
	})
}

func TestSessionGoneCodes(t *testing.T) {
	e := newEnv(t, envOptions{})
	// Each operation rereads its caller's session or user and answers
	// account.ErrSessionGone once it has gone.
	for _, name := range []string{"authStepUpPassword", "authPasswordSet", "authPasswordRemove", "authOIDCLinkPending", "authOIDCUnlink"} {
		t.Run(name, func(t *testing.T) {
			rt := e.route(t, name)
			if !slices.Contains(opAnswers[specNamed(t, name).op].codes(), access.CodeSessionExpired) {
				t.Errorf("operation codes %v lack auth_session_expired", opAnswers[specNamed(t, name).op].codes())
			}
			for _, a := range opAnswers[specNamed(t, name).op] {
				if a.code == access.CodeOIDCFailed && slices.Contains(a.listed, ReasonSessionGone) {
					t.Errorf("operation answers auth_oidc_failed with session_gone: %v", a.listed)
				}
			}
			errsBefore, breaksBefore := len(e.errs.all()), e.logs.CountMsg("contract break")
			w := httptest.NewRecorder()
			e.h.fail(&call{w: w, r: httptest.NewRequest(rt.Method, rt.Path, nil), spec: specNamed(t, name), desc: &rt.Descriptor}, fmt.Errorf("rotate: %w", account.ErrSessionGone))
			errs := e.errs.all()[errsBefore:]
			if len(errs) != 1 || errs[0].Code != access.CodeSessionExpired || errs[0].Status != http.StatusUnauthorized || errs[0].Reason != "session_gone" {
				t.Errorf("errors %+v, want one 401 auth_session_expired session_gone", errs)
			}
			if n := e.logs.CountMsg("contract break") - breaksBefore; n != 0 {
				t.Errorf("%d contract-break logs, want none", n)
			}
		})
	}
	// The callback answers through its redirect, and lists auth_oidc_failed
	// for the oidc errors.
	t.Run("authOIDCCallback", func(t *testing.T) {
		rt := e.route(t, "authOIDCCallback")
		if !slices.Contains(rt.Codes, access.CodeSessionExpired) {
			t.Errorf("Codes %v lack auth_session_expired", rt.Codes)
		}
		errsBefore, breaksBefore := len(e.errs.all()), e.logs.CountMsg("contract break")
		w := httptest.NewRecorder()
		c := &call{w: w, r: httptest.NewRequest(rt.Method, rt.Path, nil), spec: specNamed(t, rt.Name), desc: &rt.Descriptor}
		e.h.redirectFailure(c, fmt.Errorf("link: %w", account.ErrSessionGone), "/settings")
		if loc := w.Header().Get("Location"); w.Code != http.StatusFound || loc != "/settings?auth_error=auth_session_expired" {
			t.Errorf("status %d Location %q, want 302 /settings?auth_error=auth_session_expired", w.Code, loc)
		}
		if n := len(e.errs.all()) - errsBefore; n != 0 {
			t.Errorf("%d ErrorWriter calls, want none", n)
		}
		if n := e.logs.CountMsg("contract break") - breaksBefore; n != 0 {
			t.Errorf("%d contract-break logs, want none", n)
		}
	})
}

func TestClientGoneIsNotContractBreak(t *testing.T) {
	ended := func(r *http.Request) *http.Request {
		ctx, cancel := context.WithCancel(r.Context())
		cancel()
		return r.WithContext(ctx)
	}
	expired := func(r *http.Request) *http.Request {
		ctx, cancel := context.WithDeadline(r.Context(), time.Unix(0, 0))
		t.Cleanup(cancel)
		return r.WithContext(ctx)
	}
	live := func(r *http.Request) *http.Request { return r }
	cases := []struct {
		name   string
		err    error
		ctx    func(*http.Request) *http.Request
		breaks int
	}{
		{"client_cancelled", fmt.Errorf("account: password check ended: %w", context.Canceled), ended, 0},
		{"client_deadline", fmt.Errorf("account: password check ended: %w", context.DeadlineExceeded), expired, 0},
		{"live_request_canceled_error", fmt.Errorf("account: password check ended: %w", context.Canceled), live, 1},
		{"ended_request_other_context_error", fmt.Errorf("account: timeout: %w", context.DeadlineExceeded), ended, 1},
		{"ended_request_foreign_error", errors.New("foreign"), ended, 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, envOptions{})
			s := &routeSpec{name: "testRoute", method: http.MethodPost, class: ClassPublic, serve: func(*Handler, *call) error { return tc.err }}
			d := &Descriptor{Name: "testRoute", Method: http.MethodPost, Path: "/test", Class: ClassPublic, Codes: access.Codes()}
			rt := Route{Descriptor: *d, Handler: e.h.mount(s, d)}
			w := do(rt, tc.ctx(request(rt, "")))
			errs := e.errs.all()
			if w.Code != http.StatusServiceUnavailable || len(errs) != 1 || errs[0].Code != access.CodeUnavailable {
				t.Errorf("status %d errors %+v, want 503 auth_unavailable", w.Code, errs)
			}
			if n := e.logs.CountMsg("contract break"); n != tc.breaks {
				t.Errorf("%d contract-break logs, want %d", n, tc.breaks)
			}
		})
	}
}
