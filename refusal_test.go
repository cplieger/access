package access_test

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/go/core/errcode"
)

// specCodes is the specified code table, in Codes order, each code with its
// status and detail; it is written from the spec, not from the table. Each
// second-factor, registration and auth_sso_only status is the one the UI
// contracts' codes tables give it.
var specCodes = []struct {
	code   errcode.Code
	detail string
	status int
}{
	{"auth_required", "Sign in to continue.", 401},
	{"auth_session_expired", "Your session has ended. Sign in again.", 401},
	{"auth_invalid_credentials", "The credentials are not valid.", 403},
	{"auth_key_invalid", "The API key is not valid.", 401},
	{"auth_recent_auth_required", "Confirm it is you to continue.", 403},
	{"person_required", "An API key cannot do this. Sign in to the app in a browser.", 403},
	{"auth_right_required", "Your account or your API key has no permission for this.", 403},
	{"auth_key_required", "This route needs an API key.", 403},
	{"auth_https_required", "This request needs HTTPS. Use the app's https:// address.", 403},
	{"auth_forbidden", "This action is not allowed.", 403},
	{"rate_limited", "Too many attempts. Try again later.", 429},
	{"auth_task_required", "Solve a task first, then send the same sign-in again with its proof.", 403},
	{"held_limit", "Wait for an open request or stream to end, then retry.", 429},
	{"auth_busy", "The server is busy. Try again shortly.", 503},
	{"mail_busy", "Too many mails wait to be sent. Try again in a few minutes.", 503},
	{"mail_off", "This app sends no mail now. Hand over the link yourself.", 409},
	{"accounts_unavailable", "The service is unavailable. Try again shortly.", 503},
	{"auth_mixed_credentials", "Send one credential, a session cookie or an API key, not both.", 400},
	{"bad_body", "The request body is not valid JSON.", 400},
	{"invalid_body", "A field of the request body is not valid.", 400},
	{"bad_query", "A query parameter is not valid.", 400},
	{"unsupported_media_type", "Send the body as JSON.", 415},
	{"body_too_large", "The request body is too large.", 413},
	{"auth_username_invalid", "The username is not valid.", 400},
	{"auth_username_taken", "The username is taken.", 409},
	{"auth_key_label_taken", "A key with this label already exists.", 409},
	{"auth_password_rejected", "The password is not allowed.", 400},
	{"auth_breach_check_unavailable", "The password check is unavailable. Try again shortly.", 503},
	{"auth_password_owner_only", "Only the owner may use a password here.", 403},
	{"auth_code_invalid", "The code is not valid.", 403},
	{"auth_second_factor_required", "A second factor is required.", 403},
	{"auth_second_factor_unavailable", "The second factor cannot be checked right now. Try again later.", 503},
	{"auth_totp_disabled", "Authenticator apps are turned off in this app.", 403},
	{"auth_setup_complete", "Setup is already complete.", 409},
	{"auth_setup_token_required", "A setup token is required.", 403},
	{"auth_registration_closed", "Sign-ups are closed.", 403},
	{"auth_token_invalid", "The link is not valid or has expired.", 403},
	{"auth_last_method", "The last sign-in method cannot be removed.", 409},
	{"auth_identity_taken", "This account at the login service is linked to another user.", 409},
	{"auth_tree_changed", "Somebody joined since you looked. Look again before you delete.", 409},
	{"auth_already_linked", "Your account is linked to the login service already. Remove that link first.", 409},
	{"auth_cross_origin", "Cross-origin requests are refused.", 403},
	{"auth_duplicate_credential", "That passkey is already registered.", 409},
	{"auth_unknown_right", "This app has no such permission.", 400},
	{"auth_passkeys_unavailable", "Passkeys are not available.", 400},
	{"auth_origin_refused", "The request origin is refused.", 400},
	{"auth_ceremony_invalid", "The passkey request expired. Try again.", 400},
	{"auth_not_discoverable", "The authenticator did not create a passkey.", 400},
	{"auth_unknown_credential", "That passkey is not registered.", 403},
	{"auth_assertion_failed", "The passkey could not be verified.", 403},
	{"auth_registration_failed", "The passkey could not be registered.", 400},
	{"auth_oidc_unavailable", "Single sign-on is not available.", 400},
	{"auth_oidc_provider_unavailable", "The login service does not work right now. Try again later.", 503},
	{"auth_oidc_failed", "Single sign-on failed.", 403},
	{"auth_oidc_state_lost", "The sign-in expired or began in another browser. Start it again.", 400},
	{"auth_sso_only", "Use your organisation's sign-in.", 403},
	{"not_found", "Not found.", 404},
	{"method_not_allowed", "Method not allowed.", 405},
	{"internal_error", "The server could not finish this request. Look into the server's log.", 500},
}

// specRetryAfter is the Retry-After the spec gives the 503 codes that carry
// no limiter window; every other code has none, auth_second_factor_unavailable
// included: a record whose key is gone opens after an operator restores the
// key, not after a wait.
var specRetryAfter = map[errcode.Code]time.Duration{
	"auth_busy":                     time.Second,
	"mail_busy":                     time.Minute,
	"accounts_unavailable":          5 * time.Second,
	"auth_breach_check_unavailable": 5 * time.Second,
}

func TestNewErrorTable(t *testing.T) {
	t.Parallel()
	t.Run("codes_in_spec_order", func(t *testing.T) {
		t.Parallel()
		var want []errcode.Code
		for _, s := range specCodes {
			want = append(want, s.code)
		}
		if got := access.Codes(); !slices.Equal(got, want) {
			t.Errorf("Codes() = %v, want %v", got, want)
		}
	})
	cause := errors.New("cause")
	for _, s := range specCodes {
		t.Run(string(s.code), func(t *testing.T) {
			t.Parallel()
			e := access.NewError(s.code, "a_reason", cause)
			if e.Code != s.code || e.Status != s.status || e.Detail != s.detail {
				t.Errorf("NewError(%s) = %s %d %q, want %s %d %q", s.code, e.Code, e.Status, e.Detail, s.code, s.status, s.detail)
			}
			if e.Reason != "a_reason" || !errors.Is(e.Err, cause) {
				t.Errorf("NewError(%s) Reason %q Err %v, want the given reason and error", s.code, e.Reason, e.Err)
			}
			if e.RetryAfter != specRetryAfter[s.code] {
				t.Errorf("NewError(%s).RetryAfter = %v, want %v", s.code, e.RetryAfter, specRetryAfter[s.code])
			}
		})
	}
	t.Run("unknown_code_panics", func(t *testing.T) {
		t.Parallel()
		defer func() {
			if recover() == nil {
				t.Error("NewError(an unlisted code) returned, want a panic")
			}
		}()
		access.NewError("auth_not_a_code", "", nil)
	})
}

// TestStatusOf holds each code's status to the spec's table, so an app
// declaring access's codes in its own catalog answers them as access does,
// and a code access does not define to 0.
func TestStatusOf(t *testing.T) {
	t.Parallel()
	for _, s := range specCodes {
		if got := access.StatusOf(s.code); got != s.status {
			t.Errorf("StatusOf(%s) = %d, want %d", s.code, got, s.status)
		}
	}
	for _, c := range []errcode.Code{"", "auth_not_a_code", "not_a_code"} {
		if got := access.StatusOf(c); got != 0 {
			t.Errorf("StatusOf(%q) = %d, want 0", c, got)
		}
	}
}

// TestGenericTransportCodes holds the fleet's generic transport codes to
// their RFC 9110 statuses (§15.5.1 400, §15.5.5 404, §15.5.6 405, §15.5.14
// 413, §15.5.16 415, §15.6.1 500, §15.6.4 503) and RFC 6585 §4's 429;
// TestNewErrorTable pins that Codes holds no other spelling of one.
func TestGenericTransportCodes(t *testing.T) {
	t.Parallel()
	want := map[errcode.Code]int{
		"bad_body": 400, "invalid_body": 400, "bad_query": 400,
		"body_too_large": 413, "unsupported_media_type": 415, "not_found": 404,
		"method_not_allowed": 405, "rate_limited": 429, "accounts_unavailable": 503,
		"internal_error": 500,
	}
	for code, status := range want {
		if got := access.StatusOf(code); got != status {
			t.Errorf("StatusOf(%s) = %d, want %d", code, got, status)
		}
	}
	if e := access.NewError("accounts_unavailable", "", nil); e.RetryAfter <= 0 {
		t.Errorf("accounts_unavailable RetryAfter = %v, want a positive Retry-After (RFC 9110 §10.2.3)", e.RetryAfter)
	}
	if e, ok := access.ErrorFor(access.ErrMixedCredentials); !ok || e.Code != "auth_mixed_credentials" || e.Reason != "" {
		t.Errorf("ErrorFor(ErrMixedCredentials) = %s %q, %t; want auth_mixed_credentials with no reason", e.Code, e.Reason, ok)
	}
}

// TestErrorFor is the mapping of every error Authenticate and
// RequireRecentAuth return, each row's code, status and detail from the
// spec. Its Reason is empty, so a refusal names no stored state, but for the
// reason a recent-auth refusal carries.
func TestErrorFor(t *testing.T) {
	t.Parallel()
	unauth := func(detail error) error { return fmt.Errorf("%w: %w", access.ErrUnauthenticated, detail) }
	rows := []struct {
		err        error
		name       string
		code       errcode.Code
		status     int
		detail     string
		reason     string
		retryAfter time.Duration
	}{
		{name: "no_credential", err: access.ErrUnauthenticated, code: "auth_required", status: 401, detail: "Sign in to continue."},
		{name: "session_expired", err: unauth(access.ErrSessionExpired), code: "auth_session_expired", status: 401, detail: "Your session has ended. Sign in again."},
		{name: "session_not_found", err: unauth(access.ErrSessionNotFound), code: "auth_session_expired", status: 401, detail: "Your session has ended. Sign in again."},
		{name: "key_unknown", err: &access.InvalidCredentialError{Method: access.MethodAPIKey, Err: access.ErrInvalidAPIKey}, code: "auth_key_invalid", status: 401, detail: "The API key is not valid."},
		{name: "key_user_disabled", err: &access.InvalidCredentialError{Method: access.MethodAPIKey, Err: access.ErrAccountDisabled, KeyID: 7}, code: "auth_key_invalid", status: 401, detail: "The API key is not valid."},
		{name: "session_user_disabled", err: &access.InvalidCredentialError{Method: access.MethodPassword, Err: access.ErrAccountDisabled}, code: "auth_required", status: 401, detail: "Sign in to continue."},
		{name: "custom_verifier_refusal", err: &access.InvalidCredentialError{Method: "agent"}, code: "auth_required", status: 401, detail: "Sign in to continue."},
		{name: "https_required", err: access.ErrHTTPSRequired, code: "auth_https_required", status: 403, detail: "This request needs HTTPS. Use the app's https:// address."},
		{name: "key_needs_https", err: access.ErrKeyNeedsHTTPS, code: "auth_https_required", reason: "key_manages", status: 403, detail: "An API key that may manage people, API keys or backups, or set up the sign-in, works over HTTPS alone. This one was sent in clear: make a new one, and delete it."},
		{name: "secret_needs_https", err: access.ErrSecretNeedsHTTPS, code: "auth_https_required", reason: "secret_in_clear", status: 403, detail: "This call can carry a password or another secret, so it works over HTTPS alone. If one was sent, it has crossed the network in clear: change it."},
		{name: "recent_auth", err: access.ErrRecentAuthRequired, code: "auth_recent_auth_required", status: 403, detail: "Confirm it is you to continue."},
		{name: "backend", err: fmt.Errorf("%w: %w", access.ErrAuthBackend, errors.New("disk")), code: "accounts_unavailable", status: 503, detail: "The service is unavailable. Try again shortly.", retryAfter: 5 * time.Second},
		// RFC 6585 section 4: a client past a limit gets 429, under the fleet's
		// code for a cap on open held requests and streams.
		{name: "too_many_holds", err: access.ErrTooManyHolds, code: "held_limit", status: 429, detail: "Wait for an open request or stream to end, then retry."},
		{name: "wrapped", err: fmt.Errorf("verify: %w", &access.InvalidCredentialError{Method: access.MethodAPIKey, Err: access.ErrInvalidAPIKey}), code: "auth_key_invalid", status: 401, detail: "The API key is not valid."},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			t.Parallel()
			e, ok := access.ErrorFor(row.err)
			if !ok {
				t.Fatalf("ErrorFor(%v) is unmapped", row.err)
			}
			if e.Code != row.code || e.Status != row.status || e.Detail != row.detail || e.RetryAfter != row.retryAfter {
				t.Errorf("ErrorFor(%v) = %s %d %q %v, want %s %d %q %v", row.err, e.Code, e.Status, e.Detail, e.RetryAfter, row.code, row.status, row.detail, row.retryAfter)
			}
			if e.Reason != row.reason {
				t.Errorf("ErrorFor(%v).Reason = %q, want %q", row.err, e.Reason, row.reason)
			}
			if !errors.Is(e.Err, row.err) {
				t.Errorf("ErrorFor(%v).Err = %v, want the mapped error", row.err, e.Err)
			}
		})
	}
	for name, err := range map[string]error{
		"unmapped_foreign":         errors.New("foreign"),
		"unmapped_not_recheckable": access.ErrNotRecheckable,
		"unmapped_nil":             nil,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if e, ok := access.ErrorFor(err); ok {
				t.Errorf("ErrorFor(%v) = %+v, true; want false", err, e)
			}
		})
	}
}

// TestGuardErrorForHidesKeyReason: the refusals of an unknown key, an
// expired key and a previous secret past its overlap, as Authenticate
// returns them, map to one Error with an empty Reason; the audit reason
// they carry never reaches the answer.
func TestGuardErrorForHidesKeyReason(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	store := accesstest.Direct(accesstest.NewMemStore())
	u := &access.User{Username: "alice", Rights: []string{"read"}, Enabled: true}
	if err := store.CreateUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	addKey := func(expires time.Time) (string, int64) {
		g, err := access.GenerateAPIKey("ak_")
		if err != nil {
			t.Fatal(err)
		}
		k := &access.Key{UserID: u.ID, KeyHash: g.Hash, KeyPrefix: g.DisplayPrefix, KeySuffix: g.DisplaySuffix, Label: "k", CreatedAt: now, ExpiresAt: expires}
		if err := store.CreateAPIKey(ctx, k); err != nil {
			t.Fatal(err)
		}
		return g.Plaintext.Reveal(), k.ID
	}
	expired, _ := addKey(now.Add(-time.Minute))
	retired, id := addKey(time.Time{})
	next, err := access.GenerateAPIKey("ak_")
	if err != nil {
		t.Fatal(err)
	}
	sec := access.KeySecret{KeyHash: next.Hash, KeyPrefix: next.DisplayPrefix, KeySuffix: next.DisplaySuffix, PreviousHash: access.APIKeyHash(retired), PreviousUntil: now.Add(-time.Minute)}
	if err := store.UpdateAPIKeySecret(ctx, access.KeyRef{ID: id, UserID: u.ID}, sec); err != nil {
		t.Fatal(err)
	}
	unknown, err := access.GenerateAPIKey("ak_")
	if err != nil {
		t.Fatal(err)
	}
	authn, err := access.New(store, access.Config{})
	if err != nil {
		t.Fatal(err)
	}
	var first access.Error
	for i, key := range []string{unknown.Plaintext.Reveal(), expired, retired} {
		r := httptest.NewRequestWithContext(ctx, http.MethodGet, "https://app.example/", nil)
		r.Header.Set("Authorization", "Bearer "+key)
		_, authErr := authn.Authenticate(r)
		e, ok := access.ErrorFor(authErr)
		if !ok {
			t.Fatalf("key %d: ErrorFor(%v) is unmapped", i, authErr)
		}
		e.Err = nil
		if i == 0 {
			first = e
		}
		if !reflect.DeepEqual(e, first) || e.Reason != "" || e.Code != access.CodeKeyInvalid {
			t.Errorf("key %d: ErrorFor = %+v, want %+v with an empty Reason", i, e, first)
		}
	}
}
