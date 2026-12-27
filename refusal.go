package access

import (
	"errors"
	"net/http"
	"time"

	"github.com/cplieger/access/internal/failreason"
	"github.com/cplieger/go/errcode"
)

// ErrorWriter renders one refusal in the app's own envelope. The library
// writes no error body itself: Cache-Control, the WWW-Authenticate
// [Authenticator.Challenge] sets for e.Code and, when RetryAfter is set,
// Retry-After are already on w when it is called.
type ErrorWriter func(w http.ResponseWriter, r *http.Request, e Error)

// Error is one refusal, handed to the ErrorWriter.
type Error struct {
	Err        error         // for the app's log; never sent
	Code       Code          // stable data a client branches on
	Detail     string        // safe to show; never a secret or a raw cause
	Reason     string        // a stable sub-reason a client may branch on
	RetryAfter time.Duration // set with 429 and every 503 but auth_second_factor_unavailable
	Status     int
}

// Code is a stable error code; Codes lists every one.
type Code string

// The codes, in Codes order.
const (
	CodeAuthRequired            Code = "auth_required"
	CodeSessionExpired          Code = "auth_session_expired"
	CodeInvalidCredentials      Code = "auth_invalid_credentials" //nolint:gosec // G101: an error code, not a credential
	CodeKeyInvalid              Code = "auth_key_invalid"
	CodeRecentAuthRequired      Code = "auth_recent_auth_required"
	CodePersonRequired          Code = "person_required"
	CodeScopeRequired           Code = "auth_scope_required"
	CodeKeyRequired             Code = "auth_key_required"
	CodeHTTPSRequired           Code = "auth_https_required"
	CodeForbidden               Code = "auth_forbidden"
	CodeRateLimited             Code = "auth_rate_limited"
	CodeBusy                    Code = "auth_busy"
	CodeUnavailable             Code = "auth_unavailable"
	CodeBadRequest              Code = "auth_bad_request"
	CodeBodyTooLarge            Code = "auth_body_too_large"
	CodeUsernameInvalid         Code = "auth_username_invalid"
	CodeUsernameTaken           Code = "auth_username_taken"
	CodeKeyLabelTaken           Code = "auth_key_label_taken"
	CodePasswordRejected        Code = "auth_password_rejected"
	CodeBreachCheckUnavailable  Code = "auth_breach_check_unavailable"
	CodePasswordLoginDisabled   Code = "auth_password_login_disabled"
	CodeCodeInvalid             Code = "auth_code_invalid"
	CodeSecondFactorRequired    Code = "auth_second_factor_required"
	CodeSecondFactorUnavailable Code = "auth_second_factor_unavailable"
	CodeTOTPDisabled            Code = "auth_totp_disabled"
	CodeSetupComplete           Code = "auth_setup_complete"
	CodeSetupTokenRequired      Code = "auth_setup_token_required" //nolint:gosec // G101: an error code, not a credential
	CodeRegistrationClosed      Code = "auth_registration_closed"
	CodeRegistrationFull        Code = "auth_registration_full"
	CodeTokenInvalid            Code = "auth_token_invalid" //nolint:gosec // G101: an error code, not a credential
	CodeLastMethod              Code = "auth_last_method"
	CodeIdentityTaken           Code = "auth_identity_taken"
	CodeAlreadyLinked           Code = "auth_already_linked"
	CodeCrossOrigin             Code = "auth_cross_origin"
	CodeDuplicateCredential     Code = "auth_duplicate_credential" //nolint:gosec // G101: an error code, not a credential
	CodeUnknownScope            Code = "auth_unknown_scope"
	CodePasskeysUnavailable     Code = "auth_passkeys_unavailable" //nolint:gosec // G101: an error code, not a credential
	CodeOriginRefused           Code = "auth_origin_refused"
	CodeCeremonyInvalid         Code = "auth_ceremony_invalid"
	CodeNotDiscoverable         Code = "auth_not_discoverable"
	CodeUnknownCredential       Code = "auth_unknown_credential" //nolint:gosec // G101: an error code, not a credential
	CodeAssertionFailed         Code = "auth_assertion_failed"
	CodeRegistrationFailed      Code = "auth_registration_failed"
	CodeOIDCUnavailable         Code = "auth_oidc_unavailable"
	CodeOIDCFailed              Code = "auth_oidc_failed"
	CodeSSOOnly                 Code = "auth_sso_only"
	CodeNotFound                Code = "auth_not_found"
	CodeMethodNotAllowed        Code = "auth_method_not_allowed"
)

type codeRow struct {
	code   Code
	detail string
	status int
	// effect: a refusal with code can follow a write the request committed
	// (a count of its attempt, the standard's rule 1.17, a refused proof's
	// or identity's log entry, or a passkey's custody update), so a resend
	// is not safe.
	effect bool
}

// codeTable is the one code table: its order is Codes' order.
var codeTable = [...]codeRow{
	{CodeAuthRequired, "Sign in to continue.", http.StatusUnauthorized, false},
	{CodeSessionExpired, "Your session has ended. Sign in again.", http.StatusUnauthorized, true},
	{CodeInvalidCredentials, "The credentials are not valid.", http.StatusUnauthorized, true},
	{CodeKeyInvalid, "The API key is not valid.", http.StatusUnauthorized, false},
	{CodeRecentAuthRequired, "Confirm it is you to continue.", http.StatusForbidden, false},
	{CodePersonRequired, "This needs a person's signed-in session.", http.StatusForbidden, false},
	{CodeScopeRequired, "The key lacks the required scope.", http.StatusForbidden, false},
	{CodeKeyRequired, "This route needs an API key.", http.StatusForbidden, false},
	{CodeHTTPSRequired, "This needs HTTPS.", http.StatusForbidden, false},
	{CodeForbidden, "This action is not allowed.", http.StatusForbidden, true},
	{CodeRateLimited, "Too many attempts. Try again later.", http.StatusTooManyRequests, false},
	{CodeBusy, "The server is busy. Try again shortly.", http.StatusServiceUnavailable, true},
	{CodeUnavailable, "The service is unavailable. Try again shortly.", http.StatusServiceUnavailable, true},
	{CodeBadRequest, "The request is malformed.", http.StatusBadRequest, false},
	{CodeBodyTooLarge, "The request body is too large.", http.StatusRequestEntityTooLarge, false},
	{CodeUsernameInvalid, "The username is not valid.", http.StatusBadRequest, false},
	{CodeUsernameTaken, "The username is taken.", http.StatusConflict, false},
	{CodeKeyLabelTaken, "A key with this label already exists.", http.StatusConflict, false},
	{CodePasswordRejected, "The password is not allowed.", http.StatusBadRequest, false},
	{CodeBreachCheckUnavailable, "The password check is unavailable. Try again shortly.", http.StatusServiceUnavailable, false},
	{CodePasswordLoginDisabled, "Password sign-in is turned off.", http.StatusForbidden, false},
	{CodeCodeInvalid, "That code is not right.", http.StatusUnauthorized, true},
	{CodeSecondFactorRequired, "A second factor is required.", http.StatusForbidden, true},
	{CodeSecondFactorUnavailable, "The second factor cannot be checked right now. Try again later.", http.StatusServiceUnavailable, true},
	{CodeTOTPDisabled, "Authenticator apps are turned off in this app.", http.StatusForbidden, false},
	{CodeSetupComplete, "Setup is already complete.", http.StatusConflict, false},
	{CodeSetupTokenRequired, "A setup token is required.", http.StatusUnauthorized, false},
	{CodeRegistrationClosed, "Sign-ups are closed.", http.StatusForbidden, false},
	{CodeRegistrationFull, "Sign-ups are paused until an administrator reviews the waiting accounts.", http.StatusForbidden, false},
	{CodeTokenInvalid, "The link is not valid or has expired.", http.StatusUnauthorized, true},
	{CodeLastMethod, "The last sign-in method cannot be removed.", http.StatusConflict, true},
	{CodeIdentityTaken, "That identity is linked to another account.", http.StatusConflict, false},
	{CodeAlreadyLinked, "An identity is already linked. Unlink it first.", http.StatusConflict, false},
	{CodeCrossOrigin, "Cross-origin requests are refused.", http.StatusForbidden, false},
	{CodeDuplicateCredential, "That passkey is already registered.", http.StatusConflict, false},
	{CodeUnknownScope, "A requested scope is unknown.", http.StatusBadRequest, false},
	{CodePasskeysUnavailable, "Passkeys are not available.", http.StatusBadRequest, false},
	{CodeOriginRefused, "The request origin is refused.", http.StatusBadRequest, false},
	{CodeCeremonyInvalid, "The passkey request expired. Try again.", http.StatusUnauthorized, true},
	{CodeNotDiscoverable, "The authenticator did not create a passkey.", http.StatusBadRequest, false},
	{CodeUnknownCredential, "That passkey is not registered.", http.StatusUnauthorized, true},
	{CodeAssertionFailed, "The passkey could not be verified.", http.StatusUnauthorized, true},
	{CodeRegistrationFailed, "The passkey could not be registered.", http.StatusBadRequest, false},
	{CodeOIDCUnavailable, "Single sign-on is not available.", http.StatusBadRequest, false},
	{CodeOIDCFailed, "Single sign-on failed.", http.StatusUnauthorized, false},
	{CodeSSOOnly, "Use your organisation's sign-in.", http.StatusForbidden, true},
	{CodeNotFound, "Not found.", http.StatusNotFound, true},
	{CodeMethodNotAllowed, "Method not allowed.", http.StatusMethodNotAllowed, false},
}

var codeIndex = func() map[Code]int {
	m := make(map[Code]int, len(codeTable))
	for i := range codeTable {
		m[codeTable[i].code] = i
	}
	return m
}()

// statusOf is the HTTP status a refusal with code answers, 0 for a code
// Codes does not list.
func statusOf(code Code) int {
	if i, ok := codeIndex[code]; ok {
		return codeTable[i].status
	}
	return 0
}

// Codes returns every code the library answers, in its table's order.
func Codes() []Code {
	out := make([]Code, len(codeTable))
	for i := range codeTable {
		out[i] = codeTable[i].code
	}
	return out
}

// CodeSpecs returns every code's [errcode.Spec]: the code table's status, its
// detail as the remediation, and NoEffect false for a code a refusal can
// answer after the request committed a write. The map is the caller's own
// copy.
func CodeSpecs() map[errcode.Code]errcode.Spec {
	out := make(map[errcode.Code]errcode.Spec, len(codeTable))
	for i := range codeTable {
		row := &codeTable[i]
		out[errcode.Code(row.code)] = errcode.Spec{Status: row.status, Remediation: row.detail, NoEffect: !row.effect}
	}
	return out
}

// Retry-After for the 503 answers that carry no limiter window.
const (
	busyRetryAfter        = 1 * time.Second
	unavailableRetryAfter = 5 * time.Second
)

// NewError builds the refusal for code: Status and Detail from the code
// table, and RetryAfter for auth_busy, auth_unavailable and
// auth_breach_check_unavailable. It panics for a code Codes does not list,
// which is a programming error.
func NewError(code Code, reason string, err error) Error {
	i, ok := codeIndex[code]
	if !ok {
		panic("access: NewError: unknown code " + string(code))
	}
	row := codeTable[i]
	e := Error{Status: row.status, Code: code, Detail: row.detail, Reason: reason, Err: err}
	switch code {
	case CodeBusy:
		e.RetryAfter = busyRetryAfter
	case CodeUnavailable, CodeBreachCheckUnavailable:
		e.RetryAfter = unavailableRetryAfter
	default:
	}
	return e
}

// ErrorFor maps an error [Authenticator.Authenticate], [RequireRecentAuth]
// or [RequireRecentFullAuth] returned to its refusal. Its Reason is empty,
// so the answer names no stored state, except for [ErrRecentAuthRequired]
// the reason the refusal carries and for [ErrMixedCredentials]
// mixed_credentials. It reports false for any other error.
func ErrorFor(err error) (Error, bool) {
	code, ok := authenticationCode(err)
	if !ok {
		return Error{}, false
	}
	var reason string
	switch code {
	case CodeRecentAuthRequired:
		reason = failreason.Of(err)
	case CodeBadRequest:
		reason = failreason.MixedCredentials
	default:
	}
	return NewError(code, reason, err), true
}

func authenticationCode(err error) (Code, bool) {
	if errors.Is(err, ErrHTTPSRequired) {
		return CodeHTTPSRequired, true
	}
	if errors.Is(err, ErrMixedCredentials) {
		return CodeBadRequest, true
	}
	if errors.Is(err, ErrRecentAuthRequired) {
		return CodeRecentAuthRequired, true
	}
	if ice, isICE := errors.AsType[*InvalidCredentialError](err); isICE {
		if ice.Method == MethodAPIKey {
			return CodeKeyInvalid, true
		}
		return CodeInvalidCredentials, true
	}
	if errors.Is(err, ErrUnauthenticated) {
		if errors.Is(err, ErrSessionExpired) || errors.Is(err, ErrSessionNotFound) {
			return CodeSessionExpired, true
		}
		return CodeAuthRequired, true
	}
	if errors.Is(err, ErrAuthBackend) {
		return CodeUnavailable, true
	}
	return "", false
}
