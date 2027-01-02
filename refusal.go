package access

import (
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/cplieger/access/internal/failreason"
	"github.com/cplieger/go/core/errcode"
)

// ErrorWriter renders one refusal in the app's own envelope. The library
// writes no error body itself: Cache-Control, the WWW-Authenticate
// [Authenticator.Challenge] sets for e.Code and, when RetryAfter is set,
// Retry-After are already on w when it is called.
type ErrorWriter func(w http.ResponseWriter, r *http.Request, e Error)

// Error is one refusal, handed to the ErrorWriter.
type Error struct {
	Err    error        // the cause, for errors.Is and As; never sent, and its text never logged
	Code   errcode.Code // stable data a client branches on
	Detail string       // safe to show; never a secret or a raw cause
	Reason string       // a stable sub-reason a client may branch on
	// Right is the right that is missing, set with CodeRightRequired only;
	// Detail and the Bearer challenge name it too.
	Right string
	// Fields are the refused fields of a bad_body, invalid_body or bad_query
	// refusal, none for a refusal of the request as a whole; an ErrorWriter
	// writes them as FieldViews(Fields).
	Fields     errcode.FieldErrors
	RetryAfter time.Duration // set with 429 and every 503 but auth_second_factor_unavailable
	Status     int
}

// Error is e's code, so a hook can return e as its error.
func (e *Error) Error() string { return string(e.Code) }

// Unwrap is e.Err.
func (e *Error) Unwrap() error { return e.Err }

// The codes, in Codes order.
const (
	CodeAuthRequired       errcode.Code = "auth_required"
	CodeSessionExpired     errcode.Code = "auth_session_expired"
	CodeInvalidCredentials errcode.Code = "auth_invalid_credentials" //nolint:gosec // G101: an error code, not a credential
	CodeKeyInvalid         errcode.Code = "auth_key_invalid"
	CodeRecentAuthRequired errcode.Code = "auth_recent_auth_required"
	CodePersonRequired     errcode.Code = "person_required"
	CodeRightRequired      errcode.Code = "auth_right_required"
	CodeKeyRequired        errcode.Code = "auth_key_required"
	CodeHTTPSRequired      errcode.Code = "auth_https_required"
	CodeForbidden          errcode.Code = "auth_forbidden"
	// CodeTaskRequired is a password sign-in on a new browser after a few wrong tries.
	CodeTaskRequired            errcode.Code = "auth_task_required"
	CodeRateLimited             errcode.Code = "rate_limited"
	CodeHeldLimit               errcode.Code = "held_limit"
	CodeBusy                    errcode.Code = "auth_busy"
	CodeMailBusy                errcode.Code = "mail_busy" // too many mails wait to be sent already
	CodeMailOff                 errcode.Code = "mail_off"  // the app sends no mail now
	CodeAccountsUnavailable     errcode.Code = "accounts_unavailable"
	CodeMixedCredentials        errcode.Code = "auth_mixed_credentials" //nolint:gosec // G101: an error code, not a credential
	CodeBadBody                 errcode.Code = "bad_body"               // not one JSON value: unreadable, malformed or trailing data
	CodeInvalidBody             errcode.Code = "invalid_body"
	CodeBadQuery                errcode.Code = "bad_query"
	CodeUnsupportedMediaType    errcode.Code = "unsupported_media_type"
	CodeBodyTooLarge            errcode.Code = "body_too_large"
	CodeUsernameInvalid         errcode.Code = "auth_username_invalid"
	CodeUsernameTaken           errcode.Code = "auth_username_taken"
	CodeKeyLabelTaken           errcode.Code = "auth_key_label_taken"
	CodePasswordRejected        errcode.Code = "auth_password_rejected"
	CodeBreachCheckUnavailable  errcode.Code = "auth_breach_check_unavailable"
	CodePasswordOwnerOnly       errcode.Code = "auth_password_owner_only"
	CodeCodeInvalid             errcode.Code = "auth_code_invalid"
	CodeSecondFactorRequired    errcode.Code = "auth_second_factor_required"
	CodeSecondFactorUnavailable errcode.Code = "auth_second_factor_unavailable"
	CodeTOTPDisabled            errcode.Code = "auth_totp_disabled"
	CodeSetupComplete           errcode.Code = "auth_setup_complete"
	CodeSetupTokenRequired      errcode.Code = "auth_setup_token_required" //nolint:gosec // G101: an error code, not a credential
	CodeRegistrationClosed      errcode.Code = "auth_registration_closed"
	CodeTokenInvalid            errcode.Code = "auth_token_invalid" //nolint:gosec // G101: an error code, not a credential
	CodeLastMethod              errcode.Code = "auth_last_method"
	CodeIdentityTaken           errcode.Code = "auth_identity_taken"
	// CodeTreeChanged is a deletion of a whole tree that has grown since the
	// caller looked at it.
	CodeTreeChanged             errcode.Code = "auth_tree_changed"
	CodeAlreadyLinked           errcode.Code = "auth_already_linked"
	CodeCrossOrigin             errcode.Code = "auth_cross_origin"
	CodeDuplicateCredential     errcode.Code = "auth_duplicate_credential" //nolint:gosec // G101: an error code, not a credential
	CodeUnknownRight            errcode.Code = "auth_unknown_right"
	CodePasskeysUnavailable     errcode.Code = "auth_passkeys_unavailable" //nolint:gosec // G101: an error code, not a credential
	CodeOriginRefused           errcode.Code = "auth_origin_refused"
	CodeCeremonyInvalid         errcode.Code = "auth_ceremony_invalid"
	CodeNotDiscoverable         errcode.Code = "auth_not_discoverable"
	CodeUnknownCredential       errcode.Code = "auth_unknown_credential" //nolint:gosec // G101: an error code, not a credential
	CodeAssertionFailed         errcode.Code = "auth_assertion_failed"
	CodeRegistrationFailed      errcode.Code = "auth_registration_failed"
	CodeOIDCUnavailable         errcode.Code = "auth_oidc_unavailable"
	CodeOIDCProviderUnavailable errcode.Code = "auth_oidc_provider_unavailable"
	CodeOIDCFailed              errcode.Code = "auth_oidc_failed"
	CodeOIDCStateLost           errcode.Code = "auth_oidc_state_lost"
	CodeSSOOnly                 errcode.Code = "auth_sso_only"
	CodeNotFound                errcode.Code = "not_found"
	CodeMethodNotAllowed        errcode.Code = "method_not_allowed"
	CodeInternalError           errcode.Code = "internal_error"
)

type codeRow struct {
	code   errcode.Code
	detail string
	status int
	// effect: a refusal with code can follow a write the request committed
	// (a count of its attempt, the standard's rule 1.17, or the log entry of
	// a refused identity or passkey), so a resend is not safe.
	effect bool
}

// codeTable is the one code table: its order is Codes' order.
var codeTable = [...]codeRow{
	{CodeAuthRequired, "Sign in to continue.", http.StatusUnauthorized, false},
	{CodeSessionExpired, "Your session has ended. Sign in again.", http.StatusUnauthorized, true},
	{CodeInvalidCredentials, "The credentials are not valid.", http.StatusForbidden, true},
	{CodeKeyInvalid, "The API key is not valid.", http.StatusUnauthorized, false},
	{CodeRecentAuthRequired, "Confirm it is you to continue.", http.StatusForbidden, false},
	{CodePersonRequired, "An API key cannot do this. Sign in to the app in a browser.", http.StatusForbidden, false},
	{CodeRightRequired, "Your account or your API key has no permission for this.", http.StatusForbidden, false},
	{CodeKeyRequired, "This route needs an API key.", http.StatusForbidden, false},
	{CodeHTTPSRequired, "This request needs HTTPS. Use the app's https:// address.", http.StatusForbidden, false},
	{CodeForbidden, "This action is not allowed.", http.StatusForbidden, true},
	{CodeRateLimited, "Too many attempts. Try again later.", http.StatusTooManyRequests, false},
	{CodeTaskRequired, "Solve a task first, then send the same sign-in again with its proof.", http.StatusForbidden, false},
	{CodeHeldLimit, "Wait for an open request or stream to end, then retry.", http.StatusTooManyRequests, false},
	{CodeBusy, "The server is busy. Try again shortly.", http.StatusServiceUnavailable, true},
	{CodeMailBusy, "Too many mails wait to be sent. Try again in a few minutes.", http.StatusServiceUnavailable, false},
	{CodeMailOff, "This app sends no mail now. Hand over the link yourself.", http.StatusConflict, false},
	{CodeAccountsUnavailable, "The service is unavailable. Try again shortly.", http.StatusServiceUnavailable, true},
	{CodeMixedCredentials, "Send one credential, a session cookie or an API key, not both.", http.StatusBadRequest, false},
	{CodeBadBody, "The request body is not valid JSON.", http.StatusBadRequest, false},
	{CodeInvalidBody, "A field of the request body is not valid.", http.StatusBadRequest, false},
	{CodeBadQuery, "A query parameter is not valid.", http.StatusBadRequest, false},
	{CodeUnsupportedMediaType, "Send the body as JSON.", http.StatusUnsupportedMediaType, false},
	{CodeBodyTooLarge, "The request body is too large.", http.StatusRequestEntityTooLarge, false},
	{CodeUsernameInvalid, "The username is not valid.", http.StatusBadRequest, false},
	{CodeUsernameTaken, "The username is taken.", http.StatusConflict, false},
	{CodeKeyLabelTaken, "A key with this label already exists.", http.StatusConflict, false},
	{CodePasswordRejected, "The password is not allowed.", http.StatusBadRequest, false},
	{CodeBreachCheckUnavailable, "The password check is unavailable. Try again shortly.", http.StatusServiceUnavailable, false},
	{CodePasswordOwnerOnly, "Only the owner may use a password here.", http.StatusForbidden, false},
	{CodeCodeInvalid, "The code is not valid.", http.StatusForbidden, true},
	{CodeSecondFactorRequired, "A second factor is required.", http.StatusForbidden, true},
	{CodeSecondFactorUnavailable, "The second factor cannot be checked right now. Try again later.", http.StatusServiceUnavailable, true},
	{CodeTOTPDisabled, "Authenticator apps are turned off in this app.", http.StatusForbidden, false},
	{CodeSetupComplete, "Setup is already complete.", http.StatusConflict, false},
	{CodeSetupTokenRequired, "A setup token is required.", http.StatusForbidden, false},
	{CodeRegistrationClosed, "Sign-ups are closed.", http.StatusForbidden, false},
	{CodeTokenInvalid, "The link is not valid or has expired.", http.StatusForbidden, true},
	{CodeLastMethod, "The last sign-in method cannot be removed.", http.StatusConflict, true},
	{CodeIdentityTaken, "This account at the login service is linked to another user.", http.StatusConflict, false},
	{CodeTreeChanged, "Somebody joined since you looked. Look again before you delete.", http.StatusConflict, false},
	{CodeAlreadyLinked, "Your account is linked to the login service already. Remove that link first.", http.StatusConflict, false},
	{CodeCrossOrigin, "Cross-origin requests are refused.", http.StatusForbidden, false},
	{CodeDuplicateCredential, "That passkey is already registered.", http.StatusConflict, false},
	{CodeUnknownRight, "This app has no such permission.", http.StatusBadRequest, false},
	{CodePasskeysUnavailable, "Passkeys are not available.", http.StatusBadRequest, false},
	{CodeOriginRefused, "The request origin is refused.", http.StatusBadRequest, false},
	{CodeCeremonyInvalid, "The passkey request expired. Try again.", http.StatusBadRequest, true},
	{CodeNotDiscoverable, "The authenticator did not create a passkey.", http.StatusBadRequest, false},
	{CodeUnknownCredential, "That passkey is not registered.", http.StatusForbidden, true},
	{CodeAssertionFailed, "The passkey could not be verified.", http.StatusForbidden, true},
	{CodeRegistrationFailed, "The passkey could not be registered.", http.StatusBadRequest, false},
	{CodeOIDCUnavailable, "Single sign-on is not available.", http.StatusBadRequest, false},
	{CodeOIDCProviderUnavailable, "The login service does not work right now. Try again later.", http.StatusServiceUnavailable, false},
	{CodeOIDCFailed, "Single sign-on failed.", http.StatusForbidden, false},
	{CodeOIDCStateLost, "The sign-in expired or began in another browser. Start it again.", http.StatusBadRequest, false},
	{CodeSSOOnly, "Use your organisation's sign-in.", http.StatusForbidden, true},
	{CodeNotFound, "Not found.", http.StatusNotFound, true},
	{CodeMethodNotAllowed, "Method not allowed.", http.StatusMethodNotAllowed, false},
	{CodeInternalError, "The server could not finish this request. Look into the server's log.", http.StatusInternalServerError, true},
}

var codeIndex = func() map[errcode.Code]int {
	m := make(map[errcode.Code]int, len(codeTable))
	for i := range codeTable {
		m[codeTable[i].code] = i
	}
	return m
}()

// StatusOf is the HTTP status a refusal with code answers, 0 for a code
// Codes does not list.
func StatusOf(code errcode.Code) int {
	if i, ok := codeIndex[code]; ok {
		return codeTable[i].status
	}
	return 0
}

// Codes returns every code the library answers, in its table's order.
func Codes() []errcode.Code {
	out := make([]errcode.Code, len(codeTable))
	for i := range codeTable {
		out[i] = codeTable[i].code
	}
	return out
}

// CodeSpecs returns every code's [errcode.Spec]: the code table's status, what to do
// next as the remediation, and NoEffect false for a code a refusal can
// answer after the request committed a write. The map is the caller's own.
func CodeSpecs() map[errcode.Code]errcode.Spec {
	out := make(map[errcode.Code]errcode.Spec, len(codeTable))
	for i := range codeTable {
		row := &codeTable[i]
		out[row.code] = errcode.Spec{Status: row.status, Remediation: remedies[row.code], NoEffect: !row.effect}
	}
	return out
}

// Retry-After for the 503 answers that carry no limiter window.
const (
	busyRetryAfter        = 1 * time.Second
	mailRetryAfter        = 1 * time.Minute
	unavailableRetryAfter = 5 * time.Second
)

// RightRequired is the refusal of a principal without right, a name of the
// app's list.
func RightRequired(right string, err error) Error {
	e := NewError(CodeRightRequired, "", err)
	e.Right, e.Detail = right, fmt.Sprintf("The permission %q is missing.", right)
	return e
}

// NewError builds the refusal for code: Status and Detail from the code
// table, and RetryAfter for auth_busy, mail_busy, accounts_unavailable and
// auth_breach_check_unavailable. It panics for a code Codes does not list,
// which is a programming error.
func NewError(code errcode.Code, reason string, err error) Error {
	i, ok := codeIndex[code]
	if !ok {
		panic("access: NewError: unknown code " + string(code))
	}
	row := codeTable[i]
	e := Error{Status: row.status, Code: code, Detail: row.detail, Reason: reason, Err: err}
	switch code {
	case CodeBusy:
		e.RetryAfter = busyRetryAfter
	case CodeMailBusy:
		e.RetryAfter = mailRetryAfter
	case CodeAccountsUnavailable, CodeBreachCheckUnavailable:
		e.RetryAfter = unavailableRetryAfter
	default:
	}
	return e
}

// ErrorFor maps an error [Authenticator.Authenticate], [Authenticator.Hold],
// [RequireRecentAuth] or [RequireRecentFullAuth] returned to its refusal. Its Reason is empty,
// so the answer names no stored state, except for [ErrRecentAuthRequired] the
// reason the refusal carries, key_manages for [ErrKeyNeedsHTTPS], secret_in_clear for
// [ErrSecretNeedsHTTPS], and old_cookie for a session that ended because a cookie it had
// before came back: the person is to hear of that. It reports false for any other error.
func ErrorFor(err error) (Error, bool) {
	code, ok := authenticationCode(err)
	if !ok {
		return Error{}, false
	}
	var reason string
	switch code {
	case CodeRecentAuthRequired:
		reason = failreason.Of(err)
	case CodeSessionExpired:
		if failreason.Of(err) == failreason.OldCookie {
			reason = failreason.OldCookie
		}
	case CodeHTTPSRequired:
		if errors.Is(err, ErrKeyNeedsHTTPS) {
			e := NewError(code, failreason.KeyManages, err)
			e.Detail = "An API key that may manage people, API keys or backups, or set up the sign-in, works over HTTPS alone. This one was sent in clear: make a new one, and delete it."
			return e, true
		}
		if errors.Is(err, ErrSecretNeedsHTTPS) {
			e := NewError(code, failreason.SecretInClear, err)
			e.Detail = "This call can carry a password or another secret, so it works over HTTPS alone. If one was sent, it has crossed the network in clear: change it."
			return e, true
		}
	default:
	}
	return NewError(code, reason, err), true
}

func authenticationCode(err error) (errcode.Code, bool) {
	if errors.Is(err, ErrHTTPSRequired) {
		return CodeHTTPSRequired, true
	}
	if errors.Is(err, ErrMixedCredentials) {
		return CodeMixedCredentials, true
	}
	if errors.Is(err, ErrRecentAuthRequired) {
		return CodeRecentAuthRequired, true
	}
	if errors.Is(err, ErrTooManyHolds) {
		return CodeHeldLimit, true
	}
	if ice, isICE := errors.AsType[*InvalidCredentialError](err); isICE {
		if ice.Method == MethodAPIKey {
			return CodeKeyInvalid, true
		}
		return CodeAuthRequired, true
	}
	if errors.Is(err, ErrUnauthenticated) {
		if errors.Is(err, ErrSessionExpired) || errors.Is(err, ErrSessionNotFound) {
			return CodeSessionExpired, true
		}
		return CodeAuthRequired, true
	}
	if errors.Is(err, ErrAuthBackend) {
		return CodeAccountsUnavailable, true
	}
	return "", false
}
