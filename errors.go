package access

import (
	"errors"
	"fmt"
)

// Errors of authentication. A verifier's or the [Authenticator]'s refusal
// carries one of the first three, [ErrHTTPSRequired] or
// [ErrMixedCredentials]; the rest are
// details or the answers of [RequireRecentAuth], [RequireRecentFullAuth],
// [Authenticator.Recheck] and [Authenticator.Hold].
var (
	// ErrUnauthenticated means no usable credential. It is bare when none
	// was presented, and wraps [ErrSessionExpired] or [ErrSessionNotFound]
	// when the only one was a session cookie whose session is gone.
	ErrUnauthenticated = errors.New("unauthenticated")
	// ErrInvalidCredential means a credential was presented and refused.
	// The error is an [*InvalidCredentialError] naming why.
	ErrInvalidCredential = errors.New("access: invalid credential")
	// ErrAuthBackend means a store failed while authenticating; the error
	// wraps the store's.
	ErrAuthBackend = errors.New("access: authentication backend failed")
	// ErrRecentAuthRequired is [RequireRecentAuth]'s and
	// [RequireRecentFullAuth]'s refusal.
	ErrRecentAuthRequired = errors.New("access: recent authentication required")
	// ErrNotRecheckable is the answer for a principal no verifier can
	// re-validate.
	ErrNotRecheckable = errors.New("access: principal cannot be rechecked")
	// ErrTooManyHolds is [Authenticator.Hold]'s refusal of a credential
	// already holding [Config.MaxHolds] requests.
	ErrTooManyHolds = errors.New("access: too many held requests")
	// ErrHoldEnded is the cause of a held context [Authenticator.Hold]
	// ended, wrapping the refusal that ended it, or none when
	// [Authenticator.EndHolds], a change to its user's account or a recheck
	// answering another role, owner flag or set of scopes ended it.
	ErrHoldEnded = errors.New("access: held request ended")
	// ErrAccountDisabled is the detail for a credential whose user is
	// missing or disabled.
	ErrAccountDisabled = errors.New("access: account disabled")
	// ErrHTTPSRequired refuses a plain request ([ClientAddr.Secure] false):
	// [Authenticator.Authenticate]'s answer to every one that [Config.PlainKeys] does
	// not let in. It wraps no other error, so it stops the chain.
	ErrHTTPSRequired = errors.New("access: HTTPS required")
	// ErrKeyNeedsHTTPS is the ErrHTTPSRequired of an API key that may manage people,
	// API keys or backups, or set up the sign-in, sent in clear where another key would do.
	ErrKeyNeedsHTTPS = fmt.Errorf("%w: this API key may manage people, API keys or backups, or set up the sign-in", ErrHTTPSRequired)
	// ErrSecretNeedsHTTPS is the ErrHTTPSRequired of an API key sent in clear for a call
	// that can carry a secret. accesswire's guard answers it by itself; an app that reads
	// its calls in another way answers it on such a call.
	ErrSecretNeedsHTTPS = fmt.Errorf("%w: this call can carry a secret", ErrHTTPSRequired)
	// ErrMixedCredentials refuses a request carrying more than one
	// credential, a session cookie beside a Bearer credential or two
	// Authorization lines, whose principal would be ambiguous:
	// [Authenticator.Authenticate]'s answer to every one. It wraps no other
	// error, so it stops the chain.
	ErrMixedCredentials = errors.New("access: more than one credential on one request")
)

// InvalidCredentialError is the detail of [ErrInvalidCredential]; the error
// matches both ErrInvalidCredential and Err.
type InvalidCredentialError struct {
	// Err is [ErrInvalidAPIKey] or [ErrAccountDisabled], or nil for a
	// granted principal refused only for an empty Method.
	Err error
	// Method is the refused credential's: [MethodAPIKey] for an API key, a
	// session's AuthMethod, the granted principal's own Method for a refused
	// grant.
	Method Method
	// KeyID is the ID of the stored key a refused API key named, set only
	// when the store found it (expired, its user missing or disabled) and zero
	// otherwise, so a refusal carries no byte of a presented value.
	KeyID int64
}

func (e *InvalidCredentialError) Error() string {
	msg := ErrInvalidCredential.Error()
	if e.Method != "" {
		msg += " (" + string(e.Method) + ")"
	}
	if e.Err != nil {
		msg += ": " + e.Err.Error()
	}
	return msg
}

// Unwrap returns [ErrInvalidCredential] and Err, when set.
func (e *InvalidCredentialError) Unwrap() []error {
	if e.Err == nil {
		return []error{ErrInvalidCredential}
	}
	return []error{ErrInvalidCredential, e.Err}
}

// ErrTaskRequired is a password sign-in of a new browser that has to bring the proof of a
// task first (account's Service.SignInTask and Credentials.SolvedTask): its name, its address or
// the whole app has had a few wrong tries. It was not counted and the password not looked
// at. The answer is the same whether somebody has the name or not.
var ErrTaskRequired = errors.New("access: the sign-in needs the proof of a task")
