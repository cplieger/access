package access

import "errors"

// Errors of authentication. A verifier's or the [Authenticator]'s refusal
// carries one of the first three, [ErrHTTPSRequired] or
// [ErrMixedCredentials]; the rest are
// details or the answers of [RequireRecentAuth], [RequireRecentFullAuth] and
// [Authenticator.Recheck].
var (
	// ErrAuthBackend means a store failed while authenticating; the error
	// wraps the store's.
	ErrAuthBackend = errors.New("access: authentication backend failed")
)
