// Package sessionrule lets account install the session policy it applied
// into an access.Authenticator, which cannot import account. It imports only
// the standard library, so both sides can import it.
package sessionrule

import (
	"context"
	"errors"
	"time"
)

// Policy is a session policy: the limits since the last use, on any device and
// on a trusted one, and whether every session must have proved a second
// factor.
type Policy struct {
	Idle, TrustedIdle time.Duration
	SecondFactor      bool
}

// Install makes authn, an *access.Authenticator, verify every session under
// the policy an account.Service applied, replacing whatever was installed
// before. A verification calls verify once: it applies a configured policy
// that differs from the applied one when no other apply runs, never waiting,
// and answers the applied policy. applied answers it, writing nothing.
// Package access sets it at init.
var Install func(authn any, verify func(context.Context) Policy, applied func() Policy)

// OldCookie makes authn, an *access.Authenticator, call end for a session
// whose request brings a cookie from before its last change, before it refuses
// the request. end reads the session again and reports whether it ended it.
// Package access sets it at init.
var OldCookie func(authn any, end func(ctx context.Context, cookie string) (bool, error))

// Still makes authn, an *access.Authenticator, call still for each principal of a
// session or an API key whose user is linked to a login service and is no owner,
// before it grants it. away is whether the user's Away is set. ErrAway refuses the
// principal, and again makes authn read its credential anew, since an answer of
// the login service may have ended it. Package access sets it at init.
var Still func(authn any, still func(ctx context.Context, userID int64, away bool) (again bool, err error))

// ErrAway is still's refusal of a user whom the login service lets in no more.
var ErrAway = errors.New("access: the login service lets this user in no more")

// Configured answers the session timeouts authn, an *access.Authenticator,
// is configured with now: Config.TimeoutSource over the static ones. Package
// access sets it at init.
var Configured func(authn any) (idle, trusted time.Duration)
