// Package sessionrule lets account install the session policy it applied
// into an access.Authenticator, which cannot import account. It imports only
// context and time, so both sides can import it.
package sessionrule

import (
	"context"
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

// Configured answers the session timeouts authn, an *access.Authenticator,
// is configured with now: Config.TimeoutSource over the static ones. Package
// access sets it at init.
var Configured func(authn any) (idle, trusted time.Duration)
