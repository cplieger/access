// Package sessionrule lets account install its second-factor rule and its
// expired-session sweep into an access.Authenticator, which cannot import
// account. It imports only context, so both sides can import it.
package sessionrule

import "context"

// Install makes authn, an *access.Authenticator, refuse every session whose
// sign-in proved no second factor while required reports true, and apply a
// raised session timeout only once sweep has deleted every session the
// applied ones expired (a nil sweep applies a raise at once), replacing
// whatever was installed before. Package access sets it at init.
var Install func(authn any, required func() bool, sweep func(context.Context) error)

// Apply applies a raised session timeout authn, an *access.Authenticator,
// has not yet applied, waiting for any transition in progress, so a session
// created next takes the raised timeouts as its caps. Package access sets
// it at init.
var Apply func(ctx context.Context, authn any)
