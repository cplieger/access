// Package sessionrule lets account install its second-factor rule into an
// access.Authenticator, which cannot import account. It imports nothing, so
// both sides can import it.
package sessionrule

// Install makes authn, an *access.Authenticator, refuse every session whose
// sign-in proved no second factor while required reports true, replacing
// any rule installed before. Package access sets it at init.
var Install func(authn any, required func() bool)
