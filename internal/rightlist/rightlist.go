// Package rightlist lets account name the app's rights to an
// access.Authenticator, which cannot import account, and gate ask for them.
// It imports nothing, so all three can import it.
package rightlist

// Set makes names the only rights that count in a principal authn, an
// *access.Authenticator, grants from here on: a user or a key stored with
// another one, which the app took out of its list, comes without it. Package
// access sets it at init.
var Set func(authn any, names []string)

// Known reports whether Set named right to authn, and true before its first
// call. Package access sets it at init.
var Known func(authn any, right string) bool
