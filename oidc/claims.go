package oidc

import (
	"github.com/cplieger/access"
)

// Claims are the claims of an ID token Finish verified.
type Claims struct {
	// Strings holds every claim whose value is a string, as one element,
	// or an array of strings, as given (OpenID Connect Core 1.0 §5.1).
	Strings           map[string][]string
	Identity          access.OIDCIdentity
	PreferredUsername string
	Email             string
	// EmailVerified is decoded from a JSON boolean or the strings "true"
	// and "false", which some providers send.
	EmailVerified bool
}
