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

// The claims UsernameCandidate reads.
const (
	claimEmail             = "email"
	claimPreferredUsername = "preferred_username"
)

// UsernameCandidate is preferred_username when present, else email when
// email_verified, normalised by access.NormalizeUsername. It returns
// ErrNoUsername when neither applies, and a *UsernameError naming the claim
// when the chosen one does not normalise; it never falls back from a refused
// preferred_username to the email.
func UsernameCandidate(c Claims) (string, error) { //nolint:gocritic // hugeParam: Claims is plain data, passed as the caller holds it
	claim, value := claimPreferredUsername, c.PreferredUsername
	if value == "" {
		if c.Email == "" || !c.EmailVerified {
			return "", ErrNoUsername
		}
		claim, value = claimEmail, c.Email
	}
	name, err := access.NormalizeUsername(value)
	if err != nil {
		return "", &UsernameError{Claim: claim, Err: err}
	}
	return name, nil
}
