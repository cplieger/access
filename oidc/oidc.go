// Package oidc signs a user in with an OpenID Connect provider.
// [Provider.Begin] seals the flow's state, nonce, PKCE
// verifier and intent into a browser-bound cookie and returns the
// authorization URL; [Provider.Finish] opens that cookie on the callback,
// exchanges the code and verifies the ID token. Nothing is stored server-side.
// The flow cookie always takes the secure name and the Secure flag, because
// every OIDC route needs a secure request: over plain HTTP the browser drops
// it, so the flow fails closed. It imports the root access package and never
// the reverse.
package oidc

import (
	"errors"
	"slices"

	"github.com/cplieger/access"
)

// ErrConfigInvalid is every Config refusal of Validate and NewProvider.
var ErrConfigInvalid = errors.New("oidc: invalid configuration")

// providerErrorCodes are RFC 6749 section 4.1.2.1's error codes.
var providerErrorCodes = []string{
	"invalid_request", "unauthorized_client", "access_denied", "unsupported_response_type",
	"invalid_scope", "server_error", "temporarily_unavailable",
}

func providerError(code string) *access.OIDCProviderError {
	if !slices.Contains(providerErrorCodes, code) {
		code = "other"
	}
	return &access.OIDCProviderError{Code: code}
}
