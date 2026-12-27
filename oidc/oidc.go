// Package oidc signs a user in with an OpenID Connect provider. Configure
// one with [NewProvider], or [NewLazyProvider] for one that may be down at
// start, and wire it into account.Config.OIDC with [Method];
// its flows run only through account's operations, each sealing its state,
// nonce, PKCE verifier and intent into a browser-bound cookie, with nothing
// stored server-side. The flow cookie always takes the secure name and the
// Secure flag, because every OIDC route needs a secure request: over plain
// HTTP the browser drops it, so the flow fails closed. It imports the root
// access package and never the reverse.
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
