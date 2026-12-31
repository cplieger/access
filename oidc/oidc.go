// Package oidc signs a user in with an OpenID Connect provider. Configure
// one with [NewProvider] and wire it into account.Rules.OIDC with [Method];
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

// Error codes of RFC 6749 that more than one of its lists has, and ours for one that
// none has.
const (
	codeInvalidRequest     = "invalid_request"
	codeInvalidClient      = "invalid_client"
	codeInvalidGrant       = "invalid_grant"
	codeInvalidScope       = "invalid_scope"
	codeUnauthorizedClient = "unauthorized_client"
	codeNotAllowed         = "not_allowed" // Keycloak's, for a scope that the person or the client may not have
	codeOther              = "other"
)

// providerErrorCodes are RFC 6749 section 4.1.2.1's error codes.
var providerErrorCodes = []string{
	codeInvalidRequest, codeUnauthorizedClient, "access_denied", "unsupported_response_type",
	codeInvalidScope, "server_error", "temporarily_unavailable",
}

func providerError(code string) *access.OIDCProviderError {
	if !slices.Contains(providerErrorCodes, code) {
		code = codeOther
	}
	return &access.OIDCProviderError{Code: code}
}
