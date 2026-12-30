package access

import (
	"errors"
	"strconv"

	"github.com/cplieger/access/internal/oidcfail"
)

func init() {
	oidcfail.Discovery = func(status int, cause error) error {
		return &OIDCDiscoveryError{Status: status, cause: cause}
	}
}

// MaxOIDCRedirectBytes is the longest return path a single sign-on begin
// accepts; a longer one is [ErrOIDCRedirectTooLong].
const MaxOIDCRedirectBytes = 512

// Errors of single sign-on.
var (
	// ErrOIDCDiscovery reports a provider that could not be reached: a
	// connection or TLS failure, a timeout, a redirect or an answer other
	// than 200. A retry can succeed. A failed fetch of the discovery
	// document or the JWK Set, and a UserInfo endpoint without a usable answer
	// where a rule needs one, is an [*OIDCDiscoveryError] that matches it.
	ErrOIDCDiscovery = errors.New("access: OIDC provider discovery failed")
	// ErrOIDCProviderInvalid reports a provider that answered with a
	// discovery document or JWK Set access will not use. Only the provider's
	// own configuration, or the issuer URL, can fix it, so an app shows it on
	// the issuer field rather than retrying soon. It never matches
	// ErrOIDCDiscovery.
	ErrOIDCProviderInvalid = errors.New("access: OIDC provider configuration refused")
	// ErrOIDCExchange reports a failed authorization-code exchange. A failed
	// call to the token endpoint is an [*OIDCExchangeError] that matches it.
	ErrOIDCExchange = errors.New("access: OIDC code exchange failed")
	// ErrOIDCTokenInvalid reports an ID token that failed verification.
	ErrOIDCTokenInvalid = errors.New("access: OIDC ID token verification failed")
	// ErrOIDCNonceMismatch reports an ID token whose nonce is not the flow's.
	ErrOIDCNonceMismatch = errors.New("access: OIDC nonce mismatch")
	// ErrOIDCFlowInvalid reports a flow cookie sealed for another provider
	// configuration or answered with another state, a callback carrying a
	// code beside an error, and a malformed or cross-site begin.
	ErrOIDCFlowInvalid = errors.New("access: OIDC sign-in flow invalid")
	// ErrOIDCStateLost reports a callback whose flow cookie is missing, not
	// one cookie, or cannot be opened or read (expired, forged or sealed
	// under another key): the browser has no flow to finish, so the user
	// starts again.
	ErrOIDCStateLost = errors.New("access: OIDC sign-in flow state lost")
	// ErrOIDCStaleAuthentication reports a flow of any intent but sign-in
	// whose ID token's auth_time is absent or before the second the flow
	// began.
	ErrOIDCStaleAuthentication = errors.New("access: the OIDC provider did not authenticate the user again")
	// ErrOIDCKeysStale reports a provider whose signing keys access has not
	// fetched for 7 days: no new provider proof is accepted until a fetch
	// succeeds. Sessions already signed in are not affected.
	ErrOIDCKeysStale = errors.New("access: the OIDC provider's signing keys are stale")
	// ErrOIDCRedirectTooLong reports a return path over
	// [MaxOIDCRedirectBytes].
	ErrOIDCRedirectTooLong = errors.New("access: OIDC redirect longer than MaxOIDCRedirectBytes")
)

// OIDCProviderError is the provider's error answer to the authorization
// request, read only after the callback's state matched the flow's.
type OIDCProviderError struct {
	// Code is one of the codes of RFC 6749 section 4.1.2.1, or "other" for
	// any other value. The provider's error_description is never read.
	Code string
}

func (e *OIDCProviderError) Error() string { return "access: the OIDC provider answered " + e.Code }

// OIDCExchangeError is a token endpoint's refusal of the code exchange
// (RFC 6749 section 5.2), or a call that got no usable answer. It holds
// these two values alone: no provider text, body, URL or request, since the
// provider can echo the code, the PKCE verifier or the client secret.
type OIDCExchangeError struct {
	// Code is the answer's error member when it is one of RFC 6749 section
	// 5.2's codes, "other" for any other value, and empty when it carried
	// none.
	Code string
	// Status is the HTTP status of an answer read as an error, and 0 when
	// the call got no answer or a success answer it could not use.
	Status int
}

func (e *OIDCExchangeError) Error() string {
	msg := ErrOIDCExchange.Error()
	if e.Status != 0 {
		msg += ": HTTP " + strconv.Itoa(e.Status)
	}
	if e.Code != "" {
		msg += " " + e.Code
	}
	return msg
}

// Unwrap answers [ErrOIDCExchange].
func (*OIDCExchangeError) Unwrap() error { return ErrOIDCExchange }

// OIDCDiscoveryError is a fetch of a provider's discovery document or JWK
// Set, or of a claim at its UserInfo endpoint that a rule needs, that failed.
// Its text is [ErrOIDCDiscovery]'s and the status alone, never a URL, host or
// transport text; errors.Is and errors.As still reach
// the transport's error, such as context.DeadlineExceeded.
type OIDCDiscoveryError struct {
	cause error
	// Status is the HTTP status of an answer other than 200, a redirect's
	// included, and 0 when no answer came or a 200 answer's body could not
	// be read or used.
	Status int
}

func (e *OIDCDiscoveryError) Error() string {
	if e.Status == 0 {
		return ErrOIDCDiscovery.Error()
	}
	return ErrOIDCDiscovery.Error() + ": HTTP " + strconv.Itoa(e.Status)
}

// Unwrap answers [ErrOIDCDiscovery] and the transport's error, when one
// ended the fetch.
func (e *OIDCDiscoveryError) Unwrap() []error {
	if e.cause == nil {
		return []error{ErrOIDCDiscovery}
	}
	return []error{ErrOIDCDiscovery, e.cause}
}

// OIDCCallback is what the provider sent on its redirect to the callback
// (RFC 6749 sections 4.1.2 and 4.1.2.1), decoded once by the caller.
// Malformed is a callback that repeats a response parameter (code, state,
// error, error_description, error_uri and RFC 9207's iss; RFC 6749 section
// 3.1) or holds a malformed one: its State is kept only when it was sent
// once and well formed, so a callback of this flow still ends it, and errcode.Code
// and Error are empty. Finish refuses it before any token call.
type OIDCCallback struct {
	State     string
	Code      string
	Error     string
	Malformed bool
}
