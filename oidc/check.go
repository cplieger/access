package oidc

import (
	"context"
	"crypto/rand"
	"errors"
	"net/http"
	"slices"

	"github.com/cplieger/access"
	"golang.org/x/oauth2"
)

// ClientCheck is what a provider says of the app's client ID and secret.
type ClientCheck string

const (
	// ClientKnown says that the provider knows the client, and the secret is right.
	ClientKnown ClientCheck = "known"
	// ClientRefused says that it knows no such client, or that the secret is another.
	ClientRefused ClientCheck = "refused"
	// ClientUnclear is an answer that says neither. A sign-in will.
	ClientUnclear ClientCheck = "unclear"
	// ClientUnreached says that nothing usable answers where codes are redeemed, though
	// the provider's document could be read.
	ClientUnreached ClientCheck = "unreached"
)

// CheckClient asks the provider whether it knows the app's client, before anybody
// signs in: it redeems a code that nobody has given out. A provider looks at the
// client first and at the code after it, and says which of the two it refuses
// (RFC 6749 section 5.2). It is a refused request in the provider's log, or two.
func (p *Provider) CheckClient(ctx context.Context) ClientCheck {
	_, _, err := p.exchange(ctx, &flowState{verifier: oauth2.GenerateVerifier()}, "access-check-"+rand.Text())
	e, _ := errors.AsType[*access.OIDCExchangeError](err)
	switch {
	case e == nil:
		return ClientUnclear
	case e.Code == codeInvalidGrant:
		return ClientKnown
	case e.Code == codeInvalidClient, e.Code == codeUnauthorizedClient && e.Status == http.StatusUnauthorized: // Keycloak's word for another secret
		return ClientRefused
	case e.Status == 0, e.Status >= http.StatusInternalServerError:
		return ClientUnreached
	}
	return ClientUnclear
}

// Lists reports whether the provider's discovery names scope. Many send groups
// without a scope of that name, so false is no fault.
func (p *Provider) Lists(scope string) bool {
	return scope == scopeOffline && p.offline || slices.Contains(p.claimScopes, scope)
}
