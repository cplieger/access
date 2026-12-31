package oidc

import (
	"context"
	"crypto/rand"
	"errors"
	"net/http"
	"slices"

	"github.com/cplieger/access"
	"github.com/cplieger/go/core/masked"
	"golang.org/x/oauth2"
)

// ClientCheck is what a provider says of the app's client ID and secret.
type ClientCheck string

const (
	// ClientKnown says that the provider knows the client, and the secret is right.
	ClientKnown ClientCheck = "known"
	// ClientRefused says that it knows no such client, that the secret is another, or,
	// at authentik, that the app's return address is not entered there.
	ClientRefused ClientCheck = "refused"
	// ClientUnclear is an answer that says neither. A sign-in will.
	ClientUnclear ClientCheck = "unclear"
	// ClientUnreached says that nothing usable answers where codes are redeemed, though
	// the provider's document could be read.
	ClientUnreached ClientCheck = "unreached"
)

// CheckClient asks the provider whether it knows the app's client, before anybody
// signs in: it redeems a code that nobody has given out, and the provider says
// whether it refuses the client or the code (RFC 6749 section 5.2). Most look at the
// client first. One that looks at the code first says the same of every secret, so a
// made-up one is tried after the app's own. That is up to four refused requests in the
// provider's log.
func (p *Provider) CheckClient(ctx context.Context) ClientCheck {
	said := p.redeemNothing(ctx, p.cfg.ClientSecret)
	if said == ClientKnown && !p.cfg.ClientSecret.IsZero() && p.redeemNothing(ctx, masked.NewSecret(rand.Text())) != ClientRefused {
		return ClientUnclear
	}
	return said
}

func (p *Provider) redeemNothing(ctx context.Context, secret masked.Secret) ClientCheck {
	_, _, err := p.exchange(ctx, &flowState{verifier: oauth2.GenerateVerifier()}, "access-check-"+rand.Text(), secret)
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
