package account

import (
	"context"
	"slices"
)

// RelyingParty is the passkey relying party operations run under now.
type RelyingParty struct {
	// ID is the relying party ID a passkey is registered under.
	ID string
	// Algorithms are the COSE algorithm identifiers a registration offers,
	// in its order of preference (WebAuthn L3 §5.4 pubKeyCredParams).
	Algorithms []int
}

// RelyingParty answers the passkey relying party, ok false while passkeys
// are not ready in MethodReadiness or c's page origin is one the relying
// party refuses, as State.Passkeys: ok answers where a passkey works.
// ErrServiceClosed after Shutdown; ErrRulesInvalid while Config.Rules
// answers invalid rules.
func (s *Service) RelyingParty(_ context.Context, c Client) (rp RelyingParty, ok bool, err error) { //nolint:gocritic // hugeParam: the request's Client, read once
	if s.closed.Load() {
		return rp, false, ErrServiceClosed
	}
	r, err := s.loadRules()
	if err != nil {
		return rp, false, err
	}
	set, on := r.passkeyOps()
	if !on || !r.passkeyOffered(pageOrigin(c)) {
		return rp, false, nil
	}
	return RelyingParty{ID: set.ID, Algorithms: slices.Clone(set.Algorithms)}, true, nil
}
