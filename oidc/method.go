package oidc

import (
	"github.com/cplieger/access/internal/wiring"
)

// Method answers the single sign-on method for account.Config.OIDC, an
// account.OIDCMethod. account resolves it once per operation, and again when
// a single sign-on write commits, on the provider current answers then, so
// one rebuilt with the same IssuerURL, ClientID, RedirectURL and FlowSealer
// finishes a flow its predecessor began; a nil answer is single sign-on off
// for that operation. A nil current wires nothing.
func Method(current func() *Provider) wiring.OIDC {
	if current == nil {
		return wiring.NewOIDC(nil)
	}
	return wiring.NewOIDC(func() (set wiring.OIDCOps, on bool) {
		p := current()
		if p == nil {
			return set, false
		}
		return p.ops(), true
	})
}

func (p *Provider) ops() wiring.OIDCOps {
	return wiring.OIDCOps{Begin: p.begin, Finish: p.finish}
}
