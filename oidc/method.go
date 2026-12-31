package oidc

import (
	"crypto/sha256"

	"github.com/cplieger/access/internal/wiring"
)

// Method answers p for account.Rules.OIDC, an account.OIDCMethod. A nil p is
// single sign-on the app has and that is off now. A provider rebuilt with the
// same IssuerURL, ClientID, RedirectURL and FlowSealer finishes a flow its
// predecessor began.
func Method(p *Provider) wiring.OIDC {
	if p == nil {
		return wiring.NewOIDC(nil)
	}
	return wiring.NewOIDC(new(p.ops()))
}

// Unreached answers a provider that is set up as cfg and could not be reached yet,
// for account.Rules.OIDC until NewProvider answers one. Nobody signs in through it.
// The sign-in page can name it, and whoever is linked to it keeps it as a way in.
func Unreached(cfg *Config) wiring.OIDC { return wiring.NewOIDCUnreached(cfg.IssuerURL, cfg.Name) }

func (p *Provider) ops() wiring.OIDCOps {
	ops := wiring.OIDCOps{Issuer: p.cfg.IssuerURL, Name: p.cfg.Name, Binding: p.binding, Begin: p.begin, Finish: p.finish}
	if p.cfg.LastingKeys != nil {
		ops.Ask = p.ask
		if p.cfg.IssuerURL == googleIssuer {
			ops.WantKey = p.wantKey
		}
	}
	return ops
}

// bindingOf is the SHA-256 over cfg's issuer, client ID and redirect URL,
// each length-prefixed: the three values openFlow requires a flow cookie to
// carry.
func bindingOf(cfg *Config) []byte {
	var b []byte
	for _, v := range []string{cfg.IssuerURL, cfg.ClientID, cfg.RedirectURL} {
		b = appendString(b, v)
	}
	sum := sha256.Sum256(b)
	return sum[:]
}
