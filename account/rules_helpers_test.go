package account_test

import (
	"context"

	"github.com/cplieger/access/account"
	"github.com/cplieger/access/internal/wiring"
	"github.com/cplieger/access/oidc"
	"github.com/cplieger/access/webauthn"
)

// answering is rules as a Config.Rules that can always be read.
func answering(rules func() account.Rules) func(context.Context, account.Tx) (account.Rules, error) {
	return func(context.Context, account.Tx) (account.Rules, error) { return rules(), nil }
}

// editRules makes c.Rules answer what it answered with edit applied, at each
// call.
func editRules(c *account.Config, edit func(*account.Rules)) {
	was := c.Rules
	c.Rules = func(ctx context.Context, tx account.Tx) (account.Rules, error) {
		r, err := was(ctx, tx)
		edit(&r)
		return r, err
	}
}

// setRules makes c.Rules answer rules, with the relying party and the provider
// c has.
func setRules(c *account.Config, rules func() account.Rules) {
	editRules(c, func(r *account.Rules) { *r = wiredAs(*r, rules()) })
}

func setPasskeys(c *account.Config, current func() *webauthn.RelyingParty) {
	editRules(c, func(r *account.Rules) { r.Passkeys = webauthn.Method(current()) })
}

func setOIDC(c *account.Config, current func() *oidc.Provider) {
	editRules(c, func(r *account.Rules) { r.OIDC = oidc.Method(current()) })
}

func unwireOIDC(c *account.Config) {
	editRules(c, func(r *account.Rules) { r.OIDC = account.OIDCMethod{} })
}

// wiredAs is r with the relying party and the provider of now.
func wiredAs(now, r account.Rules) account.Rules {
	r.Passkeys, r.OIDC = now.Passkeys, now.OIDC
	return r
}

// next is r as f's app would save it: its relying party and provider stay.
func (f *fixture) next(r account.Rules) account.Rules {
	now, _ := f.cfg.Rules(context.Background(), nil)
	return wiredAs(now, r)
}

// countedUnder is Rules with a relying party of the ID RPID and a provider of
// the issuer OIDCIssuer, each off while empty, for UsableMethods to count under.
type countedUnder struct {
	RPID, OIDCIssuer string
	Rules            account.Rules
}

func (c countedUnder) rules() account.Rules {
	r := c.Rules
	if c.RPID != "" {
		r.Passkeys = wiring.NewPasskeys(&wiring.PasskeyOps{ID: c.RPID})
	}
	if c.OIDCIssuer != "" {
		r.OIDC = wiring.NewOIDC(&wiring.OIDCOps{Issuer: c.OIDCIssuer})
	}
	return r
}
