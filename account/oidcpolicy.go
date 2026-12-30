package account

import (
	"errors"
	"slices"

	"github.com/cplieger/access"
	"github.com/cplieger/access/internal/wiring"
)

var (
	// ErrNotAdmitted is an OIDC identity whose token, or whose pending
	// link's carried claims, fail Rules.OIDCAdmission.
	ErrNotAdmitted = errors.New("account: identity not admitted")
	// ErrProvisioningDisabled is a pending account creation that
	// Rules.Provisioning no longer allows.
	ErrProvisioningDisabled = errors.New("account: provisioning is disabled")
)

// OIDCAdmission is a rule on a claim the provider asserts, which
// Rules.OIDCAdmission and Rules.OIDCMultiFactor each hold. The zero value
// names no claim.
type OIDCAdmission struct {
	// Claim names the claim to read, e.g. "groups": a string or an array
	// of strings. Any other shape, absent included, is not admitted.
	Claim string
	// AllowedValues admit a token whose Claim holds one of them, compared
	// exactly.
	AllowedValues []string
}

// Validate refuses a Claim without AllowedValues and AllowedValues without
// a Claim.
func (a OIDCAdmission) Validate() error {
	switch {
	case a.Claim != "" && len(a.AllowedValues) == 0:
		return errors.New("a Claim needs AllowedValues")
	case a.Claim == "" && len(a.AllowedValues) != 0:
		return errors.New("an AllowedValues list needs a Claim")
	}
	return nil
}

// admit is nil when a admits claims, else ErrNotAdmitted.
func (a OIDCAdmission) admit(claims wiring.OIDCClaims) error {
	if a.Claim == "" {
		return nil
	}
	if slices.ContainsFunc(claims.Strings[a.Claim], func(v string) bool { return slices.Contains(a.AllowedValues, v) }) {
		return nil
	}
	return ErrNotAdmitted
}

// The claims Rules.OIDCMultiFactor may name, from
// OpenID Connect Core 1.0 section 2, and the RulesError Field of its refusals.
const (
	claimAMR             = "amr"
	claimACR             = "acr"
	fieldOIDCMultiFactor = "OIDCMultiFactor"
	fieldOIDC            = "OIDC"
)

// multiFactorUnset reports whether r holds single sign-on off: the second
// factor required and no multi-factor claim named.
func (r *Rules) multiFactorUnset() bool {
	return r.RequireSecondFactor && r.OIDCMultiFactor.Claim == ""
}

// assured is nil when r needs no second factor, or claims carry
// r.OIDCMultiFactor's evidence; else ErrOIDCAssurance, also while r names
// no claim.
func (r *Rules) assured(claims wiring.OIDCClaims) error {
	if !r.RequireSecondFactor || r.proves(claims) {
		return nil
	}
	return ErrOIDCAssurance
}

// proves reports whether claims carry the evidence r.OIDCMultiFactor names,
// whatever RequireSecondFactor says, so a session records it for the rule.
func (r *Rules) proves(claims wiring.OIDCClaims) bool {
	return r.OIDCMultiFactor.Claim != "" && r.OIDCMultiFactor.admit(claims) == nil
}

// Provisioning creates an account at the first OIDC sign-in of an admitted
// identity with no linked account, in a multi-user app. The zero value is
// off. Rules.OIDCAdmission decides which identities it may create.
type Provisioning struct {
	// Rights are the rights of everybody the provider sends, at least one
	// while Enabled and the app has rights.
	Rights []string
	// RightsClaim names a claim, a string or an array of strings, such as
	// "groups", and RightsByValue what each of its values adds to Rights. It
	// must be one the provider asserts, never a profile field the user can
	// edit.
	RightsClaim   string
	RightsByValue map[string][]string
	Enabled       bool
	// SyncRights applies the mapping again to a linked non-owner, whether or
	// not Enabled, at each OIDC sign-in, LinkPendingOIDCByAdmin's sign-in and
	// each OIDC step-up: Rights alone for a claim absent or of another shape.
	// A change made in the app holds until the next of them. A sync that
	// gives or takes access.RightUsers ends the user's other sessions in its
	// write, as UpdateUser does.
	SyncRights bool
}

// Validate refuses RightsByValue or SyncRights without a RightsClaim, and
// SyncRights with access.RightUsers in Rights, which would give it for an
// absent claim.
func (p Provisioning) Validate() error {
	switch {
	case p.RightsClaim == "" && len(p.RightsByValue) != 0:
		return errors.New("a RightsByValue map needs a RightsClaim")
	case p.RightsClaim == "" && p.SyncRights:
		return errors.New("SyncRights needs a RightsClaim")
	case p.SyncRights && slices.Contains(p.Rights, access.RightUsers):
		return errors.New("Rights holds users while SyncRights is on: an absent claim would give it")
	}
	return nil
}

// named is every right p can give.
func (p Provisioning) named() []string {
	names := slices.Clone(p.Rights)
	for _, more := range p.RightsByValue {
		names = append(names, more...)
	}
	return names
}

// claim is RightsClaim while a new account or a sync takes rights from it, ""
// otherwise.
func (p *Provisioning) claim() string {
	if p.Enabled || p.SyncRights {
		return p.RightsClaim
	}
	return ""
}

// mapped is what p gives for claims: Rights, and what RightsByValue adds for
// each value of RightsClaim. A claim absent or of another shape asserts
// nothing (OpenID Connect Core 1.0 section 5.1).
func (p Provisioning) mapped(claims wiring.OIDCClaims) []string {
	rights := slices.Clone(p.Rights)
	if p.RightsClaim == "" {
		return rights
	}
	for _, v := range claims.Strings[p.RightsClaim] {
		rights = append(rights, p.RightsByValue[v]...)
	}
	return rights
}

// syncs reports whether p's sync applies to u: SyncRights on, and u an
// account the provider decides on, linked and not an owner.
func (p Provisioning) syncs(u *access.User) bool {
	return p.SyncRights && !u.OIDC.IsZero() && !u.Owner
}
