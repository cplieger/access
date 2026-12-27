package account

import (
	"cmp"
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
func (a OIDCAdmission) admit(claims wiring.OIDCClaims) error { //nolint:gocritic // hugeParam: the claims are plain data, passed as the caller holds them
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
)

// multiFactorUnset reports whether r holds single sign-on off: the second
// factor required and no multi-factor claim named.
func (r *Rules) multiFactorUnset() bool {
	return !r.SecondFactorOptional && r.OIDCMultiFactor.Claim == ""
}

// assured is nil when r needs no second factor, or claims carry
// r.OIDCMultiFactor's evidence; else ErrOIDCAssurance, also while r names
// no claim.
func (r *Rules) assured(claims wiring.OIDCClaims) error { //nolint:gocritic // hugeParam: as admit
	if r.SecondFactorOptional || r.proves(claims) {
		return nil
	}
	return ErrOIDCAssurance
}

// proves reports whether claims carry the evidence r.OIDCMultiFactor names,
// whatever the second-factor rule says, so a session records it for the rule.
func (r *Rules) proves(claims wiring.OIDCClaims) bool { //nolint:gocritic // hugeParam: as admit
	return r.OIDCMultiFactor.Claim != "" && r.OIDCMultiFactor.admit(claims) == nil
}

// Provisioning creates an account at the first OIDC sign-in of an admitted
// identity with no linked account, in a multi-user app. The zero value is
// off. Rules.OIDCAdmission decides which identities it may create.
type Provisioning struct {
	// Role is a provisioned account's role when RoleClaim is empty or
	// holds none of AdminValues; empty means access.RoleUser.
	Role access.Role
	// RoleClaim names a claim, a string or an array of strings, whose
	// value in AdminValues makes the account an admin. It must be one the
	// provider asserts, never a profile field the user can edit.
	RoleClaim   string
	AdminValues []string
	Enabled     bool
	// SyncRole re-applies the RoleClaim mapping to a linked non-owner,
	// whether or not Enabled, at each OIDC sign-in, LinkPendingOIDCByAdmin's
	// sign-in and each OIDC step-up, a claim absent or of another shape
	// mapping to Role; an in-app role change holds until the next of them.
	// A sync that changes the role ends the user's other sessions in its
	// write, as UpdateUser's role change does.
	SyncRole bool
}

// Validate refuses a Role other than "", RoleUser or RoleAdmin, AdminValues
// or SyncRole without a RoleClaim, and SyncRole with Role RoleAdmin, which
// would grant admin on an absent claim.
func (p Provisioning) Validate() error {
	switch {
	case p.Role != "" && p.Role != access.RoleUser && p.Role != access.RoleAdmin:
		return errors.New("the role is not RoleUser, RoleAdmin or empty")
	case p.RoleClaim == "" && len(p.AdminValues) != 0:
		return errors.New("an AdminValues list needs a RoleClaim")
	case p.RoleClaim == "" && p.SyncRole:
		return errors.New("a SyncRole needs a RoleClaim")
	case p.SyncRole && p.Role == access.RoleAdmin:
		return errors.New("a SyncRole needs an unprivileged base Role: an absent claim maps to it")
	}
	return nil
}

// role is the mapped role for claims: RoleAdmin when RoleClaim holds an
// admin value, else the base Role, a claim absent or of another shape
// included, since it asserts no privilege
// (OpenID Connect Core 1.0 section 5.1).
func (p Provisioning) role(claims wiring.OIDCClaims) access.Role { //nolint:gocritic // hugeParam: as Validate, and the claims are plain data
	if p.RoleClaim != "" && slices.ContainsFunc(claims.Strings[p.RoleClaim], func(v string) bool { return slices.Contains(p.AdminValues, v) }) {
		return access.RoleAdmin
	}
	return cmp.Or(p.Role, access.RoleUser)
}

// syncs reports whether p's role sync applies to u: SyncRole on, and u an
// account the provider owns the role of, linked and not an owner.
func (p Provisioning) syncs(u *access.User) bool {
	return p.SyncRole && !u.OIDC.IsZero() && !u.Owner
}
