package account

import (
	"context"

	"github.com/cplieger/access"
)

// Operation names what a Decision asks the Policy to allow.
type Operation string

// The operations a Policy decides.
const (
	OpCreateUser    Operation = "create_user" // admin create, invite accept, JIT provisioning
	OpDeleteUser    Operation = "delete_user"
	OpSetRights     Operation = "set_rights"
	OpSetEnabled    Operation = "set_enabled"
	OpRename        Operation = "rename" // Target's username
	OpInvite        Operation = "invite"
	OpListUsers     Operation = "list_users"      // the admin user list, the live invite tokens and the security log
	OpManageAllKeys Operation = "manage_all_keys" // list and revoke every user's keys
	OpCreateKeyFor  Operation = "create_key_for"  // an out-of-band actor mints a key for Target
	OpCreateOwnKey  Operation = "create_own_key"  // a session or a key mints a key for its own user, or a session changes its rights
	OpRotateKey     Operation = "rotate_key"      // a new secret for Target's key, by OutOfBand or Target's own session, or a paused one resumed by the latter
	OpSetOwner      Operation = "set_owner"       // Target's owner flag, to Decision.Owner
	// OpSetTemporaryPassword issues Target a temporary password, out of
	// band only.
	OpSetTemporaryPassword Operation = "set_temporary_password"
	// OpGiveTemporaryPassword is an admin's session issuing Target one
	// (Service.GiveTemporaryPassword).
	OpGiveTemporaryPassword Operation = "give_temporary_password"
	// OpForgetBrowsers ends where Target is signed in (Service.ForgetUserBrowsers).
	OpForgetBrowsers    Operation = "forget_browsers"
	OpResetSecondFactor Operation = "reset_second_factor" // delete Target's TOTP and recovery code, out of band only
	OpUnlinkOIDC        Operation = "unlink_oidc"         // remove Target's identity-provider link for them
	// OpApplySSO is a change of the stored SSO mode. account decides it
	// itself, owners and out-of-band actors only, and asks no Policy; it
	// names the operation of its PolicyErrors.
	OpApplySSO Operation = "apply_sso"
)

// CreateVia names what authorises an OpCreateUser. account alone sets it,
// from the code path; a caller cannot choose it.
type CreateVia string

// The creation paths.
const (
	ViaActor        CreateVia = ""             // the Decision's Actor: an admin principal or OutOfBand
	ViaSetup        CreateVia = "setup"        // first-account setup; account sets it only while no user is enabled
	ViaInvite       CreateVia = "invite"       // a consumed invite, minted earlier under OpInvite
	ViaProvisioning CreateVia = "provisioning" // an OIDC identity Rules.Provisioning admitted
	ViaRegistration CreateVia = "registration" // an anonymous sign-up under open registration
)

// Decision is one question to the Policy. A write that decides on stored
// rows asks it inside its Update, with the rows read there, and so does
// AllAPIKeys, whose key actor is re-read there; the other list reads, and
// an invite acceptance's OpCreateUser, which no row decides, ask it before.
type Decision struct {
	// Rights are what the operation gives: OpCreateUser, OpInvite, and
	// OpSetRights, whose value is the target's whole new set.
	Rights []string
	// Target is nil for OpCreateUser, OpInvite and the list operations, and
	// for a user operation whose target does not exist; the policy then
	// decides on the actor alone.
	Target *access.User
	Op     Operation
	Via    CreateVia // OpCreateUser only
	// Users is the user set read inside the operation's Update, with any
	// earlier change of the same UpdateUser call applied.
	Users   []access.User
	Actor   Actor // the zero Actor for every Via other than ViaActor
	Enabled bool  // OpSetEnabled: the value being set
	Owner   bool  // OpSetOwner: the value being set
}

// Policy decides who may change the user set and mint credentials. An
// OutOfBand actor reaches it for OpCreateUser, OpCreateKeyFor,
// OpManageAllKeys, OpRotateKey, OpSetOwner, OpSetTemporaryPassword,
// OpResetSecondFactor and OpUnlinkOIDC, so an app's own Policy decides each;
// account refuses any other actor OpSetTemporaryPassword and
// OpResetSecondFactor itself.
// OpRotateKey's Target is the key's user as stored. account applies the
// owner protections and the rule on giving rights itself, after Authorize
// allows, whatever the Policy.
type Policy interface {
	// Authorize returns nil, or a *PolicyError.
	Authorize(ctx context.Context, d Decision) error
	// SingleUser reports whether the Policy admits one account only. It
	// must be constant for a Policy value: New reads it once, and under a
	// true answer account itself refuses every creation but setup, every
	// invite and every enable before Authorize is asked.
	SingleUser() bool
}

// RightsPolicy is the policy of an app with several users: whoever has
// access.RightUsers manages the user set, whoever has access.RightAPIKeys
// makes and renews keys of their own, and an owner manages the owners.
type RightsPolicy struct{}

var (
	_ Policy = RightsPolicy{}
	_ Policy = SingleOwnerPolicy{}
)

// Authorize applies the rules on rights to d.
func (p RightsPolicy) Authorize(_ context.Context, d Decision) error {
	actor, isPrincipal := d.Actor.user()
	switch d.Op {
	case OpCreateUser:
		return createUser(d)
	case OpCreateOwnKey:
		return p.ownKey(d, actor, isPrincipal)
	case OpCreateKeyFor:
		return outOfBandOn(d, enabled)
	case OpRotateKey:
		return p.rotateKey(d, actor, isPrincipal)
	case OpSetTemporaryPassword, OpResetSecondFactor:
		_, err := outOfBandOnly(d.Op, d.Actor)
		return err
	case OpManageAllKeys, OpUnlinkOIDC:
		if d.Actor.isOutOfBand() {
			return nil
		}
		return requireRight(d, access.RightUsers)
	case OpSetOwner:
		if d.Actor.isOutOfBand() || (isPrincipal && isOwner(actor)) {
			return nil
		}
		return &PolicyError{Op: d.Op, Reason: ReasonNotOwner}
	case OpDeleteUser, OpSetRights, OpSetEnabled, OpRename:
		return changeUser(d, actor)
	case OpInvite, OpListUsers, OpGiveTemporaryPassword, OpForgetBrowsers:
		return requireRight(d, access.RightUsers)
	default:
		return &PolicyError{Op: d.Op, Reason: ReasonUnknownOperation}
	}
}

// createUser allows a creation through a consumed setup, invite,
// provisioning or registration step, and a manager's or an out-of-band one.
func createUser(d Decision) error {
	switch {
	case d.Via != ViaActor:
		return createViaZeroActor(d)
	case d.Actor.isOutOfBand():
		return nil
	}
	return requireRight(d, access.RightUsers)
}

// ownKey is the rule on a principal acting on a key of its own user: an
// enabled user with access.RightAPIKeys.
func (RightsPolicy) ownKey(d Decision, actor *access.User, isPrincipal bool) error {
	if !isPrincipal || !actor.Enabled {
		return &PolicyError{Op: d.Op, Reason: ReasonNotEnabledUser}
	}
	return requireRight(d, access.RightAPIKeys)
}

// rotateKey allows an out-of-band actor on an enabled target, and a
// principal on its own enabled user under ownKey's rule.
func (p RightsPolicy) rotateKey(d Decision, actor *access.User, isPrincipal bool) error {
	if d.Actor.isOutOfBand() {
		return outOfBandOn(d, enabled)
	}
	if err := p.ownKey(d, actor, isPrincipal); err != nil {
		return err
	}
	switch {
	case d.Target == nil || d.Target.ID != actor.ID:
		return &PolicyError{Op: d.Op, Reason: ReasonOtherUser}
	case !d.Target.Enabled:
		return &PolicyError{Op: d.Op, Reason: ReasonNotEnabledUser}
	}
	return nil
}

// SingleUser reports false: RightsPolicy admits many accounts.
func (RightsPolicy) SingleUser() bool { return false }

// changeUser decides a delete, a change of rights, an enable change or a
// rename: a manager and no self-delete.
func changeUser(d Decision, actor *access.User) error {
	if err := requireRight(d, access.RightUsers); err != nil {
		return err
	}
	if d.Op == OpDeleteUser && d.Target != nil && actor.ID == d.Target.ID {
		return &PolicyError{Op: d.Op, Reason: ReasonSelfDelete}
	}
	return nil
}

// outOfBandOn allows only an out-of-band actor, on a target eligible holds
// for.
func outOfBandOn(d Decision, eligible func(*access.User) bool) error {
	if !d.Actor.isOutOfBand() {
		return &PolicyError{Op: d.Op, Reason: ReasonOutOfBandOnly}
	}
	if d.Target == nil || !eligible(d.Target) {
		return &PolicyError{Op: d.Op, Reason: ReasonTargetNotEligible}
	}
	return nil
}

// SingleOwnerPolicy is the one-user policy: its owner is the account that
// carries access.User.Owner, which setup sets, and nothing adds,
// removes or changes a user.
type SingleOwnerPolicy struct{}

// SingleUser reports true.
func (SingleOwnerPolicy) SingleUser() bool { return true }

// Authorize applies the single-owner rules to d.
func (SingleOwnerPolicy) Authorize(_ context.Context, d Decision) error {
	refuse := func(reason string) error { return &PolicyError{Op: d.Op, Reason: reason} }
	actor, isPrincipal := d.Actor.user()
	requireOwner := func() error {
		if !isPrincipal || !isOwner(actor) {
			return refuse(ReasonNotOwner)
		}
		return nil
	}
	switch d.Op {
	case OpCreateUser:
		if d.Via != ViaSetup {
			return refuse(ReasonSingleOwner)
		}
		return createViaZeroActor(d)
	case OpManageAllKeys, OpRotateKey:
		if d.Actor.isOutOfBand() {
			return nil
		}
		return requireOwner()
	case OpCreateOwnKey, OpListUsers:
		return requireOwner()
	case OpCreateKeyFor, OpSetTemporaryPassword, OpResetSecondFactor, OpUnlinkOIDC:
		return outOfBandOn(d, isOwner)
	default:
		return refuse(ReasonSingleOwner)
	}
}

// createViaZeroActor allows a creation that a consumed setup, invite or
// provisioning step authorises, and only from the zero Actor.
func createViaZeroActor(d Decision) error {
	switch d.Via {
	case ViaSetup, ViaInvite, ViaProvisioning, ViaRegistration:
	default:
		return &PolicyError{Op: d.Op, Reason: ReasonUnknownVia}
	}
	if !d.Actor.isZero() {
		return &PolicyError{Op: d.Op, Reason: ReasonViaWithActor}
	}
	return nil
}

func enabled(u *access.User) bool { return u.Enabled }

func requireRight(d Decision, right string) error {
	if !d.Actor.may(right) {
		return &PolicyError{Op: d.Op, Reason: ReasonRightRequired, Right: right}
	}
	return nil
}

// authorize is the one place account asks the Policy. Under the kept
// single-user declaration it first refuses every creation but setup, every
// invite and every enable (ReasonSingleOwner), so no path adds an enabled
// account whatever the Policy would answer.
func (s *Service) authorize(ctx context.Context, d Decision) error {
	if s.singleUser && addsAccount(d) {
		return &PolicyError{Op: d.Op, Reason: ReasonSingleOwner}
	}
	return s.policy.Authorize(ctx, d)
}

// addsAccount reports whether d could raise the count of enabled accounts.
func addsAccount(d Decision) bool {
	switch d.Op {
	case OpCreateUser:
		return d.Via != ViaSetup
	case OpInvite:
		return true
	case OpSetEnabled:
		return d.Enabled && (d.Target == nil || !d.Target.Enabled)
	default:
		return false
	}
}
