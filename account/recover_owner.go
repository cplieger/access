package account

import (
	"context"

	"github.com/cplieger/access"
)

// OwnerRecovery is RecoverOwner's input.
type OwnerRecovery struct {
	// EnablePassword turns password sign-in on in the app's own settings,
	// writing only through tx, the recovery's Update. It is called only
	// while password sign-in is off; its error ends the Update with nothing
	// written. Nil leaves password sign-in as it is.
	EnablePassword func(ctx context.Context, tx Tx) error
	TemporaryPasswordOptions
}

// RecoverOwner is SetTemporaryPassword for an owner, out of band only, that
// leaves the owner's password usable: while Rules.DisablePasswordLogin or
// Rules.MethodUsable keeps it off, the same Update calls in.EnablePassword
// and reads Config.Rules and MethodUsable again. A nil callback, or a
// password still off after it, is ErrPasswordLoginDisabled; a target that
// is no owner, a *PolicyError with ReasonNotOwner; both write nothing. A
// retry after an interrupted call issues afresh, replacing the earlier
// secret.
func (s *Service) RecoverOwner(ctx context.Context, a Actor, userID int64, in OwnerRecovery) (IssuedTemporaryPassword, error) { //nolint:gocritic // hugeParam: Actor is passed by value like the Principal it holds
	r, iss, err := s.prepareIssue(ctx, a, in.TemporaryPasswordOptions)
	if err != nil {
		return IssuedTemporaryPassword{}, err
	}
	err = s.change(ctx, by(a), func(tx Tx, j *journal) error {
		target, targetErr := s.adminTargetIn(ctx, tx, OpSetTemporaryPassword, a, userID)
		if targetErr != nil {
			return targetErr
		}
		if !isOwner(target) {
			return refuse(&PolicyError{Op: OpSetTemporaryPassword, Reason: ReasonNotOwner})
		}
		if onErr := s.passwordOnIn(ctx, tx, &r.Rules, target, in.EnablePassword); onErr != nil {
			return onErr
		}
		return s.issueTargetIn(ctx, tx, j, a, target, iss)
	})
	if err != nil {
		return IssuedTemporaryPassword{}, err
	}
	return s.issuedTo(&r.Rules, userID, iss), nil
}

// passwordOnIn leaves u's password usable inside tx: when r keeps it off,
// enable's write, then Config.Rules read again, since an app may publish
// the switch the write turned; ErrPasswordLoginDisabled while it stays off.
func (s *Service) passwordOnIn(ctx context.Context, tx Tx, r *Rules, u *access.User, enable func(context.Context, Tx) error) error {
	if passwordOn(ctx, tx, r, u) {
		return nil
	}
	if enable == nil {
		return refuse(ErrPasswordLoginDisabled)
	}
	if err := enable(ctx, tx); err != nil {
		return err
	}
	again, err := s.loadRules()
	if err != nil {
		return refuse(err)
	}
	if !passwordOn(ctx, tx, &again.Rules, u) {
		return refuse(ErrPasswordLoginDisabled)
	}
	return nil
}

// passwordOn reports whether r lets a password sign u in through tx.
func passwordOn(ctx context.Context, tx Tx, r *Rules, u *access.User) bool {
	return !r.DisablePasswordLogin && methodUsable(ctx, tx, *r, u, access.MethodPassword)
}
