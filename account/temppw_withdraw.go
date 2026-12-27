package account

import (
	"context"

	"github.com/cplieger/access"
)

// WithdrawTemporaryPassword ends userID's temporary-password grant, for an
// out-of-band actor only (out_of_band_only before any store call), under
// OpSetTemporaryPassword: one Update deletes the live record and raises
// RecoveryGeneration, so a step the secret already opened ends too, and
// journals EventTemporaryPasswordWithdrawn with the actor. A missing user,
// or one holding neither a live record nor a step one opened, is
// ErrNotFound; an owner it would leave without the break-glass path,
// ErrOwnerNeedsBreakGlass; each writing nothing.
func (s *Service) WithdrawTemporaryPassword(ctx context.Context, a Actor, userID int64) error { //nolint:gocritic // hugeParam: Actor is passed by value like the Principal it holds
	r, err := s.begin()
	if err != nil {
		return err
	}
	if oobErr := outOfBandOnly(OpSetTemporaryPassword, a); oobErr != nil {
		return oobErr
	}
	err = s.change(ctx, by(a), func(tx Tx, j *journal) error { return s.withdrawIn(ctx, tx, j, r, a, userID) })
	if err == nil {
		s.pending.dropUser(userID)
	}
	return err
}

// withdrawIn is WithdrawTemporaryPassword's change: the actor's authority,
// the grant held, then the guarded delete and the raised generation.
func (s *Service) withdrawIn(ctx context.Context, tx Tx, j *journal, r opRules, a Actor, userID int64) error { //nolint:gocritic // hugeParam: the operation's one Rules value and its Actor
	target, err := s.adminTargetIn(ctx, tx, OpSetTemporaryPassword, a, userID)
	if err != nil {
		return err
	}
	live, err := s.liveTemporaryPassword(ctx, tx, userID)
	switch {
	case err != nil:
		return err
	case !live && !s.pending.holdsTemporary(userID, s.now()):
		return refuse(ErrNotFound)
	}
	if err := s.deleteTemporaryGuardedIn(ctx, tx, r, target); err != nil {
		return err
	}
	endRecoveries(target)
	target.UpdatedAt = s.now()
	if err := tx.UpdateUser(ctx, target); err != nil {
		return err
	}
	j.add(Event{Kind: EventTemporaryPasswordWithdrawn, At: s.now(), UserID: userID, Actor: eventActor(a)})
	return nil
}

// deleteTemporaryGuardedIn deletes u's temporary password inside tx, refused
// ErrOwnerNeedsBreakGlass when u is an owner whose break-glass path it was,
// as guardBreakGlass refuses a credential's removal. The path is read again
// after the delete, since the record is no Method a gone list can name.
func (s *Service) deleteTemporaryGuardedIn(ctx context.Context, tx Tx, r opRules, u *access.User) error { //nolint:gocritic // hugeParam: the operation's one Rules value
	held := false
	if isOwner(u) {
		var err error
		if r, err = breakGlassRuleIn(ctx, tx, r); err != nil {
			return err
		}
		if held, err = s.breakGlassIn(ctx, tx, r, u); err != nil {
			return err
		}
	}
	if err := tx.DeleteTemporaryPassword(ctx, u.ID); err != nil || !held {
		return err
	}
	kept, err := s.breakGlassIn(ctx, tx, r, u)
	if err != nil || kept {
		return err
	}
	return refuse(ErrOwnerNeedsBreakGlass)
}
