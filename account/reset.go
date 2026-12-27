package account

import (
	"context"

	"github.com/cplieger/access"
)

// ResetSecondFactor deletes userID's TOTP record and recovery code, with
// their failure records, sessions and pending sign-ins, for an out-of-band
// actor only (out_of_band_only before any store call), under
// OpResetSecondFactor; the password, passkeys and keys stay, and the counts
// name the sessions it ended. A Policy
// refusal answers before existence, a missing user or one holding neither
// record is ErrNotFound, and an owner it would leave without the
// break-glass path ErrOwnerNeedsBreakGlass (SetTemporaryPassword recovers
// one), each writing nothing.
func (s *Service) ResetSecondFactor(ctx context.Context, a Actor, userID int64) (RecoveryCounts, error) { //nolint:gocritic // hugeParam: Actor is passed by value like the Principal it holds
	r, err := s.begin()
	if err != nil {
		return RecoveryCounts{}, err
	}
	if oobErr := outOfBandOnly(OpResetSecondFactor, a); oobErr != nil {
		return RecoveryCounts{}, oobErr
	}
	var counts RecoveryCounts
	err = s.change(ctx, by(a), func(tx Tx, j *journal) error {
		var resetErr error
		counts, resetErr = s.resetIn(ctx, tx, j, r, a, userID)
		return resetErr
	})
	if err != nil {
		return RecoveryCounts{}, err
	}
	s.pending.dropUser(userID)
	return counts, nil
}

// resetIn is ResetSecondFactor's change: the Policy, existence, the
// break-glass guard, then the deletions. A record kept dormant, by TOTP
// unwired or off or by the SSO mode, is deleted like a usable one.
func (s *Service) resetIn(ctx context.Context, tx Tx, j *journal, r opRules, a Actor, userID int64) (RecoveryCounts, error) { //nolint:gocritic // hugeParam: the operation's one Rules value and its Actor
	target, err := s.adminTargetIn(ctx, tx, OpResetSecondFactor, a, userID)
	if err != nil {
		return RecoveryCounts{}, err
	}
	held, err := secondFactorStoredIn(ctx, tx, userID)
	if err != nil {
		return RecoveryCounts{}, err
	}
	if !held {
		return RecoveryCounts{}, refuse(ErrNotFound)
	}
	if guardErr := s.guardBreakGlass(ctx, tx, r, target, access.MethodTOTP, access.MethodRecoveryCode); guardErr != nil {
		return RecoveryCounts{}, guardErr
	}
	if delErr := s.deleteSecondFactorIn(ctx, tx, target); delErr != nil {
		return RecoveryCounts{}, delErr
	}
	actor := eventActor(a)
	j.lead(Event{Kind: EventSecondFactorReset, At: s.now(), UserID: userID, Actor: actor})
	sessions, err := s.endSessionsIn(ctx, tx, j, userID, "", actor)
	return RecoveryCounts{Sessions: len(sessions)}, err
}

// deleteSecondFactorIn deletes u's TOTP record and recovery code with their
// failure records inside tx.
func (s *Service) deleteSecondFactorIn(ctx context.Context, tx Tx, u *access.User) error {
	if err := tx.DeleteTOTP(ctx, u.ID); err != nil {
		return err
	}
	if err := tx.DeleteRecoveryCode(ctx, u.ID); err != nil {
		return err
	}
	return tx.DeleteAuthFailures(ctx, failureName(s.failureMAC(), u.Username), []access.Method{access.MethodTOTP, access.MethodRecoveryCode})
}

// secondFactorStoredIn reports whether userID holds a TOTP record or a
// recovery code, whether or not either is usable now.
func secondFactorStoredIn(ctx context.Context, tx Tx, userID int64) (bool, error) {
	_, found, err := tx.TOTPByUserID(ctx, userID)
	if err != nil || found {
		return found, err
	}
	_, found, err = tx.RecoveryCodeByUserID(ctx, userID)
	return found, err
}
