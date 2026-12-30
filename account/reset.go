package account

import (
	"context"
	"slices"

	"github.com/cplieger/access"
)

// ResetSecondFactor deletes userID's TOTP record and recovery code, with
// their failure records and sessions, and drops the pending sign-ins, for
// an out-of-band actor only (out_of_band_only before any store call), under
// OpResetSecondFactor; the password, passkeys and keys stay. A Policy
// refusal answers before existence, a missing user or one holding neither
// record is ErrNotFound, and an owner it would leave without the
// break-glass path ErrOwnerNeedsBreakGlass, and under
// Rules.RequireSecondFactor a user it would leave a password alone
// ErrResetLeavesEnrolment (SetTemporaryPassword with ResetSecondFactor
// recovers either), each
// writing nothing.
func (s *Service) ResetSecondFactor(ctx context.Context, a Actor, userID int64) error {
	_, err := s.begin()
	if err != nil {
		return err
	}
	if _, oobErr := outOfBandOnly(OpResetSecondFactor, a); oobErr != nil {
		return oobErr
	}
	err = s.change(ctx, by(a), func(tx Tx, j *journal) error { return s.resetIn(ctx, tx, j, a, userID) })
	if err == nil {
		s.pending.dropUser(userID)
	}
	return err
}

// resetIn is ResetSecondFactor's change: the Policy, existence, the
// break-glass guard, then the deletions and the enrolment they would leave.
// The raised RecoveryGeneration makes the lost phone's browser a new one for
// the next enrolment (enrols).
// A record kept dormant, by TOTP unwired or off or by the SSO mode, is
// deleted like a usable one.
func (s *Service) resetIn(ctx context.Context, tx Tx, j *journal, a Actor, userID int64) error {
	r, err := s.rulesNowIn(ctx, tx)
	if err != nil {
		return err
	}
	target, err := s.adminTargetIn(ctx, tx, OpResetSecondFactor, a, userID)
	if err != nil {
		return err
	}
	held, err := secondFactorStoredIn(ctx, tx, userID)
	if err != nil {
		return err
	}
	if !held {
		return refuse(ErrNotFound)
	}
	if guardErr := s.guardBreakGlass(ctx, tx, r, target, access.MethodTOTP, access.MethodRecoveryCode); guardErr != nil {
		return guardErr
	}
	if delErr := s.deleteSecondFactorIn(ctx, tx, target); delErr != nil {
		return delErr
	}
	if leftErr := s.enrolmentLeftIn(ctx, tx, r, target); leftErr != nil {
		return leftErr
	}
	endRecoveries(target)
	target.UpdatedAt = s.now()
	if updErr := tx.UpdateUser(ctx, target); updErr != nil {
		return updErr
	}
	sessions, err := tx.DeleteUserSessions(ctx, userID, "")
	if err != nil {
		return err
	}
	slices.Sort(sessions)
	actor := eventActor(a)
	j.add(Event{Kind: EventSecondFactorReset, At: s.now(), UserID: userID, Actor: actor})
	s.addRevoked(j, userID, sessions, actor)
	return s.endInvitesIn(ctx, tx, j, target.ID, actor)
}

// enrolmentLeftIn refuses, as ErrResetLeavesEnrolment, a u with a password
// and no second factor left, under breakGlassRuleIn: the next password
// sign-in would have to bind one. A password the SSO mode rests counts too,
// since a later change of the mode wakes it.
func (s *Service) enrolmentLeftIn(ctx context.Context, tx Tx, r opRules, u *access.User) error {
	r, err := breakGlassRuleIn(ctx, tx, r)
	if err != nil || !r.RequireSecondFactor || u.PasswordHash.IsZero() {
		return err
	}
	held, err := s.secondFactorHeld(ctx, tx, r, u)
	if err != nil || held {
		return err
	}
	return refuse(ErrResetLeavesEnrolment)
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
	return tx.DeleteAuthFailures(ctx, failureName(s.failureMAC(), u.ID, u.Username), []access.Method{access.MethodTOTP, access.MethodRecoveryCode})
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
