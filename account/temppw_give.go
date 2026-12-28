package account

import (
	"context"

	"github.com/cplieger/access"
)

// GiveTemporaryPassword is the admin's button for somebody who forgot their
// password: p, a session that signed in fully within Rules.RecentAuth, gets a
// temporary password for userID to hand over, valid for a day and returned to
// show once. The Policy decides OpGiveTemporaryPassword. Whatever it says, an
// owner is refused, as out_of_band_only to another owner, since only the
// server's own command recovers one, and somebody with access.RightUsers is
// helped by an owner alone (admin_target). So is somebody with a right the
// actor has not (right_not_held): the actor sees the password first. A user linked to single sign-on is ErrSSOLinked, and one whose
// password the stored mode keeps dormant ErrSSOOnly.
//
// The issue is SetTemporaryPassword's: the second factor stays and is asked,
// the sessions end, and so do the API keys unless keepKeys.
func (s *Service) GiveTemporaryPassword(ctx context.Context, p access.Principal, userID int64, keepKeys bool) (IssuedTemporaryPassword, error) {
	r, err := s.beginOver(p.Secure)
	if err != nil {
		return IssuedTemporaryPassword{}, err
	}
	live, err := requireSession(p)
	if err != nil {
		return IssuedTemporaryPassword{}, err
	}
	if authErr := s.recentFullAuth(r, p); authErr != nil {
		return IssuedTemporaryPassword{}, authErr
	}
	iss, err := s.newIssue(ctx, live, TemporaryPasswordOptions{KeepKeys: keepKeys}, defaultTemporaryPasswordTTL)
	if err != nil {
		return IssuedTemporaryPassword{}, err
	}
	err = s.change(ctx, by(As(p)), func(tx Tx, j *journal) error {
		a, actErr := s.recentActorIn(ctx, tx, r, As(p), s.recentFullAuth)
		if actErr != nil {
			return actErr
		}
		return s.giveTemporaryIn(ctx, tx, j, r, a, userID, iss)
	})
	if err != nil {
		return IssuedTemporaryPassword{}, err
	}
	return s.issuedTo(&r.Rules, userID, iss), nil
}

// giveTemporaryIn is GiveTemporaryPassword's change for a, as tx read it.
func (s *Service) giveTemporaryIn(ctx context.Context, tx Tx, j *journal, r opRules, a Actor, userID int64, iss *tempIssue) error {
	target, err := s.adminTargetIn(ctx, tx, OpGiveTemporaryPassword, a, userID)
	if err != nil {
		return err
	}
	mode, err := storedMode(ctx, tx)
	if err != nil {
		return err
	}
	switch {
	case target.Owner:
		return refuse(&PolicyError{Op: OpGiveTemporaryPassword, Reason: ReasonOutOfBandOnly})
	case !target.OIDC.IsZero():
		return refuse(ErrSSOLinked)
	case mode.dormantFor(asEnabled(target)):
		return refuse(ErrSSOOnly)
	}
	for _, right := range s.counted(target).Rights {
		if !a.may(right) {
			return refuse(&PolicyError{Op: OpGiveTemporaryPassword, Reason: ReasonRightNotHeld, Right: right})
		}
	}
	return s.issueWriteIn(ctx, tx, j, r, a, target, iss, mode)
}
