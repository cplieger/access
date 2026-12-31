package account

import (
	"context"
	"slices"

	"github.com/cplieger/access"
	"github.com/cplieger/access/internal/wiring"
)

// GiveTemporaryPassword is the admin's button for somebody who forgot their
// password: p, a session that signed in fully within Rules.RecentAuth, gets a
// temporary password for userID to hand over, valid for a day and returned to
// show once. The Policy decides OpGiveTemporaryPassword. Whatever it says, an
// owner is refused, as out_of_band_only to another owner, since only the
// server's own command recovers one, and somebody with access.RightUsers is
// helped by an owner alone (admin_target). So is somebody with a right the
// actor has not (right_not_held): the actor sees the password first. A user whose
// password the stored mode keeps dormant is ErrSSOOnly, a linked one
// ErrSSOLinked, and so is one who is managed at the provider alone (managedIn)
// while the app has one: a sign-in of the app's own would go on working once the
// provider switches them off. The server's command opens such an account.
//
// It works only while p's user could still give it: who may help whom is asked
// again when it is typed and when the new credential is written
// (temporaryGivenIn), but not the recent sign-in and not the Policy. It ends
// for good with whatever may take p's account back from somebody
// (access.User.GrantGeneration). It never
// links an account to single sign-on.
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
	managed, err := managedIn(ctx, tx, target)
	if err != nil {
		return err
	}
	giver, _ := a.user()
	switch {
	case giver == nil || !s.manages(giver): // whatever a Policy says: it would never work (temporaryGivenIn)
		return refuse(&PolicyError{Op: OpGiveTemporaryPassword, Reason: ReasonRightRequired, Right: access.RightUsers})
	case target.Owner:
		return refuse(&PolicyError{Op: OpGiveTemporaryPassword, Reason: ReasonOutOfBandOnly})
	case !target.Enabled:
		return refuse(&PolicyError{Op: OpGiveTemporaryPassword, Reason: ReasonNotEnabledUser})
	case managed && wiring.OIDCWired(r.OIDC), mode.dormantFor(asEnabled(target)) && !target.OIDC.IsZero():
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

// given is who gave a temporary password: its GivenBy and GivenUnder.
type given struct {
	by    int64
	under uint64
}

// temporaryGivenIn reports whether from's user may still have given u one: a
// person's right to help u, as it is now, whatever has changed since for
// either of them, and nothing that may have taken from's account back. The
// server's always stands.
func (s *Service) temporaryGivenIn(ctx context.Context, tx Tx, from given, u *access.User) (bool, error) {
	if from.by == 0 {
		return true, nil
	}
	g, found, err := tx.UserByID(ctx, from.by)
	switch {
	case err != nil:
		return false, err
	case !found || !g.Enabled || g.GrantGeneration != from.under || !s.manages(g) || u.Owner || !g.Owner && s.manages(u):
		return false, nil
	}
	return !slices.ContainsFunc(s.counted(u).Rights, func(right string) bool { return !g.May(right) }), nil
}

// temporaryIn is u's temporary password while it can be used: live, and
// temporaryGivenIn.
func (s *Service) temporaryIn(ctx context.Context, tx Tx, u *access.User) (rec access.TemporaryPassword, found bool, err error) {
	rec, found, err = tx.TemporaryPasswordByUserID(ctx, u.ID)
	if err != nil || !found || !rec.ExpiresAt.After(s.now()) {
		return access.TemporaryPassword{}, false, err
	}
	found, err = s.temporaryGivenIn(ctx, tx, given{rec.GivenBy, rec.GivenUnder}, u)
	return rec, found, err
}
