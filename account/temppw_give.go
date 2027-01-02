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
// provider switches them off. The server's command opens such an account. Somebody
// with a passkey alone, whom a mail reaches, is link_only: RemoveFactors helps them.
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
	r, iss, err := s.beginHelp(ctx, p, keepKeys)
	if err != nil {
		return IssuedTemporaryPassword{}, err
	}
	err = s.change(ctx, by(As(p)), func(tx Tx, j *journal) error {
		a, target, mode, helpErr := s.helpedIn(ctx, tx, r, p, userID)
		if helpErr != nil {
			return helpErr
		}
		if onlyErr := linkOnlyIn(ctx, tx, &r.Rules, target); onlyErr != nil {
			return onlyErr
		}
		return s.issueWriteIn(ctx, tx, j, r, a, target, iss, mode)
	})
	if err != nil {
		return IssuedTemporaryPassword{}, err
	}
	return s.issuedTo(&r.Rules, userID, iss), nil
}

// beginHelp is what an admin's session needs before it helps somebody back in, with a
// temporary password drawn for it.
func (s *Service) beginHelp(ctx context.Context, p access.Principal, keepKeys bool) (opRules, *tempIssue, error) {
	r, err := s.beginOver(p.Secure)
	if err != nil {
		return opRules{}, nil, err
	}
	live, err := requireSession(p)
	if err != nil {
		return opRules{}, nil, err
	}
	if authErr := s.recentFullAuth(r, p); authErr != nil {
		return opRules{}, nil, authErr
	}
	iss, err := s.newIssue(ctx, live, TemporaryPasswordOptions{KeepKeys: keepKeys}, defaultTemporaryPasswordTTL)
	return r, iss, err
}

// linkOnlyIn refuses a temporary password for target, who has a passkey alone and an
// address that a link reaches (link_only): RemoveFactors sends one.
func linkOnlyIn(ctx context.Context, tx Tx, r *Rules, target *access.User) error {
	if !reachable(r, target) || !target.PasswordHash.IsZero() {
		return nil
	}
	passkeys, err := tx.PasskeysByUserID(ctx, target.ID)
	if err == nil && len(passkeys) > 0 {
		err = refuse(&PolicyError{Op: OpGiveTemporaryPassword, Reason: ReasonLinkOnly})
	}
	return err
}

// helpedIn is p's authority inside tx to help userID back in, with both as tx read them.
func (s *Service) helpedIn(ctx context.Context, tx Tx, r opRules, p access.Principal, userID int64) (a Actor, target *access.User, mode SSOMode, err error) {
	if a, err = s.recentActorIn(ctx, tx, r, As(p), s.recentFullAuth); err != nil {
		return Actor{}, nil, 0, err
	}
	if target, err = s.adminTargetIn(ctx, tx, OpGiveTemporaryPassword, a, userID); err != nil {
		return Actor{}, nil, 0, err
	}
	if mode, err = storedMode(ctx, tx); err != nil {
		return Actor{}, nil, 0, err
	}
	managed, err := managedIn(ctx, tx, target)
	if err != nil {
		return Actor{}, nil, 0, err
	}
	return a, target, mode, s.mayHelp(r, a, target, mode, managed)
}

// mayHelp refuses whom a may not help back in, whatever a Policy says.
func (s *Service) mayHelp(r opRules, a Actor, target *access.User, mode SSOMode, managed bool) error {
	giver, _ := a.user()
	switch {
	case giver == nil || !s.manages(giver): // it would never work (temporaryGivenIn)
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
	return nil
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
