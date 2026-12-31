package account

import (
	"context"

	"github.com/cplieger/access"
	"github.com/cplieger/access/internal/failreason"
)

// StepUpPassword re-proves p's user with password and rotates p's session to
// AuthTime now and AuthMethod MethodPassword, with the browser's cookie in Issued.
// Before the limiter: a plain c or p is access.ErrHTTPSRequired, any but a full
// session ErrSessionRequired, then passwordStepUp's refusals. The attempt is
// limited on the account and device and counted like PasswordLogin's without
// an allowance slot. A wrong or locked password is ErrInvalidCredentials, a
// session rotated or ended meanwhile ErrSessionGone.
func (s *Service) StepUpPassword(ctx context.Context, c Client, p access.Principal, password access.Secret) (Issued, error) {
	r, sess, err := s.passwordStepUpAdmitted(ctx, c, p)
	if err != nil {
		return Issued{}, err
	}
	res, err := s.ownCheck(ctx, c, p.User.ID)
	if err != nil {
		return Issued{}, err
	}
	defer res.Cancel() // a panic past the proof; every return settles res first
	a := s.newAttempt(res, p.User.ID, p.User.Username)
	a.by = sess
	if verifyErr := s.verifyCounted(ctx, a, password, false); verifyErr != nil {
		return Issued{}, verifyErr
	}
	var rot rotated
	err = s.change(ctx, byClient(As(p), c), func(tx Tx, j *journal) error {
		u, cleared, commitErr := commitVerified(ctx, tx, a)
		if commitErr != nil {
			return commitErr
		}
		if modeErr := requireLocal(ctx, tx, u, ErrSSOOnly); modeErr != nil {
			return modeErr
		}
		if r.passwordRests(u) {
			return refuse(ErrPasswordOwnerOnly)
		}
		if heldErr := s.refuseHeld(ctx, tx, r, u); heldErr != nil {
			return heldErr
		}
		var rotErr error
		if rot, rotErr = s.rotateOn(ctx, tx, c, p, u, access.MethodPassword); rotErr != nil {
			return rotErr
		}
		actor := EventActor{SessionID: rot.session.ID, UserID: rot.session.UserID}
		at := s.now()
		j.addReenabled(cleared, a.ref, at, actor)
		j.add(Event{
			Kind: EventSteppedUp, At: at, UserID: actor.UserID, Method: access.MethodPassword, SessionIDs: []string{rot.session.ID}, Actor: actor,
			BrowserID: rot.browser.id, NewBrowser: rot.browser.first,
		})
		return nil
	})
	if err != nil {
		a.res.Fail()
		return Issued{}, err
	}
	a.res.Succeed()
	return rot.issued(), nil
}

// passwordStepUpAdmitted is StepUpPassword's refusals before any limiter
// charge, in its godoc's order, the operation's Rules and p's liveSession.
func (s *Service) passwordStepUpAdmitted(ctx context.Context, c Client, p access.Principal) (opRules, liveSession, error) {
	r, err := s.beginOver(c.Secure && p.Secure)
	if err != nil {
		return opRules{}, liveSession{}, err
	}
	sess, err := requireSession(p)
	if err != nil {
		return opRules{}, liveSession{}, err
	}
	stepErr := s.view(ctx, func(tx Tx) error {
		u, err := ownUserIn(ctx, tx, p)
		if err != nil {
			return err
		}
		return s.passwordStepUp(ctx, tx, r, c, u)
	})
	if stepErr != nil {
		return opRules{}, liveSession{}, stepErr
	}
	return r, sess, nil
}

// passwordStepUp is the password's step-up admission of u from c under r,
// read through tx, which StepUpPassword and Methods.StepUp both ask: u local
// (ErrSSOOnly), a password that does not rest (ErrPasswordOwnerOnly), no second
// factor held (ErrSecondFactorHeld) and a password not locked for c's browser (ErrInvalidCredentials). It
// answers a refusal or a store error.
func (s *Service) passwordStepUp(ctx context.Context, tx Tx, r opRules, c Client, u *access.User) error {
	if err := requireLocal(ctx, tx, u, ErrSSOOnly); err != nil {
		return err
	}
	if r.passwordRests(u) {
		return refuse(ErrPasswordOwnerOnly)
	}
	if err := s.refuseHeld(ctx, tx, r, u); err != nil {
		return err
	}
	if u.PasswordHash.IsZero() {
		return refuse(ErrInvalidCredentials)
	}
	return s.refuseLocked(ctx, tx, c, u, access.MethodPassword, failreason.Wrap(ErrInvalidCredentials, failreason.MethodLocked))
}

// refuseLocked is refusal, refused, while u's m is locked for new browsers and
// c comes from one, read through tx.
func (s *Service) refuseLocked(ctx context.Context, tx Tx, c Client, u *access.User, m access.Method, refusal error) error {
	if _, known, err := s.knownIn(ctx, tx, c, u.ID); err != nil || known {
		return err
	}
	rec, found, err := tx.AuthFailure(ctx, FailureRef{Name: failureName(s.failureMAC(), u.ID, u.Username), Method: m})
	switch {
	case err != nil:
		return err
	case found && rec.Locked:
		return refuse(refusal)
	}
	return nil
}

// refuseHeld is a refused ErrSecondFactorHeld, read through tx, for a user
// holding a second factor: a password alone never steps them up.
func (s *Service) refuseHeld(ctx context.Context, tx Tx, r opRules, u *access.User) error {
	held, err := s.secondFactorHeld(ctx, tx, r, u)
	switch {
	case err != nil:
		return err
	case held:
		return refuse(ErrSecondFactorHeld)
	}
	return nil
}
