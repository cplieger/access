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
//
// code is empty, or a code of the user's authenticator app for whoever has one, whose
// password alone steps nobody up (ErrSecondFactorHeld). It is looked at once the
// password is right, counted and matched as StepUpCode's, with its answers. The two
// together are what a sign-in asks, so the step-up is a full one.
func (s *Service) StepUpPassword(ctx context.Context, c Client, p access.Principal, password access.Secret, code string) (Issued, error) {
	withCode := code != ""
	r, sess, err := s.passwordStepUpAdmitted(ctx, c, p, withCode)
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
	var pr proven
	if withCode {
		if pr, err = s.verifyCode(ctx, c, a.user, code, fieldCode, ReasonCodeInvalid); err != nil {
			return Issued{}, s.passwordStood(ctx, byClient(As(p), c), p, a, err)
		}
	}
	defer pr.cancel()
	var rot rotated
	err = s.change(ctx, byClient(As(p), c), func(tx Tx, j *journal) error {
		var stepErr error
		rot, stepErr = s.stepUpPasswordIn(ctx, tx, j, r, c, p, a, &pr)
		return stepErr
	})
	pr.settle(err)
	if err != nil {
		a.res.Fail()
		return Issued{}, err
	}
	a.res.Succeed()
	return rot.issued(), nil
}

// stepUpPasswordIn is StepUpPassword's change: the password that a verified and pr's code
// committed, what refuses a step-up by them asked again, then the session's rotation.
func (s *Service) stepUpPasswordIn(ctx context.Context, tx Tx, j *journal, r opRules, c Client, p access.Principal, a *passwordAttempt, pr *proven) (rotated, error) {
	u, cleared, err := commitVerified(ctx, tx, a)
	if err != nil {
		return rotated{}, err
	}
	if modeErr := requireLocal(ctx, tx, u, ErrSSOOnly); modeErr != nil {
		return rotated{}, modeErr
	}
	if r.passwordRests(u) {
		return rotated{}, refuse(ErrPasswordOwnerOnly)
	}
	if factorErr := s.stepUpFactorIn(ctx, tx, j, r, p, u, pr); factorErr != nil {
		return rotated{}, factorErr
	}
	rot, err := s.rotateOn(ctx, tx, c, p, u, access.MethodPassword)
	if err != nil {
		return rotated{}, err
	}
	actor := EventActor{SessionID: rot.session.ID, UserID: rot.session.UserID}
	at := s.now()
	j.addReenabled(cleared, a.ref, at, actor)
	j.add(Event{
		Kind: EventSteppedUp, At: at, UserID: actor.UserID, Method: access.MethodPassword, SessionIDs: []string{rot.session.ID}, Actor: actor,
		BrowserID: rot.browser.id, NewBrowser: rot.browser.first,
	})
	return rot, nil
}

// stepUpFactorIn is the second factor of a password's step-up inside its change: pr's
// code committed, or with none a refusal for u who holds one.
func (s *Service) stepUpFactorIn(ctx context.Context, tx Tx, j *journal, r opRules, p access.Principal, u *access.User, pr *proven) error {
	if !pr.backs() {
		return s.refuseHeld(ctx, tx, r, u)
	}
	return pr.commit(ctx, s, tx, j, p, u)
}

// passwordStood is the answer refused of a check that a's password, which was right,
// went before: its failure record resets as a sign-in's does whose second step fails,
// and its reservation is given back, so it forgives no wrong code.
func (s *Service) passwordStood(ctx context.Context, o origin, p access.Principal, a *passwordAttempt, refused error) error {
	if err := s.resetVerified(ctx, o, p, a); err != nil {
		return err
	}
	a.res.Cancel()
	return refused
}

// passwordStepUpAdmitted is StepUpPassword's refusals before any limiter
// charge, in its godoc's order, the operation's Rules and p's liveSession.
func (s *Service) passwordStepUpAdmitted(ctx context.Context, c Client, p access.Principal, withCode bool) (opRules, liveSession, error) {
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
		return s.passwordStepUp(ctx, tx, r, c, u, withCode)
	})
	if stepErr != nil {
		return opRules{}, liveSession{}, stepErr
	}
	return r, sess, nil
}

// passwordStepUp is the password's step-up admission of u from c under r,
// read through tx, which StepUpPassword and Methods.StepUp both ask: u local
// (ErrSSOOnly), a password that does not rest (ErrPasswordOwnerOnly), no second
// factor held (ErrSecondFactorHeld) or, withCode, an authenticator app whose code steps up
// (totpStepUp), and a password not locked for c's browser (ErrInvalidCredentials). It
// answers a refusal or a store error.
func (s *Service) passwordStepUp(ctx context.Context, tx Tx, r opRules, c Client, u *access.User, withCode bool) error {
	if err := requireLocal(ctx, tx, u, ErrSSOOnly); err != nil {
		return err
	}
	if r.passwordRests(u) {
		return refuse(ErrPasswordOwnerOnly)
	}
	factor := func() error { return s.refuseHeld(ctx, tx, r, u) }
	if withCode {
		factor = func() error { return s.totpStepUp(ctx, tx, r, c, u) }
	}
	if err := factor(); err != nil {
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
