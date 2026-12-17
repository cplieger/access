package account

import (
	"context"

	"github.com/cplieger/access"
	"github.com/cplieger/access/internal/failreason"
	"github.com/cplieger/access/ratelimit"
)

// StepUpPassword re-proves p's user with password and rotates p's session to
// AuthTime now and AuthMethod MethodPassword, with the device cookie in Issued.
// Before the limiter: a plain c or p is access.ErrHTTPSRequired, any but a full
// session ErrSessionRequired, then passwordStepUp's refusals. The attempt is
// limited on the account and device and counted like PasswordLogin's without
// an allowance slot. A wrong or locked password is ErrInvalidCredentials, a
// session rotated or ended meanwhile ErrSessionGone.
func (s *Service) StepUpPassword(ctx context.Context, c Client, p access.Principal, password access.Secret) (Issued, error) { //nolint:gocritic // hugeParam: the request's Client and Principal, read once
	r, sess, err := s.passwordStepUpAdmitted(ctx, c, p)
	if err != nil {
		return Issued{}, err
	}
	canonical := p.User.Username
	res, err := s.limiter.Attempt(ratelimit.Attempt{OmitIP: true, Account: ratelimit.UserKey(p.User.ID), Device: c.Device})
	if err != nil {
		return Issued{}, err
	}
	defer res.Cancel() // a panic past the proof; every return settles res first
	a := s.newAttempt(res, p.User.ID, canonical)
	a.by = sess
	if verifyErr := s.verifyCounted(ctx, a, canonical, password, false); verifyErr != nil {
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
		if heldErr := s.refuseHeld(ctx, tx, r, u); heldErr != nil {
			return heldErr
		}
		var rotErr error
		if rot, rotErr = s.rotate(ctx, tx, p, u.ID, access.MethodPassword); rotErr != nil {
			return rotErr
		}
		actor := EventActor{SessionID: rot.session.ID, UserID: rot.session.UserID}
		at := s.now()
		j.addReenabled(cleared, a.ref, at, actor)
		j.add(Event{Kind: EventSteppedUp, At: at, UserID: actor.UserID, Method: access.MethodPassword, SessionIDs: []string{rot.session.ID}, Actor: actor})
		return nil
	})
	if err != nil {
		a.res.Fail()
		return Issued{}, err
	}
	a.res.Succeed()
	device := s.deviceCookie(p.User.ID, c)
	return Issued{Token: rot.token, DeviceCookie: device, Session: rot.session}, nil
}

// passwordStepUpAdmitted is StepUpPassword's refusals before any limiter
// charge, in its godoc's order, the operation's Rules and p's liveSession.
func (s *Service) passwordStepUpAdmitted(ctx context.Context, c Client, p access.Principal) (opRules, liveSession, error) { //nolint:gocritic // hugeParam: the request's Client and Principal, read once
	r, err := s.beginOver(c.Secure && p.Secure)
	if err != nil {
		return opRules{}, liveSession{}, err
	}
	sess, err := requireSession(p)
	if err != nil {
		return opRules{}, liveSession{}, err
	}
	u, err := s.ownUser(ctx, p)
	if err != nil {
		return opRules{}, liveSession{}, err
	}
	if stepErr := answer(s.passwordStepUp(ctx, s.store, r, c, u)); stepErr != nil {
		return opRules{}, liveSession{}, stepErr
	}
	return r, sess, nil
}

// passwordStepUp is the password's step-up admission of u from c under r,
// read through tx, which StepUpPassword and Methods.StepUp both ask: password
// sign-in on (ErrPasswordLoginDisabled), u local (ErrSSOOnly), holding no
// second factor (ErrSecondFactorHeld) and a password whose record is unlocked
// in c's trust context (ErrInvalidCredentials). It answers a refusal or a
// store error.
func (s *Service) passwordStepUp(ctx context.Context, tx Tx, r opRules, c Client, u *access.User) error { //nolint:gocritic // hugeParam: the operation's one Rules value and the request's Client
	if r.DisablePasswordLogin {
		return refuse(ErrPasswordLoginDisabled)
	}
	if err := requireLocal(ctx, tx, u, ErrSSOOnly); err != nil {
		return err
	}
	if err := s.refuseHeld(ctx, tx, r, u); err != nil {
		return err
	}
	if u.PasswordHash.IsZero() {
		return refuse(ErrInvalidCredentials)
	}
	return s.refuseLocked(ctx, tx, c, u, access.MethodPassword, failreason.Wrap(ErrInvalidCredentials, failreason.MethodLocked))
}

// refuseLocked is refusal, refused, while u's record of m is locked in the
// trust context the next counted attempt from c gets (Limiter.Trusted on
// c's device cookie), read through tx.
func (s *Service) refuseLocked(ctx context.Context, tx Tx, c Client, u *access.User, m access.Method, refusal error) error { //nolint:gocritic // hugeParam: the request's Client
	trusted := s.limiter.Trusted(ratelimit.UserKey(u.ID), c.Device)
	rec, found, err := tx.AuthFailure(ctx, FailureRef{Name: failureName(s.failureMAC(), u.ID, u.Username), Method: m, Trusted: trusted})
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
func (s *Service) refuseHeld(ctx context.Context, tx Tx, r opRules, u *access.User) error { //nolint:gocritic // hugeParam: the operation's one Rules value
	held, err := s.secondFactorHeld(ctx, tx, r, u)
	switch {
	case err != nil:
		return err
	case held:
		return refuse(ErrSecondFactorHeld)
	}
	return nil
}
