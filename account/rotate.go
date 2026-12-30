package account

import (
	"context"
	"time"

	"github.com/cplieger/access"
)

// rotated is a session as one rotation wrote it, with its new token.
type rotated struct {
	token   access.Secret
	browser access.Secret // of its cookie; zero where the change made no browser known
	session access.Session
}

func (r *rotated) issued() Issued {
	return Issued{Token: r.token, DeviceCookie: r.browser, Session: r.session}
}

// rotate gives p's session a new token inside tx, with p's token hash as
// the compare-and-swap, so a session rotated, ended or expired since p was
// verified, or one of another user than userID, is ErrSessionGone.
func (s *Service) rotate(ctx context.Context, tx Tx, p access.Principal, userID int64, stepUp access.Method) (rotated, error) {
	var at time.Time
	if stepUp != "" {
		at = s.now()
	}
	return s.rotateAt(ctx, tx, p, userID, stepUp, at)
}

// rotateAt is rotate with the proof time at for a non-empty stepUp: when
// its proof verified the user.
func (s *Service) rotateAt(ctx context.Context, tx Tx, p access.Principal, userID int64, stepUp access.Method, at time.Time) (rotated, error) {
	sess, err := s.principalSession(ctx, tx, p, userID)
	if err != nil {
		return rotated{}, err
	}
	return rotateSession(ctx, tx, sess, p.SessionTokenHash(), stepUp, at)
}

// rotateOn is rotate for a change that proved who sits at c's browser: the
// browser becomes one u's account knows (rememberIn), and the session's.
func (s *Service) rotateOn(ctx context.Context, tx Tx, c Client, p access.Principal, u *access.User, stepUp access.Method) (rotated, error) {
	var at time.Time
	if stepUp != "" {
		at = s.now()
	}
	return s.rotateOnAt(ctx, tx, c, p, u, stepUp, at)
}

// rotateOnAt is rotateOn with the proof time at, as rotateAt is to rotate.
func (s *Service) rotateOnAt(ctx context.Context, tx Tx, c Client, p access.Principal, u *access.User, stepUp access.Method, at time.Time) (rotated, error) {
	sess, err := s.principalSession(ctx, tx, p, u.ID)
	if err != nil {
		return rotated{}, err
	}
	return s.rotateKnown(ctx, tx, c, u, sess, p.SessionTokenHash(), stepUp, at)
}

// rotateKnown is rotateSession for sess of u, on c's browser as rotateOn says.
func (s *Service) rotateKnown(ctx context.Context, tx Tx, c Client, u *access.User, sess *access.Session, expect access.Hash, stepUp access.Method, at time.Time) (rotated, error) {
	browser, err := s.rememberIn(ctx, tx, c, u)
	if err != nil {
		return rotated{}, err
	}
	sess.BrowserID = browser.id
	rot, err := rotateSession(ctx, tx, sess, expect, stepUp, at)
	rot.browser = browser.token
	return rot, err
}

// principalSession reads p's session inside tx; one rotated, ended or
// expired since p was verified, or of another user than userID, is a refused
// ErrSessionGone. A store may keep an expired session until its sweep.
func (s *Service) principalSession(ctx context.Context, tx Tx, p access.Principal, userID int64) (*access.Session, error) {
	sess, found, err := sessionByHash(ctx, tx, p.SessionTokenHash())
	switch {
	case err != nil:
		return nil, err
	case !found || sess.ID != p.SessionID || sess.UserID != userID || access.ValidateSession(sess, s.authn.Timeouts(), s.now()) != nil:
		return nil, refuse(ErrSessionGone)
	}
	return sess, nil
}

// ownSessionIn is p's own enabled user and its live session, as tx reads
// them, for a write p's session authorises. A disabled user, or a session
// rotated, ended or expired since p was verified, is ErrSessionGone.
func (s *Service) ownSessionIn(ctx context.Context, tx Tx, p access.Principal) (*access.User, *access.Session, error) {
	u, err := ownUserIn(ctx, tx, p)
	switch {
	case err != nil:
		return nil, nil, err
	case !u.Enabled:
		return nil, nil, refuse(ErrSessionGone)
	}
	sess, err := s.principalSession(ctx, tx, p, u.ID)
	if err != nil {
		return nil, nil, err
	}
	return u, sess, nil
}

// liveActorIn is a as tx reads it, for a write a's stored authority decides:
// a session principal with its user as stored, or ErrSessionGone
// (ownSessionIn). Any other actor passes as it is.
func (s *Service) liveActorIn(ctx context.Context, tx Tx, a Actor) (Actor, error) {
	p, ok := a.Principal()
	if !ok || !p.IsSession() {
		return a, nil
	}
	u, _, err := s.ownSessionIn(ctx, tx, p)
	if err != nil {
		return Actor{}, err
	}
	p.User = s.counted(u)
	return As(p), nil
}

// recentActorIn is liveActorIn for a write that asks for a recent sign-in,
// which recent (recentAuth or recentFullAuth) decides again: the one it
// passed before its Update can run out while it waits for the store.
func (s *Service) recentActorIn(ctx context.Context, tx Tx, r opRules, a Actor, recent func(opRules, access.Principal) error) (Actor, error) {
	a, err := s.liveActorIn(ctx, tx, a)
	if err != nil {
		return Actor{}, err
	}
	if p, ok := a.Principal(); ok {
		if authErr := recent(r, p); authErr != nil {
			return Actor{}, refuse(authErr)
		}
	}
	return a, nil
}

// sessionRecent is access.RequireRecentAuth's window on sess as tx read
// it: its AuthTime or StepUpTime within maxAge of now and not after it.
func sessionRecent(sess *access.Session, maxAge time.Duration, now time.Time) bool {
	in := func(at time.Time) bool { return !at.Before(now.Add(-maxAge)) && !at.After(now) }
	return in(sess.AuthTime) || in(sess.StepUpTime)
}

// caps are the limits Rules.SessionCaps gives a session, zero for none.
type caps struct{ idle, absolute time.Duration }

// sessionCaps asks r's SessionCaps for a session of c by method, outside any
// transaction.
func sessionCaps(ctx context.Context, r *opRules, c Client, method access.Method) (out caps) {
	if r.SessionCaps != nil {
		out.idle, out.absolute = r.SessionCaps(ctx, c, method)
	}
	return out
}

// onto is sess, about to go on under another method, with that method's caps:
// they count from at, its proof, as they do for a session made by it, and
// raise none sess has. An end the proof is already past is one that is over.
func (c caps) onto(sess *access.Session, at time.Time) *access.Session {
	next := *sess
	if c.idle > 0 {
		next.IdleCap = lowered(sess.IdleCap, c.idle)
	}
	if c.absolute > 0 {
		next.AbsoluteCap = lowered(sess.AbsoluteCap, max(at.Sub(sess.CreatedAt)+c.absolute, 1))
	}
	return &next
}

// rotateSession gives sess, as tx read it, a new token. Rotation.Next is
// sess with only TokenHash changed, plus AuthMethod when method is
// non-empty and, when at is non-zero, StepUpTime and, but for MethodTOTP,
// AuthTime, so the session's ID, other times, caps and labels carry over
// and its absolute deadline never moves. expect is the RotateSession
// compare-and-swap; zero rotates by (UserID, ID) alone.
func rotateSession(ctx context.Context, tx Tx, sess *access.Session, expect access.Hash, method access.Method, at time.Time) (rotated, error) {
	token, hash := access.GenerateSessionToken()
	next := *sess
	next.TokenHash = hash
	next.RenewedAt, next.PreviousUntil, next.Renewal, next.PreviousRenewal = time.Time{}, time.Time{}, access.Hash{}, access.Hash{}
	if method != "" {
		next.AuthMethod = method
	}
	if !at.IsZero() {
		next.StepUpTime = at
		// A code alone is no full sign-in: NIST SP 800-63B-4 sec. 2.2.3 lets
		// one factor reauthenticate at AAL2 only as a password or biometric.
		if method != access.MethodTOTP {
			next.AuthTime = at
		}
	}
	if err := tx.RotateSession(ctx, Rotation{ID: next.ID, UserID: next.UserID, ExpectHash: expect, Next: next}); err != nil {
		return rotated{}, err
	}
	return rotated{token: token, session: next}, nil
}
