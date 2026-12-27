package account

import (
	"context"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/go/masked"
)

// rotated is a session as one rotation wrote it, with its new token.
type rotated struct {
	token   masked.Secret
	session access.Session
}

// rotate gives p's session a new token inside tx, with p's token hash as
// the compare-and-swap, so a session rotated or ended since p was verified,
// or one of another user than userID, is ErrSessionGone.
func (s *Service) rotate(ctx context.Context, tx Tx, p access.Principal, userID int64, stepUp access.Method) (rotated, error) { //nolint:gocritic // hugeParam: callers pass the Principal Authenticate returned
	var at time.Time
	if stepUp != "" {
		at = s.now()
	}
	return rotateAt(ctx, tx, p, userID, stepUp, at)
}

// rotateAt is rotate with the proof time at for a non-empty stepUp: when
// its proof verified the user.
func rotateAt(ctx context.Context, tx Tx, p access.Principal, userID int64, stepUp access.Method, at time.Time) (rotated, error) { //nolint:gocritic // hugeParam: callers pass the Principal Authenticate returned
	sess, err := principalSession(ctx, tx, p, userID)
	if err != nil {
		return rotated{}, err
	}
	return rotateSession(ctx, tx, sess, p.SessionTokenHash(), stepUp, at)
}

// principalSession reads p's session inside tx; one rotated or ended since
// p was verified, or of another user than userID, is a refused
// ErrSessionGone.
func principalSession(ctx context.Context, tx Tx, p access.Principal, userID int64) (*access.Session, error) { //nolint:gocritic // hugeParam: callers pass the Principal Authenticate returned
	sess, found, err := sessionByHash(ctx, tx, p.SessionTokenHash())
	switch {
	case err != nil:
		return nil, err
	case !found || sess.ID != p.SessionID || sess.UserID != userID:
		return nil, refuse(ErrSessionGone)
	}
	return sess, nil
}

// ownSessionIn is p's own enabled user and its live session, as tx reads
// them, for a write p's session authorises. A disabled user, or a session
// rotated, ended or expired since p was verified, is ErrSessionGone.
func (s *Service) ownSessionIn(ctx context.Context, tx Tx, p access.Principal) (*access.User, *access.Session, error) { //nolint:gocritic // hugeParam: callers pass the Principal Authenticate returned
	u, err := ownUserIn(ctx, tx, p)
	switch {
	case err != nil:
		return nil, nil, err
	case !u.Enabled:
		return nil, nil, refuse(ErrSessionGone)
	}
	sess, err := principalSession(ctx, tx, p, u.ID)
	switch {
	case err != nil:
		return nil, nil, err
	case access.ValidateSession(sess, s.authn.Timeouts(), s.now()) != nil:
		return nil, nil, refuse(ErrSessionGone)
	}
	return u, sess, nil
}

// sessionRecent is access.RequireRecentAuth's window on sess as tx read
// it: its AuthTime or StepUpTime within maxAge of now and not after it.
func sessionRecent(sess *access.Session, maxAge time.Duration, now time.Time) bool {
	in := func(at time.Time) bool { return !at.Before(now.Add(-maxAge)) && !at.After(now) }
	return in(sess.AuthTime) || in(sess.StepUpTime)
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
