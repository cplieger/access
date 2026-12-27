package account

import (
	"context"
	"time"

	"github.com/cplieger/access"
)

// rotated is a session as one rotation wrote it, with its new token.
type rotated struct {
	token   access.Secret
	session access.Session
}

// rotate gives w's session a new token inside tx, compared and swapped
// against the hash the run resolved it by (rotateSession).
func (w *writeActor) rotate(ctx context.Context, tx Tx, method access.Method, at time.Time) (rotated, error) {
	return rotateSession(ctx, tx, w.session, w.session.TokenHash, method, at)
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
