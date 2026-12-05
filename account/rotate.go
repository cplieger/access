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

// rotateAt is rotate with AuthTime at for a non-empty stepUp: when its
// proof verified the user.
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

// rotateSession gives sess, as tx read it, a new token. Rotation.Next is
// sess with only TokenHash changed, plus AuthMethod when method is
// non-empty and AuthTime when at is non-zero, so the session's ID, other
// times, caps and labels carry over and its absolute deadline never moves.
// expect is the RotateSession compare-and-swap; zero rotates by (UserID,
// ID) alone.
func rotateSession(ctx context.Context, tx Tx, sess *access.Session, expect access.Hash, method access.Method, at time.Time) (rotated, error) {
	token, hash := access.GenerateSessionToken()
	next := *sess
	next.TokenHash = hash
	if method != "" {
		next.AuthMethod = method
	}
	if !at.IsZero() {
		next.AuthTime = at
	}
	if err := tx.RotateSession(ctx, Rotation{ID: next.ID, UserID: next.UserID, ExpectHash: expect, Next: next}); err != nil {
		return rotated{}, err
	}
	return rotated{token: token, session: next}, nil
}
