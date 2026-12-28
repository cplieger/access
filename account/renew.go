package account

import (
	"context"
	"time"

	"github.com/cplieger/access"
)

// renewPause is how long after a change of the cookie another request for one
// is answered with nothing: a second tab asked at the same time, and its
// browser has the new cookie already.
const renewPause = time.Minute

// RenewSession gives p's session another cookie once the one it has is an hour
// old (access.Principal.RenewAfter), or when the answer that brought the last
// one was lost: p came with the cookie before it a minute after the change,
// and nobody used the new one. Any other call answers the zero Issued, and the
// browser keeps what it has.
//
// The cookie before works until the new one is used and a minute longer. After
// that a request with it ends the session, for whoever holds the other copy as
// well, and its answer has the reason old_cookie. The session itself goes on
// as it is: its number, its confirmations, its deadlines and its held
// requests. A p no longer live is ErrSessionGone.
func (s *Service) RenewSession(ctx context.Context, p access.Principal) (Issued, error) {
	if _, err := s.beginOver(p.Secure); err != nil {
		return Issued{}, err
	}
	if _, err := requireSession(p); err != nil {
		return Issued{}, err
	}
	var out Issued
	err := s.update(ctx, func(tx Tx) error {
		out = Issued{}
		_, sess, err := s.ownSessionIn(ctx, tx, p)
		if err != nil || !renewalDue(sess, p, s.now()) {
			return err
		}
		token, hash := access.GenerateSessionToken()
		next := *sess
		if !lostRenewal(sess) { // else the browser still holds the one before
			next.PreviousHash = sess.TokenHash
		}
		next.TokenHash, next.PreviousUntil, next.RenewedAt, next.RenewedFrom = hash, time.Time{}, s.now(), sess.Proof()
		out = Issued{Token: token, Session: next}
		return tx.RotateSession(ctx, Rotation{ID: next.ID, UserID: next.UserID, ExpectHash: sess.TokenHash, Next: next})
	})
	if err != nil {
		return Issued{}, err
	}
	return out, nil
}

// lostRenewal reports whether nobody used the cookie sess changed to.
func lostRenewal(sess *access.Session) bool {
	return !sess.PreviousHash.IsZero() && sess.PreviousUntil.IsZero()
}

// renewalDue reports whether p's request gives sess another cookie at now.
func renewalDue(sess *access.Session, p access.Principal, now time.Time) bool {
	if lostRenewal(sess) {
		return p.OverPrevious() && now.Sub(sess.RenewedAt) >= renewPause
	}
	return !now.Before(sess.RenewAfter())
}

// endOldCookie ends the session a replaced cookie came back for.
func (s *Service) endOldCookie(ctx context.Context, id string, userID int64) error {
	return s.changeFrom(ctx, source{}, func(tx Tx, j *journal) error {
		if err := tx.DeleteSession(ctx, access.SessionRef{ID: id, UserID: userID}); err != nil {
			return refusedBy(err, ErrNotFound)
		}
		j.addDetail(Event{Kind: EventSessionRevoked, At: s.now(), UserID: userID, SessionIDs: []string{id}}, LogDetailOldCookie)
		return nil
	})
}
