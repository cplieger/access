package account

import (
	"context"
	"crypto/rand"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/internal/sessioncookie"
	"github.com/cplieger/go/core/masked"
)

// Renewal is what [Service.RenewSession] answers.
type Renewal struct {
	// Issued is the session with its new cookie, zero when none was due.
	Issued Issued
	// Next is how long until another question can bring one.
	Next time.Duration
}

// RenewSession gives p's session another cookie once its own, cookie, is an
// hour old. While nobody has used the new one, a request with the one before
// gets yet another a minute later: the answer that brought the first was lost,
// or somebody else has it.
//
// The cookie before works until the new one is used and a minute longer. After
// that a request with it, or with any earlier one or one that was never used,
// ends the session, for whoever holds the other copy as well, and both hear the
// reason old_cookie. A held request ends with the cookie it came with. The
// session goes on as it is: its ID, its TokenHash, its confirmations and its
// deadlines. A p no longer live is ErrSessionGone, and a cookie of another
// session than p's ErrSessionRequired.
func (s *Service) RenewSession(ctx context.Context, p access.Principal, cookie masked.Secret) (Renewal, error) {
	if _, err := s.beginOver(p.Secure); err != nil {
		return Renewal{}, err
	}
	if _, err := requireSession(p); err != nil {
		return Renewal{}, err
	}
	if !access.SessionHash(cookie.Reveal()).Equal(p.SessionTokenHash()) {
		return Renewal{}, ErrSessionRequired
	}
	token, addition := sessioncookie.Split(cookie.Reveal())
	var out Renewal
	err := s.update(ctx, func(tx Tx) error {
		out = Renewal{}
		_, sess, err := s.ownSessionIn(ctx, tx, p)
		if err != nil {
			return err
		}
		now, held := s.now(), additionsOf(sess)
		state := held.StateOf(renewalHash(addition), now)
		if state == sessioncookie.Old {
			return refuse(ErrSessionGone)
		}
		due, wait := held.Next(state, sess.CreatedAt, now)
		if !due {
			out.Next = wait
			return nil
		}
		next, fresh := *sess, rand.Text()
		next.Renewal = renewalHash(fresh)
		if state == sessioncookie.Current { // else one more in place of the unused one: its time stays
			next.RenewedAt, next.PreviousUntil, next.PreviousRenewal = now, time.Time{}, sess.Renewal
		}
		out = Renewal{Issued: Issued{Token: masked.NewSecret(sessioncookie.Join(token, fresh)), Session: next}, Next: sessioncookie.RenewAge}
		return tx.RotateSession(ctx, Rotation{ID: next.ID, UserID: next.UserID, ExpectHash: sess.TokenHash, Next: next})
	})
	if err != nil {
		return Renewal{}, err
	}
	return out, nil
}

func renewalHash(addition string) access.Hash {
	if addition == "" {
		return access.Hash{}
	}
	return access.NewHash(access.HexSHA256(addition))
}

func additionsOf(sess *access.Session) sessioncookie.Additions[access.Hash] {
	return sessioncookie.Additions[access.Hash]{
		Renewed: sess.RenewedAt, PreviousUntil: sess.PreviousUntil, Current: sess.Renewal, Previous: sess.PreviousRenewal,
	}
}

// endOldCookie ends the session of cookie, one that works no more, and reports
// whether it did: a session that is gone, or was confirmed meanwhile and has
// another token, is left alone.
func (s *Service) endOldCookie(ctx context.Context, cookie string) (bool, error) {
	_, addition := sessioncookie.Split(cookie)
	var ended bool
	err := s.changeFrom(ctx, source{}, func(tx Tx, j *journal) error {
		ended = false
		sess, found, err := sessionByHash(ctx, tx, access.SessionHash(cookie))
		if err != nil || !found || additionsOf(sess).StateOf(renewalHash(addition), s.now()) != sessioncookie.Old {
			return err
		}
		if err := tx.DeleteSession(ctx, access.SessionRef{ID: sess.ID, UserID: sess.UserID}); err != nil {
			return err
		}
		ended = true
		j.addDetail(Event{Kind: EventSessionRevoked, At: s.now(), UserID: sess.UserID, SessionIDs: []string{sess.ID}}, LogDetailOldCookie)
		return nil
	})
	return ended && err == nil, err
}
