package account

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/internal/sessioncookie"
)

// RenewSession gives p's session another cookie once its own, cookie, is an
// hour old (access.Principal.RenewAfter). It answers the zero Issued when none
// is due, and the browser keeps what it has. While nobody has used the new one,
// a request with the one before gets the same new one again after a minute: the
// answer that brought it was lost, or comes late.
//
// The cookie before works until the new one is used and a minute longer. After
// that a request with it, or with any earlier one, ends the session, for
// whoever holds the other copy as well, and both hear the reason old_cookie.
// The session goes on as it is: its ID, its TokenHash, its confirmations, its
// deadlines and its held requests. A p no longer live is ErrSessionGone, and a
// cookie of another session than p's ErrSessionRequired.
func (s *Service) RenewSession(ctx context.Context, p access.Principal, cookie access.Secret) (Issued, error) {
	if _, err := s.beginOver(p.Secure); err != nil {
		return Issued{}, err
	}
	if _, err := requireSession(p); err != nil {
		return Issued{}, err
	}
	if !access.SessionHash(cookie.Reveal()).Equal(p.SessionTokenHash()) {
		return Issued{}, ErrSessionRequired
	}
	token, had := sessioncookie.Split(cookie.Reveal())
	var out Issued
	err := s.update(ctx, func(tx Tx) error {
		out = Issued{}
		_, sess, err := s.ownSessionIn(ctx, tx, p)
		if err != nil {
			return err
		}
		next, addition, err := s.renewed(sess, renewalHash(had))
		if err != nil || addition == "" {
			return err
		}
		out = Issued{Token: access.NewSecret(sessioncookie.Join(token, addition)), Session: next}
		if next.RenewedAt.Equal(sess.RenewedAt) { // the one that was lost
			return nil
		}
		return tx.RotateSession(ctx, Rotation{ID: next.ID, UserID: next.UserID, ExpectHash: sess.TokenHash, Next: next})
	})
	if err != nil {
		return Issued{}, err
	}
	return out, nil
}

// renewed is sess with the cookie a request with the one hashed to renewal
// gets now and what that cookie has behind its token, "" for none.
func (s *Service) renewed(sess *access.Session, renewal access.Hash) (access.Session, string, error) {
	next, now, held := *sess, s.now(), additionsOf(sess)
	switch held.StateOf(renewal, now) {
	case sessioncookie.Current:
		if now.Before(sessioncookie.Due(sess.CreatedAt, sess.RenewedAt)) {
			return next, "", nil
		}
		next.PreviousRenewal = sess.Renewal
	case sessioncookie.Previous:
		if !held.Unused() || now.Sub(sess.RenewedAt) < sessioncookie.Pause {
			return next, "", nil
		}
		if again := s.addition(sess.TokenHash, sess.RenewedAt); renewalHash(again).Equal(sess.Renewal) {
			return next, again, nil
		}
	default:
		return next, "", refuse(ErrSessionGone)
	}
	addition := s.addition(sess.TokenHash, now)
	next.RenewedAt, next.PreviousUntil, next.Renewal = now, time.Time{}, renewalHash(addition)
	return next, addition, nil
}

// addition is what the cookie of the session under tokenHash has behind its
// token from the change at on: a MAC, so the same one can be given again and
// nobody without the key can make the next. Its first byte sets it apart from
// failureName's.
func (s *Service) addition(tokenHash access.Hash, at time.Time) string {
	mac := s.failureMAC()
	mac.Write(binary.BigEndian.AppendUint64([]byte{'c'}, uint64(at.UnixMilli()))) //nolint:gosec // G115: the time's bits, not its value
	mac.Write([]byte(tokenHash.Reveal()))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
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

// endOldCookie ends the session of cookie, one from before its last change, and
// reports whether it did: a session that is gone, or was confirmed meanwhile
// and has another token, is left alone.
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
