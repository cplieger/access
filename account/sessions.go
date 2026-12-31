package account

import (
	"cmp"
	"context"
	"slices"
	"strings"

	"github.com/cplieger/access"
)

// maxSessionLabelRunes bounds a session label.
const maxSessionLabelRunes = 64

// SessionLabel is the input of RenameSession.
type SessionLabel struct{ ID, Label string }

// Sessions returns p's own sessions that the session verifier still
// accepts under Authenticator.Timeouts, oldest first. p must be a full
// session (ErrSessionRequired).
func (s *Service) Sessions(ctx context.Context, p access.Principal) ([]access.Session, error) {
	if _, err := s.beginOver(p.Secure); err != nil {
		return nil, err
	}
	if _, err := requireSession(p); err != nil {
		return nil, err
	}
	all, err := read(ctx, s, func(tx Tx) ([]access.Session, error) { return tx.SessionsByUserID(ctx, p.User.ID) })
	if err != nil {
		return nil, err
	}
	live := s.live(all)
	slices.SortFunc(live, func(a, b access.Session) int {
		return cmp.Or(a.CreatedAt.Compare(b.CreatedAt), strings.Compare(a.ID, b.ID))
	})
	return live, nil
}

// live is all without the sessions the session verifier no longer accepts.
func (s *Service) live(all []access.Session) []access.Session {
	timeouts, now := s.authn.Timeouts(), s.now()
	return slices.DeleteFunc(all, func(sess access.Session) bool {
		return access.ValidateSession(&sess, timeouts, now) != nil
	})
}

// RenameSession labels one of p's own sessions with the
// [access.NormalizeDisplayName] form of in.Label, at most 64 code points
// (*TextError); a label that maps to empty clears it. A session of another
// user, or none, is ErrNotFound, and a p no longer live ErrSessionGone.
func (s *Service) RenameSession(ctx context.Context, p access.Principal, in SessionLabel) error {
	if _, err := s.beginOver(p.Secure); err != nil {
		return err
	}
	if _, err := requireSession(p); err != nil {
		return err
	}
	label, err := checkName(TextFieldLabel, in.Label, maxSessionLabelRunes)
	if err != nil {
		return err
	}
	return s.change(ctx, by(As(p)), func(tx Tx, _ *journal) error {
		return refusedBy(tx.UpdateSessionLabel(ctx, access.SessionRef{ID: in.ID, UserID: p.User.ID}, label), ErrNotFound)
	})
}

// RevokeSession ends one of p's own sessions, the current one included,
// with its EventSessionRevoked. A session of another
// user, or none, is ErrNotFound, and a p no longer live ErrSessionGone.
func (s *Service) RevokeSession(ctx context.Context, p access.Principal, id string) error {
	if _, err := s.beginOver(p.Secure); err != nil {
		return err
	}
	if _, err := requireSession(p); err != nil {
		return err
	}
	userID := p.User.ID
	return s.change(ctx, by(As(p)), func(tx Tx, j *journal) error {
		if err := tx.DeleteSession(ctx, access.SessionRef{ID: id, UserID: userID}); err != nil {
			return refusedBy(err, ErrNotFound)
		}
		j.add(Event{Kind: EventSessionRevoked, At: s.now(), UserID: userID, SessionIDs: []string{id}, Actor: eventActor(As(p))})
		if id == p.SessionID { // as a sign-out: whoever leaves takes nothing back
			return nil
		}
		return endOwnGrantsIn(ctx, tx, userID)
	})
}

// endOwnGrantsIn is endGrantsIn for the user as tx reads it: whoever ended a
// session of theirs may have ended somebody else's.
func endOwnGrantsIn(ctx context.Context, tx Tx, userID int64) error {
	u, found, err := tx.UserByID(ctx, userID)
	if err != nil || !found {
		return err
	}
	return endGrantsIn(ctx, tx, u)
}

// RevokeOtherSessions ends every session of p's user but p's own. p must be
// a full session within Rules().RecentAuth. Its EventUserSessionsRevoked
// names the ended IDs, when there were any. A p no longer live is
// ErrSessionGone.
func (s *Service) RevokeOtherSessions(ctx context.Context, p access.Principal) error {
	return s.endOthers(ctx, p, false)
}

// endOthers is RevokeOtherSessions, and ForgetOtherBrowsers with forget.
func (s *Service) endOthers(ctx context.Context, p access.Principal, forget bool) error {
	r, err := s.beginOver(p.Secure)
	if err != nil {
		return err
	}
	if _, sessErr := requireSession(p); sessErr != nil {
		return sessErr
	}
	if authErr := s.recentAuth(r, p); authErr != nil {
		return authErr
	}
	err = s.change(ctx, by(As(p)).within(s.recentAuth, r), func(tx Tx, j *journal) error {
		if inErr := s.endOtherSessionsIn(ctx, tx, j, p); inErr != nil {
			return inErr
		}
		if forget {
			if inErr := s.forgetOthersIn(ctx, tx, j, p); inErr != nil {
				return inErr
			}
		}
		return endOwnGrantsIn(ctx, tx, p.User.ID)
	})
	if err == nil { // whoever waits at the second step elsewhere is one of the others
		s.pending.dropUser(p.User.ID)
	}
	return err
}

// endOtherSessionsIn deletes every session of p's user but p's own inside
// tx, journalling the ended IDs.
func (s *Service) endOtherSessionsIn(ctx context.Context, tx Tx, j *journal, p access.Principal) error {
	revoked, err := tx.DeleteUserSessions(ctx, p.User.ID, p.SessionID)
	if err != nil {
		return err
	}
	s.addRevoked(j, p.User.ID, revoked, eventActor(As(p)))
	return nil
}

// endOthersIn is a factor removal's end of the user's other sessions: it
// also raises u's RecoveryGeneration, so the browsers behind them are new
// ones for binding a first second factor (enrols).
func (s *Service) endOthersIn(ctx context.Context, tx Tx, j *journal, p access.Principal, u *access.User) error {
	endRecoveries(u)
	u.UpdatedAt = s.now()
	if err := tx.UpdateUser(ctx, u); err != nil {
		return err
	}
	return s.endOtherSessionsIn(ctx, tx, j, p)
}

// Logout ends the session whose token hashes to tokenHash. It is
// idempotent: no such session is nil, and only a session it ended has an
// EventSessionRevoked, carrying that session's display data.
func (s *Service) Logout(ctx context.Context, tokenHash access.Hash) error {
	if _, err := s.begin(); err != nil {
		return err
	}
	if tokenHash.IsZero() {
		return nil
	}
	var user int64
	err := s.changeFrom(ctx, source{}, func(tx Tx, j *journal) error {
		user = 0
		sess, found, err := sessionByHash(ctx, tx, tokenHash)
		if err != nil || !found {
			return err
		}
		j.actorSession(sess)
		user = sess.UserID
		if err := tx.DeleteSession(ctx, access.SessionRef{ID: sess.ID, UserID: sess.UserID}); err != nil {
			return err
		}
		j.add(Event{
			Kind: EventSessionRevoked, At: s.now(), UserID: sess.UserID, SessionIDs: []string{sess.ID},
			Actor: EventActor{SessionID: sess.ID, UserID: sess.UserID},
		})
		return nil
	})
	if user != 0 {
		s.shown.forget(enrollee{user: user})
	}
	return err
}

// addRevoked adds a credential change's or a revocation's ended sessions,
// when there were any.
func (s *Service) addRevoked(j *journal, userID int64, ids []string, actor EventActor) {
	if len(ids) > 0 {
		j.add(Event{Kind: EventUserSessionsRevoked, At: s.now(), UserID: userID, SessionIDs: ids, Actor: actor})
	}
}
