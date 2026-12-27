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
func (s *Service) Sessions(ctx context.Context, p access.Principal) ([]access.Session, error) { //nolint:gocritic // hugeParam: callers pass the Principal Authenticate returned
	if _, err := s.beginOver(p.Secure); err != nil {
		return nil, err
	}
	if err := requireSession(p); err != nil {
		return nil, err
	}
	all, err := read(ctx, s, func(tx Tx) ([]access.Session, error) { return tx.SessionsByUserID(ctx, p.User.ID) })
	if err != nil {
		return nil, err
	}
	timeouts, now := s.authn.Timeouts(), s.now()
	live := slices.DeleteFunc(all, func(sess access.Session) bool {
		return access.ValidateSession(&sess, timeouts, now) != nil
	})
	slices.SortFunc(live, func(a, b access.Session) int {
		return cmp.Or(a.CreatedAt.Compare(b.CreatedAt), strings.Compare(a.ID, b.ID))
	})
	return live, nil
}

// RenameSession labels one of p's own sessions with the
// [access.NormalizeDisplayName] form of in.Label, at most 64 code points
// (*TextError); a label that maps to empty clears it. A session of another
// user, or none, is ErrNotFound.
func (s *Service) RenameSession(ctx context.Context, p access.Principal, in SessionLabel) error { //nolint:gocritic // hugeParam: callers pass the Principal Authenticate returned
	if _, err := s.beginOver(p.Secure); err != nil {
		return err
	}
	if err := requireSession(p); err != nil {
		return err
	}
	label, err := checkName(TextFieldLabel, in.Label, maxSessionLabelRunes)
	if err != nil {
		return err
	}
	return s.update(ctx, func(tx Tx) error {
		return refusedBy(tx.UpdateSessionLabel(ctx, access.SessionRef{ID: in.ID, UserID: p.User.ID}, label), ErrNotFound)
	})
}

// RevokeSession ends one of p's own sessions, the current one included,
// with its EventSessionRevoked. A session of another
// user, or none, is ErrNotFound.
func (s *Service) RevokeSession(ctx context.Context, p access.Principal, id string) error { //nolint:gocritic // hugeParam: callers pass the Principal Authenticate returned
	if _, err := s.beginOver(p.Secure); err != nil {
		return err
	}
	if err := requireSession(p); err != nil {
		return err
	}
	userID := p.User.ID
	return s.change(ctx, by(As(p)), func(tx Tx, j *journal) error {
		if err := tx.DeleteSession(ctx, access.SessionRef{ID: id, UserID: userID}); err != nil {
			return refusedBy(err, ErrNotFound)
		}
		j.add(Event{Kind: EventSessionRevoked, At: s.now(), UserID: userID, SessionIDs: []string{id}, Actor: eventActor(As(p))})
		return nil
	})
}

// RevokeOtherSessions ends every session of p's user but p's own. p must be
// a full session within Rules().RecentAuth. Its account-wide
// EventUserSessionsRevoked keeps p's session and is written even when no
// other session was live.
func (s *Service) RevokeOtherSessions(ctx context.Context, p access.Principal) error { //nolint:gocritic // hugeParam: callers pass the Principal Authenticate returned
	r, err := s.beginOver(p.Secure)
	if err != nil {
		return err
	}
	if sessErr := requireSession(p); sessErr != nil {
		return sessErr
	}
	if authErr := s.recentAuth(r, p); authErr != nil {
		return authErr
	}
	userID := p.User.ID
	return s.change(ctx, by(As(p)), func(tx Tx, j *journal) error {
		_, err := s.endSessionsIn(ctx, tx, j, userID, p.SessionID, eventActor(As(p)))
		return err
	})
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
	return s.change(ctx, origin{}, func(tx Tx, j *journal) error {
		sess, found, err := sessionByHash(ctx, tx, tokenHash)
		if err != nil || !found {
			return err
		}
		j.actorSession(sess)
		if err := tx.DeleteSession(ctx, access.SessionRef{ID: sess.ID, UserID: sess.UserID}); err != nil {
			return err
		}
		j.add(Event{
			Kind: EventSessionRevoked, At: s.now(), UserID: sess.UserID, SessionIDs: []string{sess.ID},
			Actor: EventActor{SessionID: sess.ID, UserID: sess.UserID},
		})
		return nil
	})
}

// endSessionsIn ends every session of userID but kept inside tx and adds
// the account-wide end, answering the ended IDs, sorted.
func (s *Service) endSessionsIn(ctx context.Context, tx Tx, j *journal, userID int64, kept string, actor EventActor) ([]string, error) {
	ended, err := tx.DeleteUserSessions(ctx, userID, kept)
	if err != nil {
		return nil, err
	}
	slices.Sort(ended)
	s.addAccountEnd(j, userID, ended, kept, actor)
	return ended, nil
}

// addAccountEnd adds the one EventUserSessionsRevoked of an operation that
// ended every session of userID but kept, written even when ended is
// empty, so a reader learns of the end from the entry alone.
func (s *Service) addAccountEnd(j *journal, userID int64, ended []string, kept string, actor EventActor) {
	j.add(Event{Kind: EventUserSessionsRevoked, At: s.now(), UserID: userID, SessionIDs: ended, AccountWide: true, KeptSessionID: kept, Actor: actor})
}

// addPartialEnd adds a partial end of userID's sessions, when it ended any.
func (s *Service) addPartialEnd(j *journal, userID int64, ids []string, actor EventActor) {
	if len(ids) > 0 {
		j.add(Event{Kind: EventUserSessionsRevoked, At: s.now(), UserID: userID, SessionIDs: ids, Actor: actor})
	}
}
