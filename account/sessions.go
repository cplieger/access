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
	if _, err := requireSession(p); err != nil {
		return nil, err
	}
	all, err := s.store.SessionsByUserID(ctx, p.User.ID)
	if err != nil {
		return nil, storeErr(err)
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
// (*TextError); a label that maps to empty clears it. It writes only on p's
// live session (ErrSessionGone). A session of another user, or none, is
// ErrNotFound.
func (s *Service) RenameSession(ctx context.Context, p access.Principal, in SessionLabel) error { //nolint:gocritic // hugeParam: callers pass the Principal Authenticate returned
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
	return s.change(ctx, by(As(p)), func(tx Tx, _ *journal, _ writeActor) error {
		return refusedBy(tx.UpdateSessionLabel(ctx, access.SessionRef{ID: in.ID, UserID: p.User.ID}, label), ErrNotFound)
	})
}

// RevokeSession ends one of p's own sessions with its
// EventSessionRevoked. The current one ends by its token hash, as Logout
// ends it, so one already gone answers nil; another one ends only on p's
// live session (ErrSessionGone). A session of another user, or none, is
// ErrNotFound.
func (s *Service) RevokeSession(ctx context.Context, p access.Principal, id string) error { //nolint:gocritic // hugeParam: callers pass the Principal Authenticate returned
	if _, err := s.beginOver(p.Secure); err != nil {
		return err
	}
	if _, err := requireSession(p); err != nil {
		return err
	}
	if id == p.SessionID {
		return s.endByHash(ctx, p.SessionTokenHash(), address{ip: p.IP})
	}
	userID := p.User.ID
	return s.change(ctx, by(As(p)), func(tx Tx, j *journal, w writeActor) error {
		if err := tx.DeleteSession(ctx, access.SessionRef{ID: id, UserID: userID}); err != nil {
			return refusedBy(err, ErrNotFound)
		}
		j.add(Event{Kind: EventSessionRevoked, At: s.now(), UserID: userID, SessionIDs: []string{id}, Actor: eventActor(w.Actor)})
		return nil
	})
}

// RevokeOtherSessions ends every session of p's user but p's own. p must be
// a full session within Rules().RecentAuth. Its EventUserSessionsRevoked
// names the ended IDs, when there were any.
func (s *Service) RevokeOtherSessions(ctx context.Context, p access.Principal) error { //nolint:gocritic // hugeParam: callers pass the Principal Authenticate returned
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
	return s.change(ctx, by(As(p)).recent(r.RecentAuth), func(tx Tx, j *journal, w writeActor) error {
		wp, _ := w.Principal()
		return s.endOtherSessionsIn(ctx, tx, j, wp)
	})
}

// endOtherSessionsIn deletes every session of p's user but p's own inside
// tx, journalling the ended IDs.
func (s *Service) endOtherSessionsIn(ctx context.Context, tx Tx, j *journal, p access.Principal) error { //nolint:gocritic // hugeParam: the operation's Principal
	revoked, err := tx.DeleteUserSessions(ctx, p.User.ID, p.SessionID)
	if err != nil {
		return err
	}
	s.addRevoked(j, p.User.ID, revoked, eventActor(As(p)))
	return nil
}

// Logout ends the session whose token hashes to tokenHash. It is
// idempotent: no such session is nil, and only a session it ended has an
// EventSessionRevoked, carrying that session's display data.
func (s *Service) Logout(ctx context.Context, tokenHash access.Hash) error {
	if _, err := s.begin(); err != nil {
		return err
	}
	return s.endByHash(ctx, tokenHash, address{})
}

// endByHash ends the session whose token hash is tokenHash, from a: none
// such, or a zero hash, is nil.
func (s *Service) endByHash(ctx context.Context, tokenHash access.Hash, a address) error {
	if tokenHash.IsZero() {
		return nil
	}
	return s.changeFrom(ctx, a, func(tx Tx, j *journal) error {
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

// addRevoked adds a credential change's or a revocation's ended sessions,
// when there were any.
func (s *Service) addRevoked(j *journal, userID int64, ids []string, actor EventActor) {
	if len(ids) > 0 {
		j.add(Event{Kind: EventUserSessionsRevoked, At: s.now(), UserID: userID, SessionIDs: ids, Actor: actor})
	}
}
