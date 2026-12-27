package account

import (
	"context"
	"slices"

	"github.com/cplieger/access"
)

// UserSessions returns userID's sessions as Sessions lists a user's own, for
// an out-of-band actor or a principal RequireKeyScope admits under
// AdminScope. Inside one read transaction a key principal's authority is
// re-read (key_not_current), then the Policy decides OpManageSessions and
// the owner protections apply, before existence: no such user is
// ErrNotFound. It writes nothing.
func (s *Service) UserSessions(ctx context.Context, a Actor, userID int64) ([]access.Session, error) { //nolint:gocritic // hugeParam: Actor is passed by value like the Principal it holds
	if _, err := s.admitAdminActor(a); err != nil {
		return nil, err
	}
	var all []access.Session
	err := s.update(ctx, func(tx Tx) error {
		if _, err := s.adminReadIn(ctx, tx, OpManageSessions, a, userID); err != nil {
			return err
		}
		var err error
		all, err = tx.SessionsByUserID(ctx, userID)
		return err
	})
	if err != nil {
		return nil, err
	}
	return s.live(all), nil
}

// RevokeUserSessions ends userID's session sessionID, or every one when
// sessionID is empty, and returns how many it ended, for the actors
// UpdateUser admits and the admin socket. Inside the Update a key's
// authority is re-read, the Policy decides OpManageSessions with the owner
// protections, a key acts on a RoleUser only (admin_target), then
// existence: no such user or session of userID is ErrNotFound. One ended
// session is an EventSessionRevoked, every one an EventUserSessionsRevoked
// when there were any, each naming a.
func (s *Service) RevokeUserSessions(ctx context.Context, a Actor, userID int64, sessionID string) (int, error) { //nolint:gocritic // hugeParam: Actor is passed by value like the Principal it holds
	r, err := s.beginOver(a.secure())
	if err != nil {
		return 0, err
	}
	if admitErr := s.admitUserAdmin(r, a); admitErr != nil {
		return 0, admitErr
	}
	var ended int
	err = s.change(ctx, by(a), func(tx Tx, j *journal) error {
		if _, targetErr := s.adminWriteIn(ctx, tx, j, OpManageSessions, a, userID); targetErr != nil {
			return targetErr
		}
		actor := eventActor(a)
		if sessionID != "" {
			if delErr := tx.DeleteSession(ctx, access.SessionRef{ID: sessionID, UserID: userID}); delErr != nil {
				return refusedBy(delErr, ErrNotFound)
			}
			ended = 1
			j.add(Event{Kind: EventSessionRevoked, At: s.now(), UserID: userID, SessionIDs: []string{sessionID}, Actor: actor})
			return nil
		}
		ids, delErr := tx.DeleteUserSessions(ctx, userID, "")
		if delErr != nil {
			return delErr
		}
		slices.Sort(ids)
		ended = len(ids)
		s.addRevoked(j, userID, ids, actor)
		return nil
	})
	if err != nil {
		return 0, err
	}
	return ended, nil
}
