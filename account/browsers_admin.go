package account

import (
	"context"

	"github.com/cplieger/access"
)

// UserBrowsers is Browsers for userID's account, for a principal that lists users
// (Service.Users); ErrNotFound for nobody.
func (s *Service) UserBrowsers(ctx context.Context, p access.Principal, userID int64) ([]ListedBrowser, error) {
	if _, err := s.beginOver(p.Secure); err != nil {
		return nil, err
	}
	if err := admitKey(p, access.RightUsers, func() error { return nil }); err != nil {
		return nil, err
	}
	if err := s.authorize(ctx, Decision{Op: OpListUsers, Actor: As(p)}); err != nil {
		return nil, err
	}
	if _, err := read(ctx, s, func(tx Tx) (*access.User, error) {
		u, found, err := tx.UserByID(ctx, userID)
		if err == nil && !found {
			err = refuse(ErrNotFound)
		}
		return u, err
	}); err != nil {
		return nil, err
	}
	return s.browsersOf(ctx, p, userID)
}

// ForgetUserBrowsers ends where userID is signed in, for an admin who helps somebody
// after a theft: the sessions on the browser whose ID is id, which the account then
// knows no more, or with an empty id every session and every browser. Nothing else of
// theirs ends but a sign-in under way and the temporary passwords they gave, as when
// they do it themselves.
//
// p must be a full session within Rules().RecentAuth whose Policy allows
// OpForgetBrowsers; only an owner does it to somebody who manages users. A browser the
// account has no session on and knows no more is ErrNotFound.
func (s *Service) ForgetUserBrowsers(ctx context.Context, p access.Principal, userID int64, id string) error {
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
		a, inErr := s.recentActorIn(ctx, tx, r, As(p), s.recentAuth)
		if inErr != nil {
			return inErr
		}
		target, inErr := s.adminTargetIn(ctx, tx, OpForgetBrowsers, a, userID)
		if inErr != nil {
			return inErr
		}
		var signedIn bool
		if id == "" {
			signedIn, inErr = s.forgetAllIn(ctx, tx, j, userID, eventActor(a))
		} else {
			signedIn, inErr = s.forgetOneIn(ctx, tx, j, access.BrowserRef{ID: id, UserID: userID}, eventActor(a))
		}
		if inErr != nil || !signedIn {
			return inErr
		}
		return endGrantsIn(ctx, tx, target)
	})
	if err == nil {
		s.pending.dropUser(userID)
	}
	return err
}

// forgetOneIn ends ref's browser and the sessions on it, with their one entry, and
// reports whether somebody was signed in there.
func (s *Service) forgetOneIn(ctx context.Context, tx Tx, j *journal, ref access.BrowserRef, actor EventActor) (signedIn bool, err error) {
	ended, err := forgetIn(ctx, tx, ref)
	if err != nil {
		return false, err
	}
	ids := make([]string, len(ended))
	for i := range ended {
		ids[i] = ended[i].ID
	}
	j.add(Event{Kind: EventBrowserForgotten, At: s.now(), UserID: ref.UserID, SessionIDs: ids, BrowserID: ref.ID, Actor: actor})
	return len(s.live(ended)) > 0, nil
}

// forgetAllIn ends every session and browser of userID's account, each with an entry
// where there was one, and reports whether there was a session.
func (s *Service) forgetAllIn(ctx context.Context, tx Tx, j *journal, userID int64, actor EventActor) (signedIn bool, err error) {
	ids, err := tx.DeleteUserSessions(ctx, userID, "")
	if err != nil {
		return false, err
	}
	known, err := tx.BrowsersByUserID(ctx, userID)
	if err != nil {
		return false, err
	}
	if err = dropBrowsersIn(ctx, tx, userID); err != nil {
		return false, err
	}
	if len(ids) > 0 {
		j.add(Event{Kind: EventUserSessionsRevoked, At: s.now(), UserID: userID, SessionIDs: ids, Actor: actor})
	}
	if len(known) > 0 {
		j.add(Event{Kind: EventBrowserForgotten, At: s.now(), UserID: userID, Actor: actor})
	}
	return len(ids) > 0, nil
}
