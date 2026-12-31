package account

import (
	"cmp"
	"context"
	"slices"
	"strings"

	"github.com/cplieger/access"
)

// UserBrowsers is where userID is signed in and which browsers their account knows, for
// a principal that lists users (Service.Users); ErrNotFound for nobody. It is Browsers
// with one entry more for each browser the account knows no more and somebody is still
// signed in on, such as after ten wrong passwords there. Those come first.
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
	list, elsewhere, err := s.browsersOf(ctx, p, userID)
	if err != nil {
		return nil, err
	}
	slices.SortFunc(elsewhere, func(a, b access.Session) int {
		return cmp.Or(b.LastActivity.Compare(a.LastActivity), strings.Compare(a.ID, b.ID))
	})
	var gone []ListedBrowser
	for i := range elsewhere {
		on := &elsewhere[i]
		at := slices.IndexFunc(gone, func(b ListedBrowser) bool { return b.ID == on.BrowserID })
		if at < 0 {
			at, gone = len(gone), append(gone, ListedBrowser{
				ID: on.BrowserID, UserID: userID, UserAgent: on.UserAgent, LastIP: on.LastIP, FirstUsed: on.CreatedAt, LastUsed: on.LastActivity,
				SignedIn: true,
			})
		}
		gone[at].Current = gone[at].Current || on.ID == p.SessionID
	}
	return slices.Concat(gone, list), nil
}

// ForgetUserBrowsers ends where userID is signed in, for an admin who helps somebody
// after a theft: the sessions on the browser whose ID is id, which the account then
// knows no more, or with an empty id every session and every browser. A sign-in under way
// ends with them, and so does every temporary password they gave, since a thief may have
// given one. Nothing else of theirs ends.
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
		if id == "" {
			inErr = s.forgetAllIn(ctx, tx, j, userID, eventActor(a))
		} else {
			inErr = s.forgetOneIn(ctx, tx, j, access.BrowserRef{ID: id, UserID: userID}, eventActor(a))
		}
		if inErr != nil {
			return inErr
		}
		return endGrantsIn(ctx, tx, target)
	})
	if err == nil {
		s.pending.dropUser(userID)
	}
	return err
}

// forgetOneIn ends ref's browser and the sessions on it, with their one entry.
func (s *Service) forgetOneIn(ctx context.Context, tx Tx, j *journal, ref access.BrowserRef, actor EventActor) error {
	ended, err := forgetIn(ctx, tx, ref)
	if err != nil {
		return err
	}
	ids := make([]string, len(ended))
	for i := range ended {
		ids[i] = ended[i].ID
	}
	j.add(Event{Kind: EventBrowserForgotten, At: s.now(), UserID: ref.UserID, SessionIDs: ids, BrowserID: ref.ID, Actor: actor})
	return nil
}

// forgetAllIn ends every session and browser of userID's account, each with an entry
// where there was one.
func (s *Service) forgetAllIn(ctx context.Context, tx Tx, j *journal, userID int64, actor EventActor) error {
	ids, err := tx.DeleteUserSessions(ctx, userID, "")
	if err != nil {
		return err
	}
	known, err := tx.BrowsersByUserID(ctx, userID)
	if err != nil {
		return err
	}
	if err := dropBrowsersIn(ctx, tx, userID); err != nil {
		return err
	}
	if len(ids) > 0 {
		j.add(Event{Kind: EventUserSessionsRevoked, At: s.now(), UserID: userID, SessionIDs: ids, Actor: actor})
	}
	if len(known) > 0 {
		j.add(Event{Kind: EventBrowserForgotten, At: s.now(), UserID: userID, Actor: actor})
	}
	return nil
}
