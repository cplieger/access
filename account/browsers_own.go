package account

import (
	"cmp"
	"context"
	"slices"
	"strings"

	"github.com/cplieger/access"
)

// ListedBrowser is a browser its user's account knows, or in UserBrowsers one that it knows
// no more and somebody is still signed in on.
type ListedBrowser struct {
	access.Browser
	// SignedIn reports a live session on it, and Current that the asking one
	// is among them.
	SignedIn, Current bool
}

// Browsers returns the browsers p's account knows, the one signed in on last
// first. p must be a full session (ErrSessionRequired). A session whose
// BrowserID is none of theirs is signed in on a browser the account knows no
// more.
func (s *Service) Browsers(ctx context.Context, p access.Principal) ([]ListedBrowser, error) {
	if _, err := s.beginOver(p.Secure); err != nil {
		return nil, err
	}
	if _, err := requireSession(p); err != nil {
		return nil, err
	}
	list, _, err := s.browsersOf(ctx, p, p.User.ID)
	return list, err
}

// browsersOf is the browsers userID's account knows, as p sees them, and the live
// sessions on one it knows no more.
func (s *Service) browsersOf(ctx context.Context, p access.Principal, userID int64) (list []ListedBrowser, elsewhere []access.Session, err error) {
	type own struct {
		browsers []access.Browser
		sessions []access.Session
	}
	all, err := read(ctx, s, func(tx Tx) (o own, err error) {
		if o.browsers, err = tx.BrowsersByUserID(ctx, userID); err == nil {
			o.sessions, err = tx.SessionsByUserID(ctx, userID)
		}
		return o, err
	})
	if err != nil {
		return nil, nil, err
	}
	list, sessions := make([]ListedBrowser, 0, len(all.browsers)), s.live(all.sessions)
	for i := range all.browsers {
		b := ListedBrowser{Browser: all.browsers[i]}
		if !b.Known(s.now()) {
			continue
		}
		for j := range sessions {
			if sessions[j].BrowserID == b.ID {
				b.SignedIn, b.Current = true, b.Current || sessions[j].ID == p.SessionID
			}
		}
		list = append(list, b)
	}
	slices.SortFunc(list, func(a, b ListedBrowser) int {
		return cmp.Or(b.LastUsed.Compare(a.LastUsed), strings.Compare(a.ID, b.ID))
	})
	return list, slices.DeleteFunc(sessions, func(on access.Session) bool {
		return slices.ContainsFunc(list, func(b ListedBrowser) bool { return b.ID == on.BrowserID })
	}), nil
}

// ForgetBrowser ends the browser whose ID is id for p's account, and every
// session signed in on it, p's own included, which own reports. The next
// sign-in there is a new browser's. One the account knows no more still ends
// its sessions. Its EventBrowserForgotten names those. A browser of another
// user, or none, is ErrNotFound, and a p no longer live ErrSessionGone.
func (s *Service) ForgetBrowser(ctx context.Context, p access.Principal, id string) (own bool, err error) {
	if _, err = s.beginOver(p.Secure); err != nil {
		return false, err
	}
	if _, err = requireSession(p); err != nil {
		return false, err
	}
	if id == "" { // a session of no browser has none
		return false, ErrNotFound
	}
	ref := access.BrowserRef{ID: id, UserID: p.User.ID}
	err = s.change(ctx, by(As(p)), func(tx Tx, j *journal) error {
		own = false
		ended, forgetErr := forgetIn(ctx, tx, ref)
		if forgetErr != nil {
			return forgetErr
		}
		ids := make([]string, len(ended))
		for i := range ended {
			ids[i] = ended[i].ID
		}
		j.add(Event{Kind: EventBrowserForgotten, At: s.now(), UserID: ref.UserID, SessionIDs: ids, BrowserID: id, Actor: eventActor(As(p))})
		own = slices.Contains(ids, p.SessionID)
		if others := len(s.live(ended)); others == 0 || own && others == 1 { // as a sign-out: whoever leaves takes nothing back
			return nil
		}
		return endOwnGrantsIn(ctx, tx, ref.UserID)
	})
	return own && err == nil, err
}

// forgetIn deletes ref's browser and the sessions signed in on it, which it
// returns; with neither it is a refused ErrNotFound.
func forgetIn(ctx context.Context, tx Tx, ref access.BrowserRef) ([]access.Session, error) {
	_, found, err := tx.BrowserByID(ctx, ref)
	if err == nil && found {
		err = tx.DeleteBrowser(ctx, ref)
	}
	if err != nil {
		return nil, err
	}
	ended, err := endSessionsOn(ctx, tx, ref)
	if err == nil && !found && len(ended) == 0 {
		err = refuse(ErrNotFound)
	}
	return ended, err
}

// endSessionsOn deletes the sessions signed in on ref's browser and returns
// them.
func endSessionsOn(ctx context.Context, tx Tx, ref access.BrowserRef) ([]access.Session, error) {
	list, err := tx.SessionsByUserID(ctx, ref.UserID)
	if err != nil {
		return nil, err
	}
	list = slices.DeleteFunc(list, func(sess access.Session) bool { return sess.BrowserID != ref.ID })
	for i := range list {
		if err := tx.DeleteSession(ctx, access.SessionRef{ID: list[i].ID, UserID: ref.UserID}); err != nil {
			return nil, err
		}
	}
	return list, nil
}

// ForgetOtherBrowsers is RevokeOtherSessions that also ends every browser p's
// account knows but the one p is signed in on, with one EventBrowserForgotten
// for all of them.
func (s *Service) ForgetOtherBrowsers(ctx context.Context, p access.Principal) error {
	return s.endOthers(ctx, p, true)
}

// forgetOthersIn deletes every browser of p's user but the one p is signed in
// on.
func (s *Service) forgetOthersIn(ctx context.Context, tx Tx, j *journal, p access.Principal) error {
	_, sess, err := s.ownSessionIn(ctx, tx, p)
	if err != nil {
		return err
	}
	list, err := tx.BrowsersByUserID(ctx, p.User.ID)
	if err != nil {
		return err
	}
	list = slices.DeleteFunc(list, func(b access.Browser) bool { return b.ID == sess.BrowserID })
	for i := range list {
		if err := tx.DeleteBrowser(ctx, access.BrowserRef{ID: list[i].ID, UserID: p.User.ID}); err != nil {
			return err
		}
	}
	if len(list) > 0 {
		j.add(Event{Kind: EventBrowserForgotten, At: s.now(), UserID: p.User.ID, Actor: eventActor(As(p))})
	}
	return nil
}
