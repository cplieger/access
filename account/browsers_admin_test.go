package account_test

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
)

// admin is a manager of people with a session of theirs, begun at authTime.
func (w *browsersWorld) admin(t *testing.T, authTime time.Time) access.Principal {
	t.Helper()
	return w.f.sessionPrincipal(t, mustUser(t, w.f.mem, "root@home", adminRights), authTime)
}

// An admin sees somebody's browsers as they see them, and none of the sessions is the
// admin's own. An API key that manages people may look too.
func TestUserBrowsers(t *testing.T) {
	t.Parallel()
	w := newBrowsersWorld(t)
	admin := w.admin(t, time.Now().Add(-24*time.Hour))
	for name, p := range map[string]access.Principal{"session": admin, "key": w.f.keyPrincipal(t, admin.User, access.RightUsers)} {
		list, err := w.f.svc.UserBrowsers(t.Context(), p, w.alice.ID)
		if err != nil {
			t.Fatalf("%s: UserBrowsers = %v", name, err)
		}
		var ids []string
		for i := range list {
			ids = append(ids, list[i].ID)
			if list[i].Current || list[i].SignedIn != (list[i].ID != w.old) {
				t.Errorf("%s: %+v, want nothing current and two signed in", name, list[i])
			}
		}
		if want := []string{w.laptop, w.phone, w.old}; !slices.Equal(ids, want) {
			t.Errorf("%s: UserBrowsers = %v, want %v", name, ids, want)
		}
		if _, err := w.f.svc.UserBrowsers(t.Context(), p, 99999); !errors.Is(err, account.ErrNotFound) {
			t.Errorf("%s: UserBrowsers of nobody = %v, want ErrNotFound", name, err)
		}
	}
	if _, err := w.f.svc.UserBrowsers(t.Context(), w.here, w.bob.ID); !errors.Is(err, account.ErrRightRequired) && !isPolicyRefusal(err, account.OpListUsers) {
		t.Errorf("UserBrowsers by somebody who manages nobody = %v, want a refusal", err)
	}
}

// A stolen laptop: its sign-in ends, and the rest of the account stays as it was.
func TestForgetUserBrowsers(t *testing.T) {
	t.Parallel()
	w := newBrowsersWorld(t)
	admin := w.admin(t, time.Now())
	key := w.f.keyPrincipal(t, w.alice, "read")
	if err := w.f.svc.ForgetUserBrowsers(t.Context(), admin, w.alice.ID, w.laptop); err != nil {
		t.Fatalf("ForgetUserBrowsers = %v", err)
	}
	w.requireLeft(t, w.phone, w.old)
	w.requireSessions(t, w.phoneSession)
	if k, found, err := w.f.mem.APIKeyByID(t.Context(), key.KeyID); err != nil || !found || k.UserID != w.alice.ID {
		t.Errorf("alice's API key = %+v, %t, %v; want it kept", k, found, err)
	}
	evs := eventsOf(w.f.events, account.EventBrowserForgotten)
	if len(evs) != 1 || evs[0].UserID != w.alice.ID || evs[0].BrowserID != w.laptop || !sameIDs(evs[0].SessionIDs, w.here.SessionID) || evs[0].Actor.SessionID != admin.SessionID {
		t.Errorf("browser_forgotten = %+v, want one by the admin naming the laptop", evs)
	}
	if err := w.f.svc.ForgetUserBrowsers(t.Context(), admin, w.alice.ID, w.laptop); !errors.Is(err, account.ErrNotFound) {
		t.Errorf("the same once more = %v, want ErrNotFound", err)
	}
	if err := w.f.svc.ForgetUserBrowsers(t.Context(), admin, w.alice.ID, w.bobs); !errors.Is(err, account.ErrNotFound) {
		t.Errorf("another person's browser = %v, want ErrNotFound", err)
	}
	w.requireLeft(t, w.phone, w.old)
	for range 2 { // the second finds nothing to end and says nothing
		if err := w.f.svc.ForgetUserBrowsers(t.Context(), admin, w.alice.ID, ""); err != nil {
			t.Fatalf("ForgetUserBrowsers of all = %v", err)
		}
		w.requireLeft(t)
		w.requireSessions(t)
	}
	if got := eventsOf(w.f.events, account.EventUserSessionsRevoked); len(got) != 1 || !sameIDs(got[0].SessionIDs, w.phoneSession) {
		t.Errorf("user_sessions_revoked = %+v, want one naming the phone's", got)
	}
}

// Of somebody who manages people only an owner ends a sign-in, and nobody does it from
// a sign-in of yesterday or with an API key.
func TestForgetUserBrowsersIsRefused(t *testing.T) {
	t.Parallel()
	w := newBrowsersWorld(t)
	admin, owner := w.admin(t, time.Now()), mustOwner(t, w.f.mem, "owner@home")
	other := mustUser(t, w.f.mem, "carol@home", adminRights)
	reason := func(err error) string {
		pe, _ := errors.AsType[*account.PolicyError](err)
		if pe == nil {
			return ""
		}
		return pe.Reason
	}
	if err := w.f.svc.ForgetUserBrowsers(t.Context(), admin, owner.ID, ""); reason(err) != account.ReasonOwnerTarget {
		t.Errorf("an admin on the owner = %v, want owner_target", err)
	}
	if err := w.f.svc.ForgetUserBrowsers(t.Context(), admin, other.ID, ""); reason(err) != account.ReasonAdminTarget {
		t.Errorf("an admin on another = %v, want admin_target", err)
	}
	if err := w.f.svc.ForgetUserBrowsers(t.Context(), w.f.sessionPrincipal(t, owner, time.Now()), other.ID, ""); err != nil {
		t.Errorf("the owner on an admin = %v", err)
	}
	stale := w.f.sessionPrincipal(t, other, time.Now().Add(-24*time.Hour))
	if err := w.f.svc.ForgetUserBrowsers(t.Context(), stale, w.alice.ID, ""); !errors.Is(err, access.ErrRecentAuthRequired) {
		t.Errorf("from yesterday's sign-in = %v, want ErrRecentAuthRequired", err)
	}
	if err := w.f.svc.ForgetUserBrowsers(t.Context(), w.f.keyPrincipal(t, owner, access.RightUsers), w.alice.ID, ""); !errors.Is(err, account.ErrSessionRequired) {
		t.Errorf("with an API key = %v, want ErrSessionRequired", err)
	}
	w.requireLeft(t, w.laptop, w.phone, w.old)
	w.requireSessions(t, w.here.SessionID, w.phoneSession)
}

// Whoever holds the stolen laptop may be waiting at the second step: that sign-in ends
// with the others, by an admin and by the person themselves.
func TestASignInUnderWayEndsWithTheOthers(t *testing.T) {
	t.Parallel()
	for name, end := range map[string]func(t *testing.T, f *sfFixture, u *access.User) error{
		"by_an_admin": func(t *testing.T, f *sfFixture, u *access.User) error {
			return f.svc.ForgetUserBrowsers(t.Context(), f.sessionPrincipal(t, mustOwner(t, f.mem, "root@home"), f.now()), u.ID, "")
		},
		"by_the_person": func(t *testing.T, f *sfFixture, u *access.User) error {
			return f.svc.ForgetOtherBrowsers(t.Context(), f.sessionPrincipal(t, u, f.now()))
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newSF(t, account.Rules{}, pwOptions{limiter: manyTries})
			u := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
			secret := sealTOTP(t, f.mem, f.sealer, u)
			now := time.Now()
			f.at.Store(&now)
			out, err := f.step1(t.Context(), clientAt(1), "alice@home", goodPassword)
			ticket := pending(t, out, err, account.NextSecondFactor, access.MethodTOTP).Ticket
			if err := end(t, f, u); err != nil {
				t.Fatalf("ending the others = %v", err)
			}
			if _, err := f.svc.SignInWithCode(t.Context(), clientAt(1), ticket, codeAt(secret, f.now())); !errors.Is(err, access.ErrTokenInvalid) {
				t.Errorf("the second step after it = %v, want ErrTokenInvalid", err)
			}
		})
	}
}

// with the others.
func TestForgetUserBrowsersEndsASignInUnderWay(t *testing.T) {
	t.Parallel()
	f := newSF(t, account.Rules{}, pwOptions{limiter: manyTries})
	u := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
	secret := sealTOTP(t, f.mem, f.sealer, u)
	now := time.Now()
	f.at.Store(&now)
	out, err := f.step1(t.Context(), clientAt(1), "alice@home", goodPassword)
	ticket := pending(t, out, err, account.NextSecondFactor, access.MethodTOTP).Ticket
	owner := mustOwner(t, f.mem, "root@home")
	if err := f.svc.ForgetUserBrowsers(t.Context(), f.sessionPrincipal(t, owner, f.now()), u.ID, ""); err != nil {
		t.Fatalf("ForgetUserBrowsers = %v", err)
	}
	if _, err := f.svc.SignInWithCode(t.Context(), clientAt(1), ticket, codeAt(secret, f.now())); !errors.Is(err, access.ErrTokenInvalid) {
		t.Errorf("the second step after it = %v, want ErrTokenInvalid", err)
	}
}

// A thief on the laptop types ten wrong passwords, so the account knows it no more. Their
// session goes on, so the admin sees it first in the list and ends it.
func TestUserBrowsersShowsASessionOnABrowserKnownNoMore(t *testing.T) {
	t.Parallel()
	w := newBrowsersWorld(t)
	admin := w.admin(t, time.Now())
	if err := accesstest.Direct(w.f.mem).DeleteBrowser(t.Context(), access.BrowserRef{ID: w.laptop, UserID: w.alice.ID}); err != nil {
		t.Fatalf("DeleteBrowser: %v", err)
	}
	list, err := w.f.svc.UserBrowsers(t.Context(), admin, w.alice.ID)
	if err != nil || len(list) != 3 || list[0].ID != w.laptop || !list[0].SignedIn || list[0].Current || list[0].LastUsed.IsZero() {
		t.Fatalf("UserBrowsers = %+v, %v; want the laptop first, signed in", list, err)
	}
	if err := w.f.svc.ForgetUserBrowsers(t.Context(), admin, w.alice.ID, w.laptop); err != nil {
		t.Fatalf("ForgetUserBrowsers = %v", err)
	}
	w.requireSessions(t, w.phoneSession)
	if list, err = w.f.svc.UserBrowsers(t.Context(), admin, w.alice.ID); err != nil || len(list) != 2 {
		t.Errorf("UserBrowsers after it = %+v, %v; want the two others", list, err)
	}
}

// A thief who managed people may have given somebody a temporary password and signed out
// again: it ends too, with and without a session left.
func TestForgetUserBrowsersEndsWhatAThiefGave(t *testing.T) {
	t.Parallel()
	for name, out := range map[string]bool{"still_signed_in": false, "signed_out": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newBrowsersWorld(t)
			carol := mustUser(t, w.f.mem, "carol@home", adminRights)
			theirs := w.f.sessionPrincipal(t, carol, time.Now())
			if out {
				if err := w.f.svc.RevokeSession(t.Context(), theirs, theirs.SessionID); err != nil {
					t.Fatalf("RevokeSession = %v", err)
				}
			}
			before := storedUser(t, w.f.mem, carol.ID).GrantGeneration
			owner := w.f.sessionPrincipal(t, mustOwner(t, w.f.mem, "owner@home"), time.Now())
			if err := w.f.svc.ForgetUserBrowsers(t.Context(), owner, carol.ID, ""); err != nil {
				t.Fatalf("ForgetUserBrowsers = %v", err)
			}
			if after := storedUser(t, w.f.mem, carol.ID).GrantGeneration; after <= before {
				t.Errorf("GrantGeneration = %d after %d, want it raised, which ends what carol gave", after, before)
			}
		})
	}
}

// Two sessions on such a browser are one entry, with what the later one says, and it is the
// current one where the admin who asks is one of the two.
func TestUserBrowsersJoinsTheSessionsOfOneBrowser(t *testing.T) {
	t.Parallel()
	w := newBrowsersWorld(t)
	owner := mustOwner(t, w.f.mem, "owner@home")
	gone := account.NewID()
	asking := w.signedIn(t, owner, gone, time.Now())
	later := storedSession(t, w.f.mem, owner.ID, w.signedIn(t, owner, gone, time.Now()).SessionID)
	later.LastActivity, later.LastIP = later.LastActivity.Add(time.Minute), "203.0.113.7"
	if err := accesstest.Direct(w.f.mem).DeleteSession(t.Context(), access.SessionRef{ID: later.ID, UserID: owner.ID}); err != nil {
		t.Fatalf("DeleteSession: %v", err)
	}
	if err := accesstest.Direct(w.f.mem).CreateSession(t.Context(), &later); err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	list, err := w.f.svc.UserBrowsers(t.Context(), asking, owner.ID)
	if err != nil || len(list) != 1 || list[0].ID != gone || !list[0].Current || list[0].LastIP != "203.0.113.7" || !list[0].LastUsed.Equal(later.LastActivity) {
		t.Errorf("UserBrowsers = %+v, %v; want one entry, current, from the later address", list, err)
	}
}
