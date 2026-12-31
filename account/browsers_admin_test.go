package account_test

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/cplieger/access"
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
