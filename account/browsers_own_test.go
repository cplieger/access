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

// browsersWorld is alice with three browsers, two of them signed in, and bob
// with one.
type browsersWorld struct {
	t     *testing.T
	f     *fixture
	alice *access.User
	bob   *access.User
	// here is the principal of alice's session on her laptop.
	here access.Principal
	// The IDs of the browsers.
	laptop, phone, old, bobs string
	phoneSession             string
}

func newBrowsersWorld(t *testing.T) *browsersWorld {
	t.Helper()
	w := &browsersWorld{t: t, f: newFixture(t, options{})}
	w.alice, w.bob = mustUser(t, w.f.mem, "alice@home", userRights), mustUser(t, w.f.mem, "bob@home", userRights)
	id := func(u *access.User, age time.Duration) string {
		b := browserOf(t, w.f.mem, knownCookie(t, w.f.mem, u))
		b.LastUsed = b.LastUsed.Add(-age)
		if err := accesstest.Direct(w.f.mem).UpdateBrowser(t.Context(), *b); err != nil {
			t.Fatalf("UpdateBrowser: %v", err)
		}
		return b.ID
	}
	w.old, w.laptop, w.phone, w.bobs = id(w.alice, 3*time.Hour), id(w.alice, time.Hour), id(w.alice, 2*time.Hour), id(w.bob, 0)
	w.here = w.signedIn(t, w.alice, w.laptop, time.Now())
	w.phoneSession = w.signedIn(t, w.alice, w.phone, time.Now()).SessionID
	w.signedIn(t, w.bob, w.bobs, time.Now())
	return w
}

// signedIn is u's session on browser, begun at authTime.
func (w *browsersWorld) signedIn(t *testing.T, u *access.User, browser string, authTime time.Time) access.Principal {
	t.Helper()
	p := w.f.sessionPrincipal(t, u, authTime)
	sess := storedSession(t, w.f.mem, u.ID, p.SessionID)
	sess.BrowserID = browser
	if err := accesstest.Direct(w.f.mem).DeleteSession(t.Context(), access.SessionRef{ID: sess.ID, UserID: u.ID}); err != nil {
		t.Fatalf("DeleteSession: %v", err)
	}
	if err := accesstest.Direct(w.f.mem).CreateSession(t.Context(), &sess); err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	return p
}

func (w *browsersWorld) idsOf(t *testing.T, u *access.User) []string {
	t.Helper()
	list, err := accesstest.Direct(w.f.mem).BrowsersByUserID(t.Context(), u.ID)
	if err != nil {
		t.Fatalf("BrowsersByUserID: %v", err)
	}
	ids := make([]string, len(list))
	for i := range list {
		ids[i] = list[i].ID
	}
	slices.Sort(ids)
	return ids
}

func (w *browsersWorld) requireLeft(t *testing.T, browsers ...string) {
	t.Helper()
	slices.Sort(browsers)
	if got := w.idsOf(t, w.alice); !slices.Equal(got, browsers) {
		t.Errorf("alice's browsers = %v, want %v", got, browsers)
	}
	if got := w.idsOf(t, w.bob); !slices.Equal(got, []string{w.bobs}) || len(sessionsOf(t, w.f.mem, w.bob.ID)) != 1 {
		t.Errorf("bob's browsers = %v, want %s, still signed in", got, w.bobs)
	}
}

func (w *browsersWorld) requireSessions(t *testing.T, ids ...string) {
	t.Helper()
	var got []string
	for _, s := range sessionsOf(t, w.f.mem, w.alice.ID) {
		got = append(got, s.ID)
	}
	if !sameIDs(got, ids...) {
		t.Errorf("alice's sessions = %v, want %v", got, ids)
	}
}

// endSession lets a session's time run out, its row staying until the sweep.
func endSession(t *testing.T, s account.Store, userID int64, id string) {
	t.Helper()
	sess := storedSession(t, s, userID, id)
	sess.CreatedAt, sess.LastActivity = sess.CreatedAt.Add(-1000*time.Hour), sess.LastActivity.Add(-1000*time.Hour)
	if err := accesstest.Direct(s).DeleteSession(t.Context(), access.SessionRef{ID: id, UserID: userID}); err != nil {
		t.Fatalf("DeleteSession: %v", err)
	}
	if err := accesstest.Direct(s).CreateSession(t.Context(), &sess); err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
}

func TestBrowsersListsWhatTheAccountKnows(t *testing.T) {
	t.Parallel()
	w := newBrowsersWorld(t)
	setTries(t, w.f.mem, knownCookie(t, w.f.mem, w.alice), access.BrowserFailures) // known no more
	expired := w.signedIn(t, w.alice, w.old, time.Now()).SessionID
	endSession(t, w.f.mem, w.alice.ID, expired)
	list, err := w.f.svc.Browsers(t.Context(), w.here)
	if err != nil {
		t.Fatalf("Browsers = %v", err)
	}
	type row struct {
		id                string
		signedIn, current bool
	}
	got := make([]row, len(list))
	for i := range list {
		got[i] = row{list[i].ID, list[i].SignedIn, list[i].Current}
	}
	if want := []row{{w.laptop, true, true}, {w.phone, true, false}, {w.old, false, false}}; !slices.Equal(got, want) {
		t.Errorf("Browsers = %+v, want %+v", got, want)
	}
}

// A person ends any one of their browsers with only a session, as any one of
// their sessions.
func TestForgetBrowser(t *testing.T) {
	t.Parallel()
	t.Run("another", func(t *testing.T) {
		t.Parallel()
		w := newBrowsersWorld(t)
		stale := w.signedIn(t, w.alice, w.laptop, time.Now().Add(-24*time.Hour))
		if own, err := w.f.svc.ForgetBrowser(t.Context(), stale, w.phone); own || err != nil {
			t.Fatalf("ForgetBrowser = %t, %v, want another browser forgotten", own, err)
		}
		w.requireLeft(t, w.laptop, w.old)
		w.requireSessions(t, w.here.SessionID, stale.SessionID)
		evs := eventsOf(w.f.events, account.EventBrowserForgotten)
		if len(evs) != 1 || evs[0].UserID != w.alice.ID || !sameIDs(evs[0].SessionIDs, w.phoneSession) || evs[0].Actor.SessionID != stale.SessionID {
			t.Errorf("browser_forgotten = %+v, want one by the caller naming %s", evs, w.phoneSession)
		}
	})
	t.Run("ones_own", func(t *testing.T) {
		t.Parallel()
		w := newBrowsersWorld(t)
		if own, err := w.f.svc.ForgetBrowser(t.Context(), w.here, w.laptop); !own || err != nil {
			t.Fatalf("ForgetBrowser = %t, %v, want the caller's own", own, err)
		}
		w.requireLeft(t, w.phone, w.old)
		w.requireSessions(t, w.phoneSession)
		if _, err := w.f.svc.ForgetBrowser(t.Context(), w.here, w.phone); !errors.Is(err, account.ErrSessionGone) {
			t.Errorf("ForgetBrowser after it = %v, want ErrSessionGone", err)
		}
		w.requireLeft(t, w.phone, w.old)
	})
	t.Run("one_nobody_is_signed_in_on", func(t *testing.T) {
		t.Parallel()
		w := newBrowsersWorld(t)
		if own, err := w.f.svc.ForgetBrowser(t.Context(), w.here, w.old); own || err != nil {
			t.Fatalf("ForgetBrowser = %t, %v", own, err)
		}
		w.requireLeft(t, w.laptop, w.phone)
		w.requireSessions(t, w.here.SessionID, w.phoneSession)
	})
	t.Run("one_known_no_more_ends_its_sessions", func(t *testing.T) {
		t.Parallel()
		w := newBrowsersWorld(t)
		if err := accesstest.Direct(w.f.mem).DeleteBrowser(t.Context(), access.BrowserRef{ID: w.phone, UserID: w.alice.ID}); err != nil {
			t.Fatalf("DeleteBrowser: %v", err)
		}
		if own, err := w.f.svc.ForgetBrowser(t.Context(), w.here, w.phone); own || err != nil {
			t.Fatalf("ForgetBrowser = %t, %v", own, err)
		}
		w.requireSessions(t, w.here.SessionID)
	})
	t.Run("none_or_somebody_elses", func(t *testing.T) {
		t.Parallel()
		w := newBrowsersWorld(t)
		w.signedIn(t, w.alice, "", time.Now()) // a session of no browser
		for _, id := range []string{w.bobs, account.NewID(), ""} {
			if own, err := w.f.svc.ForgetBrowser(t.Context(), w.here, id); own || !errors.Is(err, account.ErrNotFound) {
				t.Errorf("ForgetBrowser(%q) = %t, %v, want ErrNotFound", id, own, err)
			}
		}
		w.requireLeft(t, w.laptop, w.phone, w.old)
		if got := len(sessionsOf(t, w.f.mem, w.alice.ID)); got != 3 {
			t.Errorf("alice's sessions = %d, want 3", got)
		}
	})
}

func TestForgetOtherBrowsers(t *testing.T) {
	t.Parallel()
	w := newBrowsersWorld(t)
	stale := w.signedIn(t, w.alice, w.laptop, time.Now().Add(-24*time.Hour))
	if err := w.f.svc.ForgetOtherBrowsers(t.Context(), stale); !errors.Is(err, access.ErrRecentAuthRequired) {
		t.Errorf("ForgetOtherBrowsers from a stale session = %v, want ErrRecentAuthRequired", err)
	}
	w.requireLeft(t, w.laptop, w.phone, w.old)
	for range 2 { // the second finds nothing to end and says nothing
		if err := w.f.svc.ForgetOtherBrowsers(t.Context(), w.here); err != nil {
			t.Fatalf("ForgetOtherBrowsers = %v", err)
		}
		w.requireLeft(t, w.laptop)
		w.requireSessions(t, w.here.SessionID)
	}
	ended, forgotten := eventsOf(w.f.events, account.EventUserSessionsRevoked), eventsOf(w.f.events, account.EventBrowserForgotten)
	if len(ended) != 1 || !sameIDs(ended[0].SessionIDs, w.phoneSession, stale.SessionID) {
		t.Errorf("user_sessions_revoked = %+v, want one naming the two others", ended)
	}
	if len(forgotten) != 1 || forgotten[0].UserID != w.alice.ID || len(forgotten[0].SessionIDs) != 0 || forgotten[0].Actor.SessionID != w.here.SessionID {
		t.Errorf("browser_forgotten = %+v, want one by the caller for both browsers", forgotten)
	}
}

// Without the tick only the sessions end: the browsers stay known.
func TestRevokeOtherSessionsKeepsTheBrowsers(t *testing.T) {
	t.Parallel()
	w := newBrowsersWorld(t)
	if err := w.f.svc.RevokeOtherSessions(t.Context(), w.here); err != nil {
		t.Fatalf("RevokeOtherSessions = %v", err)
	}
	w.requireLeft(t, w.laptop, w.phone, w.old)
	w.requireSessions(t, w.here.SessionID)
}

// Whoever ends a session of theirs may have ended somebody else's, so the
// temporary passwords they gave end with it. Tidying the list ends none.
func TestForgettingEndsGrantsOnlyWithASession(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		forget func(w *browsersWorld) string
		ends   bool
	}{
		"a_browser_signed_in":  {func(w *browsersWorld) string { return w.phone }, true},
		"a_browser_signed_out": {func(w *browsersWorld) string { return w.old }, false},
		"a_browser_whose_sign_in_ran_out": {func(w *browsersWorld) string {
			endSession(w.t, w.f.mem, w.alice.ID, w.phoneSession)
			return w.phone
		}, false},
		"ones_own": {func(w *browsersWorld) string { return w.laptop }, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newBrowsersWorld(t)
			alice := storedUser(t, w.f.mem, w.alice.ID)
			alice.Rights = adminRights
			if err := w.f.mem.UpdateUser(t.Context(), alice); err != nil {
				t.Fatalf("UpdateUser: %v", err)
			}
			if _, err := w.f.svc.ForgetBrowser(t.Context(), w.here, tc.forget(w)); err != nil {
				t.Fatalf("ForgetBrowser = %v", err)
			}
			if ended := storedUser(t, w.f.mem, w.alice.ID).GrantGeneration != alice.GrantGeneration; ended != tc.ends {
				t.Errorf("her grants ended: %t, want %t", ended, tc.ends)
			}
		})
	}
}
