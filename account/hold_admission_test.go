package account_test

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
)

// holdAdmitted registers p as a held request on f's Authenticator under the
// route check admit, failing t when Hold refuses it, and releases it at
// cleanup.
func (f *fixture) holdAdmitted(t testing.TB, p access.Principal, admit func(access.Principal) error) context.Context {
	t.Helper()
	held, _, release, err := f.authn.Hold(t.Context(), p, admit)
	if err != nil {
		t.Fatalf("Hold: %v", err)
	}
	t.Cleanup(release)
	return held
}

// wantEndsAtRecheck fails t unless each of held stays held until one
// access.DefaultHoldRecheck has passed and is ended at it, with a cause
// matching access.ErrHoldEnded and also. It runs in a synctest bubble.
func wantEndsAtRecheck(t *testing.T, also error, held ...context.Context) {
	t.Helper()
	time.Sleep(access.DefaultHoldRecheck - time.Nanosecond)
	synctest.Wait()
	for _, h := range held {
		wantHeld(t, "before the next recheck", h)
	}
	time.Sleep(time.Nanosecond)
	synctest.Wait()
	for _, h := range held {
		wantEnded(t, "at the next recheck", h, also)
	}
}

// wantNotAdmin fails t unless each of held ended on the Policy's not_admin
// refusal.
func wantNotAdmin(t *testing.T, held ...context.Context) {
	t.Helper()
	for _, h := range held {
		if got := reason(context.Cause(h)); got != account.ReasonRightRequired {
			t.Errorf("cause %v has reason %q, want %q", context.Cause(h), got, account.ReasonRightRequired)
		}
	}
}

// keysOffPolicy is RightsPolicy, except that once off is set it refuses the
// security log to every key, as an app's own policy narrowed with no
// account event.
type keysOffPolicy struct {
	off *atomic.Bool
	account.RightsPolicy
}

func (p keysOffPolicy) Authorize(ctx context.Context, d account.Decision) error {
	if pr, ok := d.Actor.Principal(); ok && pr.IsAPIKey() && d.Op == account.OpListUsers && p.off.Load() {
		return &account.PolicyError{Op: d.Op, Reason: account.ReasonRightRequired}
	}
	return p.RightsPolicy.Authorize(ctx, d)
}

// TestHoldEndsWhenRouteNoLongerAdmits: the standard's rules 3.8 (decided
// against the credential's current state) and 3.11 (a key's stream carries
// what its effective right can read), and ASVS 5.0 8.3.2 (an authorization
// change applies at once). On the security log's stream, which
// AdmitsSecurityLog admits, a change that raises no event ends the hold at
// the next recheck, which runs that check on the principal the store holds
// now; a rights change ends it before the change returns.
func TestHoldEndsWhenRouteNoLongerAdmits(t *testing.T) {
	t.Parallel()
	// world is an admin bob with a held session and a held admin-right key
	// on the security log's stream.
	type world struct {
		w            *adminWorld
		bob          *access.User
		session, key context.Context
	}
	setup := func(t *testing.T, policy account.Policy) world {
		t.Helper()
		w := newAdminWorld(t, options{}, policy)
		bob := mustUser(t, w.f.mem, "bob@home", adminRights)
		m := w.f.mint(t, account.OutOfBand("socket"), bob.ID, account.NewKey{Label: uniqueLabel(), Rights: usersKey})
		admit := func(p access.Principal) error { return w.f.svc.AdmitsSecurityLog(t.Context(), p) }
		return world{
			w: w, bob: bob,
			session: w.f.holdAdmitted(t, w.f.sessionPrincipal(t, bob, time.Now()), admit),
			key:     w.f.holdAdmitted(t, m.p, admit),
		}
	}
	t.Run("role_lowered_in_store", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			x := setup(t, nil)
			demoted := stored(t, x.w.f, x.bob.ID)
			demoted.Rights = userRights
			if err := x.w.f.mem.UpdateUser(t.Context(), demoted); err != nil {
				t.Fatalf("UpdateUser: %v", err)
			}
			wantEndsAtRecheck(t, access.ErrHoldEnded, x.session, x.key)
			wantNotAdmin(t, x.session)
			if cause := context.Cause(x.key); !errors.Is(cause, account.ErrRightRequired) {
				t.Errorf("the key's hold ended with %v, want ErrRightRequired", cause)
			}
		})
	})
	t.Run("policy_narrowed", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			off := new(atomic.Bool)
			x := setup(t, keysOffPolicy{off: off})
			off.Store(true)
			wantEndsAtRecheck(t, account.ErrPolicyRefused, x.key)
			wantNotAdmin(t, x.key)
			time.Sleep(access.DefaultHoldRecheck)
			synctest.Wait()
			wantHeld(t, "the session the narrowed policy still admits", x.session)
		})
	})
	t.Run("role_changed", func(t *testing.T) {
		t.Parallel()
		x := setup(t, nil)
		if _, err := x.w.f.svc.UpdateUser(t.Context(), x.w.pr, x.bob.ID, account.UserChange{Rights: new(userRights)}); err != nil {
			t.Fatalf("UpdateUser(rights): %v", err)
		}
		wantEnded(t, "the demoted admin's session", x.session)
		wantEnded(t, "the demoted admin's key", x.key)
	})
}

// TestHoldEndsOnRoleChangeStillAdmitted: the standard's rules 2.10 and 3.11
// (a held stream carries what its reader could read when it was admitted,
// so a reader whose rights changes reconnects with its new view). A route
// every rights may use admits both users before and after the change, and the
// change still ends the holds of the user it changed, with a cause
// access.ErrorFor does not map, since that user's credentials still verify.
func TestHoldEndsOnRoleChangeStillAdmitted(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name      string
		from, to  []string
		changedBy string
	}{
		{"demoted", adminRights, userRights, "an admin demoted to user"},
		{"promoted", userRights, adminRights, "a user promoted to admin"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := newAdminWorld(t, options{}, nil)
			bob := mustUser(t, w.f.mem, "bob@home", tc.from)
			anyone := func(p access.Principal) error { return w.f.svc.RequireKeyRight(p, "read") }
			m := w.f.mint(t, account.OutOfBand("socket"), bob.ID, account.NewKey{Label: uniqueLabel(), Rights: []string{"read"}})
			session := w.f.holdAdmitted(t, w.f.sessionPrincipal(t, bob, time.Now()), anyone)
			key := w.f.holdAdmitted(t, m.p, anyone)
			kept := w.f.holdAdmitted(t, w.f.sessionPrincipal(t, w.alice, time.Now()), anyone)
			if _, err := w.f.svc.UpdateUser(t.Context(), w.pr, bob.ID, account.UserChange{Rights: new(tc.to)}); err != nil {
				t.Fatalf("UpdateUser(rights): %v", err)
			}
			for name, held := range map[string]context.Context{"session": session, "key": key} {
				wantEnded(t, tc.changedBy+": "+name, held)
				if _, ok := access.ErrorFor(context.Cause(held)); ok {
					t.Errorf("%s: ErrorFor(%v) maps it, want unmapped: the credential still verifies", name, context.Cause(held))
				}
			}
			wantHeld(t, "another user's session", kept)
		})
	}
}

// shareList is an app's own authorization beside access's: the users one
// of its streams is shared with.
type shareList struct {
	users map[int64]bool
	mu    sync.Mutex
}

func (s *shareList) set(id int64, shared bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.users[id] = shared
}

var errNotShared = errors.New("not shared with this user")

// admit is the stream's route check: the principal's user is on the list.
func (s *shareList) admit(p access.Principal) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if p.User == nil || !s.users[p.User.ID] {
		return errNotShared
	}
	return nil
}

// TestHoldEndsOnAppEndHolds: ASVS 5.0 8.3.2 (a change to authorization
// applies at once) for an app's own authorization, which raises no account
// event. Ending the user's holds after the app's commit ends them before
// that call returns, with a cause access.ErrorFor does not map; without
// that call the route's check ends them at the next recheck.
func TestHoldEndsOnAppEndHolds(t *testing.T) {
	t.Parallel()
	// setup shares a stream with alice and root, and holds alice's session
	// and key and root's session on it.
	setup := func(t *testing.T) (w *adminWorld, share *shareList, alice []context.Context, root context.Context) {
		t.Helper()
		w = newAdminWorld(t, options{}, nil)
		share = &shareList{users: map[int64]bool{w.alice.ID: true, w.root.ID: true}}
		m := w.f.mint(t, account.OutOfBand("socket"), w.alice.ID, account.NewKey{Label: uniqueLabel(), Rights: []string{"read"}})
		alice = []context.Context{
			w.f.holdAdmitted(t, w.f.sessionPrincipal(t, w.alice, time.Now()), share.admit),
			w.f.holdAdmitted(t, m.p, share.admit),
		}
		return w, share, alice, w.f.holdAdmitted(t, w.pr, share.admit)
	}
	t.Run("end_holds", func(t *testing.T) {
		t.Parallel()
		w, share, alice, root := setup(t)
		share.set(w.alice.ID, false)
		w.f.authn.EndHolds(w.alice.ID)
		for _, held := range alice {
			wantEnded(t, "an unshared user's hold", held)
			if _, ok := access.ErrorFor(context.Cause(held)); ok {
				t.Errorf("ErrorFor(%v) maps it, want unmapped: the credential still verifies", context.Cause(held))
			}
		}
		wantHeld(t, "a user the stream is still shared with", root)
	})
	t.Run("next_recheck", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			w, share, alice, root := setup(t)
			share.set(w.alice.ID, false)
			wantEndsAtRecheck(t, errNotShared, alice...)
			wantHeld(t, "a user the stream is still shared with", root)
		})
	})
}
