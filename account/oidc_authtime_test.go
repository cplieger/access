package account_test

import (
	"errors"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
)

// authTimeAt fails unless got is the auth_time an IdP wrote for a provider
// sign-in at at, to the second a NumericDate carries.
func authTimeAt(t *testing.T, what string, got, at time.Time) {
	t.Helper()
	if want := at.Truncate(time.Second); !got.Equal(want) {
		t.Errorf("%s AuthTime = %v, want the provider's auth_time %v", what, got, want)
	}
}

// clockedOIDC is an OIDC fixture for o and an IdP for idp whose Service,
// provider and IdP read one test clock, so a provider sign-in and its
// callback can fall at different times.
func clockedOIDC(t *testing.T, o pwOptions, idp accesstest.IdPOptions) (*oidcFixture, *testClock) {
	t.Helper()
	clock := newTestClock(time.Now())
	edit := o.edit
	o.edit = func(c *account.Config) {
		c.Now = clock.now
		if edit != nil {
			edit(c)
		}
	}
	idp.Now = clock.now
	return newOIDCFixture(t, newOIDCRig(t, idp), o), clock
}

// sessionAt is a full password session of u, signed in and active at at.
func sessionAt(t *testing.T, u *access.User, at time.Time) access.Session {
	t.Helper()
	s := liveSession(t, u)
	s.CreatedAt, s.LastActivity, s.AuthTime = at, at, at
	return s
}

// callbackDelay is how long after a provider sign-in the clocked cases run
// its callback.
const callbackDelay = 30 * time.Second

// recentAuth is RequireRecentAuth of the session token names on f.
func recentAuth(t *testing.T, f *oidcFixture, token access.Secret) error {
	t.Helper()
	p, err := f.authenticate(t.Context(), token)
	if err != nil {
		t.Fatalf("Authenticate = %v", err)
	}
	return f.svc.RequireRecentAuth(p)
}

// eventsAt fails unless every entry of kind f journalled is stamped at, the
// operation's time rather than the provider's.
func eventsAt(t *testing.T, f *oidcFixture, kind account.EventKind, at time.Time) {
	t.Helper()
	evs := eventsOf(f.events, kind)
	if len(evs) == 0 {
		t.Fatalf("no %s entry", kind)
	}
	for _, ev := range evs {
		if !ev.At.Equal(at) {
			t.Errorf("%s at %v, want the operation's time %v", kind, ev.At, at)
		}
	}
}

// OpenID Connect Core 1.0 §2: auth_time is the time when the End-User
// authentication occurred. Every session single sign-on creates or steps up
// takes it as its AuthTime: a silent answer from an old provider session is
// not a recent sign-in, a token stating none gives the zero time, never
// recent, and one ahead within the clock skew is now. Entries carry the
// operation's time.
func TestOIDCSessionAuthTime(t *testing.T) {
	t.Parallel()
	// signIn is alice, linked to an IdP for o, signed in through it
	// callbackDelay after the IdP started, whose silent sign-in is at started.
	signIn := func(t *testing.T, o accesstest.IdPOptions) (f *oidcFixture, clock *testClock, in account.SignedIn, started time.Time) {
		t.Helper()
		f, clock = clockedOIDC(t, pwOptions{}, o)
		started = clock.now()
		u := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
		linkIdentity(t, f.mem, u, f.rig.identity())
		cb := f.signInFlow(t)
		clock.add(callbackDelay)
		out, err := f.complete(t, localClient, cb)
		if err != nil || out.Kind != account.OutcomeSignedIn {
			t.Fatalf("OIDCFinish = %+v, %v; want SignedIn", out, err)
		}
		return f, clock, out.SignedIn, started
	}
	t.Run("sign_in_missing_then_step_up", func(t *testing.T) {
		t.Parallel()
		f, clock, in, started := signIn(t, accesstest.IdPOptions{OmitAuthTime: true})
		if got := storedSession(t, f.mem, in.User.ID, in.Session.ID); !got.AuthTime.IsZero() || !in.Session.AuthTime.IsZero() {
			t.Errorf("stored AuthTime %v, answered %v; want the zero time for a provider that stated none", got.AuthTime, in.Session.AuthTime)
		}
		eventsAt(t, f, account.EventSignedIn, started.Add(callbackDelay))
		if err := recentAuth(t, f, in.Token); !errors.Is(err, access.ErrRecentAuthRequired) {
			t.Fatalf("RequireRecentAuth after a sign-in with no auth_time = %v, want ErrRecentAuthRequired", err)
		}
		*f.rig = *newOIDCRig(t, accesstest.IdPOptions{Now: clock.now})
		p, err := f.authenticate(t.Context(), in.Token)
		if err != nil {
			t.Fatalf("Authenticate = %v", err)
		}
		signedIn := clock.now()
		cb := f.sessionFlow(t, startStepUp, p)
		clock.add(callbackDelay)
		out, err := f.complete(t, localClient, cb)
		if err != nil || out.Kind != account.OutcomeSteppedUp {
			t.Fatalf("step-up = %+v, %v; want SteppedUp", out, err)
		}
		authTimeAt(t, "stepped-up", storedSession(t, f.mem, in.User.ID, in.Session.ID).AuthTime, signedIn)
		if err := recentAuth(t, f, out.Issued.Token); err != nil {
			t.Errorf("RequireRecentAuth after the step-up = %v, want nil", err)
		}
	})
	t.Run("sign_in_older_than_recent_auth", func(t *testing.T) {
		t.Parallel()
		f, _, in, started := signIn(t, accesstest.IdPOptions{AuthTimeOffset: -time.Hour})
		authTimeAt(t, "stored", storedSession(t, f.mem, in.User.ID, in.Session.ID).AuthTime, started.Add(-time.Hour))
		eventsAt(t, f, account.EventSignedIn, started.Add(callbackDelay))
		if err := recentAuth(t, f, in.Token); !errors.Is(err, access.ErrRecentAuthRequired) {
			t.Errorf("RequireRecentAuth after a sign-in an hour old at the provider = %v, want ErrRecentAuthRequired", err)
		}
	})
	t.Run("sign_in_fresh", func(t *testing.T) {
		t.Parallel()
		f, _, in, started := signIn(t, accesstest.IdPOptions{AuthTimeOffset: -30 * time.Second})
		authTimeAt(t, "stored", storedSession(t, f.mem, in.User.ID, in.Session.ID).AuthTime, started.Add(-30*time.Second))
		if err := recentAuth(t, f, in.Token); err != nil {
			t.Errorf("RequireRecentAuth after a sign-in a minute old at the provider = %v, want nil", err)
		}
	})
	t.Run("sign_in_ahead_within_skew", func(t *testing.T) {
		t.Parallel()
		f, _, in, started := signIn(t, accesstest.IdPOptions{AuthTimeOffset: 2 * time.Minute})
		got := storedSession(t, f.mem, in.User.ID, in.Session.ID)
		if at := started.Add(callbackDelay); !got.AuthTime.Equal(at) || !got.CreatedAt.Equal(at) {
			t.Errorf("stored AuthTime %v, CreatedAt %v; want both the callback's %v: an auth_time ahead within the skew is not later than now", got.AuthTime, got.CreatedAt, at)
		}
		if err := recentAuth(t, f, in.Token); err != nil {
			t.Errorf("RequireRecentAuth = %v, want nil", err)
		}
	})
	t.Run("step_up", func(t *testing.T) {
		t.Parallel()
		f, clock := clockedOIDC(t, pwOptions{}, accesstest.IdPOptions{})
		u := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
		linkIdentity(t, f.mem, u, f.rig.identity())
		s := sessionAt(t, u, clock.now())
		s.AuthTime = clock.now().Add(-time.Hour)
		p, _ := f.principalOf(t, &s)
		signedIn := clock.now()
		cb := f.sessionFlow(t, startStepUp, p)
		clock.add(callbackDelay)
		if out, err := f.complete(t, localClient, cb); err != nil || out.Kind != account.OutcomeSteppedUp {
			t.Fatalf("step-up = %+v, %v; want SteppedUp", out, err)
		}
		authTimeAt(t, "stepped-up", storedSession(t, f.mem, u.ID, s.ID).AuthTime, signedIn)
		eventsAt(t, f, account.EventSteppedUp, clock.now())
	})
	t.Run("link_leaving_methods_dormant", func(t *testing.T) {
		t.Parallel()
		f, clock := clockedOIDC(t, pwOptions{}, accesstest.IdPOptions{})
		u := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
		storeMode(t, f.mem, account.SSOOnly)
		s := sessionAt(t, u, clock.now())
		p, _ := f.principalOf(t, &s)
		signedIn := clock.now()
		cb := f.sessionFlow(t, startLink, p)
		clock.add(callbackDelay)
		if out, err := f.complete(t, localClient, cb); err != nil || out.Kind != account.OutcomeLinked {
			t.Fatalf("link = %+v, %v; want Linked", out, err)
		}
		got := storedSession(t, f.mem, u.ID, s.ID)
		if got.AuthMethod != access.MethodOIDC {
			t.Fatalf("stored session by %s, want oidc: the link leaves the password dormant", got.AuthMethod)
		}
		authTimeAt(t, "linked", got.AuthTime, signedIn)
	})
	t.Run("invite", func(t *testing.T) {
		t.Parallel()
		f, clock := clockedOIDC(t, pwOptions{}, accesstest.IdPOptions{})
		mustOwner(t, f.mem, "owner")
		signedIn := clock.now()
		cb := f.rig.inviteFlow(t, f.svc, storeInvite(t, f.mem, access.RoleUser, nil))
		clock.add(callbackDelay)
		out, err := f.complete(t, localClient, cb)
		if err != nil || out.Kind != account.OutcomeSignedIn {
			t.Fatalf("OIDCFinish = %+v, %v; want SignedIn", out, err)
		}
		authTimeAt(t, "invited", storedSession(t, f.mem, out.SignedIn.User.ID, out.SignedIn.Session.ID).AuthTime, signedIn)
		eventsAt(t, f, account.EventSignedIn, clock.now())
	})
	for name, tc := range map[string]struct {
		o      accesstest.IdPOptions
		offset time.Duration
		zero   bool
	}{
		"pending_creation_missing": {o: accesstest.IdPOptions{OmitAuthTime: true}, zero: true},
		"pending_creation_old":     {o: accesstest.IdPOptions{AuthTimeOffset: -time.Hour}, offset: -time.Hour},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f, clock := clockedOIDC(t, pwOptions{rules: provisioningOn()}, tc.o)
			started := clock.now()
			passwordUser(t, f.mem, f.hasher, accesstest.DefaultIdPUsername, goodPassword)
			cb := f.signInFlow(t)
			clock.add(callbackDelay)
			cookie := notLinked(t, f.svc, localClient, cb)
			clock.add(callbackDelay)
			in, _, err := createPending(t, f.svc, localClient, cookie, "carol")
			if err != nil {
				t.Fatalf("CreatePendingOIDC = %v", err)
			}
			got := storedSession(t, f.mem, in.User.ID, in.Session.ID).AuthTime
			if tc.zero {
				if !got.IsZero() {
					t.Errorf("stored AuthTime %v, want the zero time the callback carried", got)
				}
			} else {
				authTimeAt(t, "created", got, started.Add(tc.offset))
			}
			if err := recentAuth(t, f, in.Token); !errors.Is(err, access.ErrRecentAuthRequired) {
				t.Errorf("RequireRecentAuth = %v, want ErrRecentAuthRequired", err)
			}
		})
	}
	// A recovery's flow forces a provider sign-in, so its session takes
	// that sign-in's time.
	t.Run("recovery", func(t *testing.T) {
		t.Parallel()
		o := pwOptions{}
		o.options = keyOptions(o.options, nil)
		f, clock := clockedOIDC(t, o, accesstest.IdPOptions{})
		passwordOwner(t, f.pwFixture, "root")
		alice := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
		storeMode(t, f.mem, account.SSOOnly)
		issued, err := f.svc.IssueAdminCode(t.Context(), socket, alice.ID, account.AdminCodeOptions{Lost: account.LostNothing})
		if err != nil || !issued.Link {
			t.Fatalf("IssueAdminCode = link %t, %v; want a link code", issued.Link, err)
		}
		signedIn := clock.now()
		cb := f.recoverWith(t, issued.Code)
		clock.add(callbackDelay)
		out, err := f.complete(t, localClient, cb)
		if err != nil || out.Kind != account.OutcomeSignedIn {
			t.Fatalf("the recovery's OIDCFinish = %+v, %v; want signed in", out, err)
		}
		authTimeAt(t, "recovered", storedSession(t, f.mem, alice.ID, out.SignedIn.Session.ID).AuthTime, signedIn)
		if err := recentAuth(t, f, out.SignedIn.Token); err != nil {
			t.Errorf("RequireRecentAuth = %v, want nil: the recovery made the provider sign alice in 30 seconds ago", err)
		}
	})
}

// guard: an activity write never moves AuthTime, a zero one included, so a
// session not recently signed in stays so however active it is.
func TestGuardActivityKeepsAuthTime(t *testing.T) {
	t.Parallel()
	for name, authTime := range map[string]time.Time{"zero": {}, "an_hour_ago": time.Now().Add(-time.Hour)} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newOIDCFixture(t, newOIDCRig(t, accesstest.IdPOptions{}), pwOptions{})
			u := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
			s := liveSession(t, u)
			s.AuthMethod, s.AuthTime, s.LastActivity = access.MethodOIDC, authTime, time.Now().Add(-5*time.Minute)
			p, _ := f.principalOf(t, &s)
			got := storedSession(t, f.mem, u.ID, s.ID)
			if !got.LastActivity.After(s.LastActivity) {
				t.Fatalf("stored LastActivity %v, want the verification's activity write past %v", got.LastActivity, s.LastActivity)
			}
			if !got.AuthTime.Equal(authTime) {
				t.Errorf("stored AuthTime %v after the activity write, want %v", got.AuthTime, authTime)
			}
			if err := f.svc.RequireRecentAuth(p); !errors.Is(err, access.ErrRecentAuthRequired) {
				t.Errorf("RequireRecentAuth = %v, want ErrRecentAuthRequired", err)
			}
		})
	}
}

// OpenID Connect Core 1.0 §2 and RFC 7519 §2: auth_time 0 states a sign-in
// at the Unix epoch, which an omitted auth_time does not. The pending cookie
// carries the stated time, the epoch included, and the account its creation
// signs in takes it as the session's sign-in time; an omitted one stays
// unknown.
func TestPendingAuthTimePresence(t *testing.T) {
	t.Parallel()
	epoch := time.Unix(0, 0)
	for name, tc := range map[string]struct {
		o      func(at time.Time) accesstest.IdPOptions
		member bool
	}{
		"epoch": {o: func(at time.Time) accesstest.IdPOptions {
			return accesstest.IdPOptions{Now: func() time.Time { return at }, AuthTimeOffset: -at.Sub(epoch)}
		}, member: true},
		"omitted": {o: func(at time.Time) accesstest.IdPOptions {
			return accesstest.IdPOptions{Now: func() time.Time { return at }, OmitAuthTime: true}
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newOIDCFixture(t, newOIDCRig(t, tc.o(time.Now())), pwOptions{rules: provisioningOn()})
			passwordUser(t, f.mem, f.hasher, accesstest.DefaultIdPUsername, goodPassword)
			cookie := notLinked(t, f.svc, localClient, f.signInFlow(t))
			if raw, sealed := account.PendingMembers(t, f.svc, cookie)["auth_time"]; sealed != tc.member || sealed && string(raw) != "0" {
				t.Errorf("the pending cookie's auth_time = %s (sealed %v), want sealed %v, as 0 when sealed", raw, sealed, tc.member)
			}
			in, _, err := createPending(t, f.svc, localClient, cookie, "carol")
			if err != nil {
				t.Fatalf("CreatePendingOIDC = %v", err)
			}
			got := storedSession(t, f.mem, in.User.ID, in.Session.ID).AuthTime
			switch {
			case tc.member && !got.Equal(epoch):
				t.Errorf("stored AuthTime %v, want the stated Unix epoch", got)
			case !tc.member && !got.IsZero():
				t.Errorf("stored AuthTime %v, want the zero time of a provider that stated none", got)
			}
		})
	}
}
