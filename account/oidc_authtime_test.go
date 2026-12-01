package account_test

import (
	"errors"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
)

// authTimeIn fails unless got is the auth_time an IdP wrote offset from a
// provider sign-in between lo and hi, to the second a NumericDate carries.
func authTimeIn(t *testing.T, what string, got, lo, hi time.Time, offset time.Duration) {
	t.Helper()
	if s := got.Unix(); got.IsZero() || s < lo.Add(offset).Unix() || s > hi.Add(offset).Unix() {
		t.Errorf("%s AuthTime = %v, want the provider's auth_time, %v from a sign-in between %v and %v", what, got, offset, lo, hi)
	}
}

// recentAuth is RequireRecentAuth of the session token names on f.
func recentAuth(t *testing.T, f *oidcFixture, token access.Secret) error {
	t.Helper()
	p, err := f.authenticate(t.Context(), token)
	if err != nil {
		t.Fatalf("Authenticate = %v", err)
	}
	return f.svc.RequireRecentAuth(p)
}

// eventsWithin fails unless every entry of kind f journalled is stamped
// between lo and hi, the operation's time rather than the provider's.
func eventsWithin(t *testing.T, f *oidcFixture, kind account.EventKind, lo, hi time.Time) {
	t.Helper()
	evs := eventsOf(f.events, kind)
	if len(evs) == 0 {
		t.Fatalf("no %s entry", kind)
	}
	for _, ev := range evs {
		if ev.At.Before(lo) || ev.At.After(hi) {
			t.Errorf("%s at %v, want the operation's time, between %v and %v", kind, ev.At, lo, hi)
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
	// signIn is alice, linked to an IdP for o, signed in through it, with
	// the times before the IdP started and after the finish.
	signIn := func(t *testing.T, o accesstest.IdPOptions) (f *oidcFixture, in account.SignedIn, lo, hi time.Time) {
		t.Helper()
		lo = time.Now()
		f = newOIDCFixture(t, newOIDCRig(t, o), pwOptions{})
		u := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
		linkIdentity(t, f.mem, u, f.rig.identity())
		out, err := f.complete(t, localClient, f.signInFlow(t))
		if err != nil || out.Kind != account.OutcomeSignedIn {
			t.Fatalf("OIDCFinish = %+v, %v; want SignedIn", out, err)
		}
		return f, out.SignedIn, lo, time.Now()
	}
	t.Run("sign_in_missing_then_step_up", func(t *testing.T) {
		t.Parallel()
		f, in, lo, hi := signIn(t, accesstest.IdPOptions{OmitAuthTime: true})
		if got := storedSession(t, f.mem, in.User.ID, in.Session.ID); !got.AuthTime.IsZero() || !in.Session.AuthTime.IsZero() {
			t.Errorf("stored AuthTime %v, answered %v; want the zero time for a provider that stated none", got.AuthTime, in.Session.AuthTime)
		}
		eventsWithin(t, f, account.EventSignedIn, lo, hi)
		if err := recentAuth(t, f, in.Token); !errors.Is(err, access.ErrRecentAuthRequired) {
			t.Fatalf("RequireRecentAuth after a sign-in with no auth_time = %v, want ErrRecentAuthRequired", err)
		}
		*f.rig = *newOIDCRig(t, accesstest.IdPOptions{})
		p, err := f.authenticate(t.Context(), in.Token)
		if err != nil {
			t.Fatalf("Authenticate = %v", err)
		}
		mid := time.Now()
		out, err := f.complete(t, localClient, f.sessionFlow(t, startStepUp, p))
		if err != nil || out.Kind != account.OutcomeSteppedUp {
			t.Fatalf("step-up = %+v, %v; want SteppedUp", out, err)
		}
		authTimeIn(t, "stepped-up", storedSession(t, f.mem, in.User.ID, in.Session.ID).AuthTime, mid, time.Now(), 0)
		if err := recentAuth(t, f, out.Issued.Token); err != nil {
			t.Errorf("RequireRecentAuth after the step-up = %v, want nil", err)
		}
	})
	t.Run("sign_in_older_than_recent_auth", func(t *testing.T) {
		t.Parallel()
		f, in, lo, hi := signIn(t, accesstest.IdPOptions{AuthTimeOffset: -time.Hour})
		authTimeIn(t, "stored", storedSession(t, f.mem, in.User.ID, in.Session.ID).AuthTime, lo, hi, -time.Hour)
		eventsWithin(t, f, account.EventSignedIn, lo, hi)
		if err := recentAuth(t, f, in.Token); !errors.Is(err, access.ErrRecentAuthRequired) {
			t.Errorf("RequireRecentAuth after a sign-in an hour old at the provider = %v, want ErrRecentAuthRequired", err)
		}
	})
	t.Run("sign_in_fresh", func(t *testing.T) {
		t.Parallel()
		f, in, lo, hi := signIn(t, accesstest.IdPOptions{AuthTimeOffset: -30 * time.Second})
		authTimeIn(t, "stored", storedSession(t, f.mem, in.User.ID, in.Session.ID).AuthTime, lo, hi, -30*time.Second)
		if err := recentAuth(t, f, in.Token); err != nil {
			t.Errorf("RequireRecentAuth after a sign-in 30 s old at the provider = %v, want nil", err)
		}
	})
	t.Run("sign_in_ahead_within_skew", func(t *testing.T) {
		t.Parallel()
		f, in, _, _ := signIn(t, accesstest.IdPOptions{AuthTimeOffset: 2 * time.Minute})
		got := storedSession(t, f.mem, in.User.ID, in.Session.ID)
		if !got.AuthTime.Equal(got.CreatedAt) {
			t.Errorf("stored AuthTime %v, want now, the session's CreatedAt %v: an auth_time ahead within the skew is not later than now", got.AuthTime, got.CreatedAt)
		}
		if err := recentAuth(t, f, in.Token); err != nil {
			t.Errorf("RequireRecentAuth = %v, want nil", err)
		}
	})
	t.Run("step_up", func(t *testing.T) {
		t.Parallel()
		lo := time.Now()
		f := newOIDCFixture(t, newOIDCRig(t, accesstest.IdPOptions{AuthTimeOffset: -30 * time.Second}), pwOptions{})
		u := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
		linkIdentity(t, f.mem, u, f.rig.identity())
		s := liveSession(t, u)
		s.AuthTime = time.Now().Add(-time.Hour)
		p, _ := f.principalOf(t, &s)
		mid := time.Now()
		if out, err := f.complete(t, localClient, f.sessionFlow(t, startStepUp, p)); err != nil || out.Kind != account.OutcomeSteppedUp {
			t.Fatalf("step-up = %+v, %v; want SteppedUp", out, err)
		}
		hi := time.Now()
		authTimeIn(t, "stepped-up", storedSession(t, f.mem, u.ID, s.ID).AuthTime, lo, hi, -30*time.Second)
		eventsWithin(t, f, account.EventSteppedUp, mid, hi)
	})
	t.Run("link_leaving_methods_dormant", func(t *testing.T) {
		t.Parallel()
		lo := time.Now()
		f := newOIDCFixture(t, newOIDCRig(t, accesstest.IdPOptions{AuthTimeOffset: -30 * time.Second}), pwOptions{})
		u := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
		storeMode(t, f.mem, account.SSOOnly)
		s := liveSession(t, u)
		p, _ := f.principalOf(t, &s)
		if out, err := f.complete(t, localClient, f.sessionFlow(t, startLink, p)); err != nil || out.Kind != account.OutcomeLinked {
			t.Fatalf("link = %+v, %v; want Linked", out, err)
		}
		got := storedSession(t, f.mem, u.ID, s.ID)
		if got.AuthMethod != access.MethodOIDC {
			t.Fatalf("stored session by %s, want oidc: the link leaves the password dormant", got.AuthMethod)
		}
		authTimeIn(t, "linked", got.AuthTime, lo, time.Now(), -30*time.Second)
	})
	t.Run("invite", func(t *testing.T) {
		t.Parallel()
		lo := time.Now()
		f := newOIDCFixture(t, newOIDCRig(t, accesstest.IdPOptions{AuthTimeOffset: -30 * time.Second}), pwOptions{})
		mustOwner(t, f.mem, "owner")
		cb := f.rig.inviteFlow(t, f.svc, storeInvite(t, f.mem, access.RoleUser, nil))
		out, err := f.complete(t, localClient, cb)
		if err != nil || out.Kind != account.OutcomeSignedIn {
			t.Fatalf("OIDCFinish = %+v, %v; want SignedIn", out, err)
		}
		hi := time.Now()
		authTimeIn(t, "invited", storedSession(t, f.mem, out.SignedIn.User.ID, out.SignedIn.Session.ID).AuthTime, lo, hi, -30*time.Second)
		eventsWithin(t, f, account.EventSignedIn, lo, hi)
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
			lo := time.Now()
			f := newOIDCFixture(t, newOIDCRig(t, tc.o), pwOptions{rules: provisioningOn()})
			passwordUser(t, f.mem, f.hasher, accesstest.DefaultIdPUsername, goodPassword)
			cookie := notLinked(t, f.svc, localClient, f.signInFlow(t))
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
				authTimeIn(t, "created", got, lo, time.Now(), tc.offset)
			}
			if err := recentAuth(t, f, in.Token); !errors.Is(err, access.ErrRecentAuthRequired) {
				t.Errorf("RequireRecentAuth = %v, want ErrRecentAuthRequired", err)
			}
		})
	}
	// An invite's flow forces a provider sign-in, so its callback's time
	// is recent; the creation still takes that time, not its own.
	t.Run("pending_invite_creation", func(t *testing.T) {
		t.Parallel()
		lo := time.Now()
		f := newOIDCFixture(t, newOIDCRig(t, accesstest.IdPOptions{AuthTimeOffset: -30 * time.Second}), pwOptions{})
		mustOwner(t, f.mem, "owner")
		passwordUser(t, f.mem, f.hasher, accesstest.DefaultIdPUsername, goodPassword)
		cookie := notLinked(t, f.svc, localClient, f.rig.inviteFlow(t, f.svc, storeInvite(t, f.mem, access.RoleUser, nil)))
		in, _, err := createPending(t, f.svc, localClient, cookie, "carol")
		if err != nil {
			t.Fatalf("CreatePendingOIDC = %v", err)
		}
		authTimeIn(t, "created", storedSession(t, f.mem, in.User.ID, in.Session.ID).AuthTime, lo, time.Now(), -30*time.Second)
	})
	for name, tc := range map[string]struct {
		o      accesstest.IdPOptions
		offset time.Duration
		zero   bool
	}{
		"admin_link_missing": {o: accesstest.IdPOptions{OmitAuthTime: true}, zero: true},
		"admin_link_old":     {o: accesstest.IdPOptions{AuthTimeOffset: -time.Hour}, offset: -time.Hour},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			lo := time.Now()
			subject := "alice-sub"
			tc.o.Subject = &subject
			o := pwOptions{}
			o.options = keyOptions(o.options, nil)
			f := newOIDCFixture(t, newOIDCRig(t, tc.o), o)
			passwordOwner(t, f.pwFixture, "root")
			alice := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
			storeMode(t, f.mem, account.SSOOnly)
			cookie := notLinked(t, f.svc, localClient, f.signInFlow(t))
			issued := issueFor(t, f, socket, storedUser(t, f.mem, alice.ID), account.TemporaryPasswordOptions{})
			in, err := f.svc.LinkPendingOIDCByAdmin(t.Context(), localClient, httptest.NewRecorder(), pendingRequest(t.Context(), cookie), "alice", issued.Password)
			if err != nil {
				t.Fatalf("LinkPendingOIDCByAdmin = %v", err)
			}
			got := storedSession(t, f.mem, alice.ID, in.Session.ID).AuthTime
			if tc.zero {
				if !got.IsZero() {
					t.Errorf("stored AuthTime %v, want the zero time the callback carried", got)
				}
			} else {
				authTimeIn(t, "linked", got, lo, time.Now(), tc.offset)
			}
			if err := recentAuth(t, f, in.Token); !errors.Is(err, access.ErrRecentAuthRequired) {
				t.Errorf("RequireRecentAuth = %v, want ErrRecentAuthRequired", err)
			}
		})
	}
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
