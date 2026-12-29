package account_test

import (
	"context"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
)

// The standard's rule 2.5: single sign-on's fixed end holds for a session that
// moves onto it, by a link that leaves the password dormant or by a step-up,
// as for one made by it. It counts from the proof and raises no end the
// session had.
func TestASessionThatMovesOntoSingleSignOnGetsItsEnd(t *testing.T) {
	t.Parallel()
	const day, age = 24 * time.Hour, 5 * time.Minute
	rules := rulesWith(func(r *account.Rules) {
		r.SessionCaps = func(_ context.Context, _ account.Client, m access.Method) (time.Duration, time.Duration) {
			if m == access.MethodOIDC {
				return time.Hour, day
			}
			return 0, 0
		}
	})
	for name, move := range map[string]func(t *testing.T, own time.Duration) *access.Session{
		"link": func(t *testing.T, own time.Duration) *access.Session {
			f, u := linkFixture(t, pwOptions{rules: rules})
			if err := f.mem.SetSSOMode(t.Context(), account.SSOForLinked); err != nil {
				t.Fatalf("SetSSOMode: %v", err)
			}
			sess := movable(t, u, age, own)
			p, _ := f.principalOf(t, &sess)
			if _, _, err := linkOver(t, f.svc, localClient, f.sessionFlow(t, startLink, p)); err != nil {
				t.Fatalf("link = %v", err)
			}
			s := storedSession(t, f.mem, u.ID, sess.ID)
			return &s
		},
		"pending_link": func(t *testing.T, own time.Duration) *access.Session {
			f := newPendingFixture(t, pwOptions{rules: rules})
			if err := f.mem.SetSSOMode(t.Context(), account.SSOForLinked); err != nil {
				t.Fatalf("SetSSOMode: %v", err)
			}
			sess := movable(t, f.u, age, own)
			p, _ := f.principalOf(t, &sess)
			if _, _, _, err := f.linkPending(t, p, f.linkable(t, p)); err != nil {
				t.Fatalf("LinkPendingOIDC = %v", err)
			}
			s := storedSession(t, f.mem, f.u.ID, sess.ID)
			return &s
		},
		"step_up": func(t *testing.T, own time.Duration) *access.Session {
			f, u := linkFixture(t, pwOptions{rules: rules})
			linkIdentity(t, f.mem, u, f.rig.identity())
			sess := movable(t, u, age, own)
			p, _ := f.principalOf(t, &sess)
			if _, err := f.complete(t, localClient, f.sessionFlow(t, startStepUp, p)); err != nil {
				t.Fatalf("OIDCFinish = %v", err)
			}
			s := storedSession(t, f.mem, u.ID, sess.ID)
			return &s
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := move(t, 0)
			if s.AuthMethod != access.MethodOIDC || s.IdleCap != time.Hour {
				t.Errorf("after the move: method %s, idle cap %v; want oidc and an hour", s.AuthMethod, s.IdleCap)
			}
			if off := s.AbsoluteCap - day - age; off < -2*time.Second || off > time.Minute { // auth_time counts whole seconds
				t.Errorf("a session %v old ends %v after its sign-in, want a day after the move", age, s.AbsoluteCap)
			}
			if s := move(t, 2*time.Hour); s.AbsoluteCap != 2*time.Hour {
				t.Errorf("a session with an end of its own at 2h ends at %v, want its own end", s.AbsoluteCap)
			}
		})
	}
}

// movable is a password session of u on a trusted device, made age ago, with
// the end own, zero for none.
func movable(t *testing.T, u *access.User, age, own time.Duration) access.Session {
	t.Helper()
	s := liveSession(t, u)
	s.CreatedAt, s.TrustedDevice, s.AbsoluteCap = time.Now().Add(-age), true, own
	return s
}

// The fixed end of a link counts from the sign-in at the provider, not from
// the moment the person said yes to it.
func TestAPendingLinksEndCountsFromTheProvider(t *testing.T) {
	t.Parallel()
	created := time.Now().Truncate(time.Second)
	sess := &access.Session{CreatedAt: created}
	for name, tc := range map[string]struct {
		proof     time.Time
		own, want time.Duration
	}{
		"after_the_sign_in":  {proof: created.Add(10 * time.Minute), want: 24*time.Hour + 10*time.Minute},
		"before_the_sign_in": {proof: created.Add(-10 * time.Minute), want: 24*time.Hour - 10*time.Minute},
		"long_over":          {proof: created.Add(-25 * time.Hour), want: 1},
		"an_end_of_its_own":  {proof: created, own: time.Hour, want: time.Hour},
	} {
		sess.AbsoluteCap = tc.own
		if got := account.CapsOnto(sess, 24*time.Hour, tc.proof); got != tc.want {
			t.Errorf("%s: the end is %v after the session began, want %v", name, got, tc.want)
		}
	}
}
