package account_test

import (
	"context"
	"slices"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
)

// removal is one of alice's factors in w, arranged by prep, which returns
// the call removing it on her session p, ending her other sessions when
// end is set.
type removal struct {
	name string
	prep func(t *testing.T, w *opWorld) func(ctx context.Context, p access.Principal, end bool) error
}

func removals() []removal {
	return []removal{
		{name: "passkey", prep: func(t *testing.T, w *opWorld) func(context.Context, access.Principal, bool) error {
			id := passkeysOf(t, w.mem, w.alice.ID)[0].ID
			return func(ctx context.Context, p access.Principal, end bool) error {
				return w.svc.RemovePasskey(ctx, w.client, p, id, account.Removal{EndOtherSessions: end})
			}
		}},
		{name: "totp", prep: func(t *testing.T, w *opWorld) func(context.Context, access.Principal, bool) error {
			secret := sealTOTP(t, w.mem, w.sealer, w.alice)
			return func(ctx context.Context, p access.Principal, end bool) error {
				return w.svc.RemoveTOTP(ctx, w.client, p, account.Removal{Proof: account.ProofCode(access.NewSecret(codeNow(secret))), EndOtherSessions: end})
			}
		}},
	}
}

// ASVS 5.0 7.4.3 and the standard's rule 2.8: removing a factor offers to
// end every other session of the user, in the removal's own write; the
// session that removed it and other users' sessions stay.
func TestRemovalEndsOtherSessionsInOneWrite(t *testing.T) {
	t.Parallel()
	for _, rm := range removals() {
		for _, end := range []bool{false, true} {
			t.Run(rm.name+map[bool]string{false: "_keeps_others", true: "_ends_others"}[end], func(t *testing.T) {
				t.Parallel()
				w := newOpWorld(t, worldOptions{})
				call := rm.prep(t, w)
				p := w.recent(t, w.alice)
				putSession(t, w.mem, liveSession(t, w.alice))
				putSession(t, w.mem, liveSession(t, w.alice))
				others := w.otherSessions(t, w.alice, p.SessionID)
				roots := putSession(t, w.mem, liveSession(t, w.root)).ID
				mark := len(w.events.all())
				if err := call(t.Context(), p, end); err != nil {
					t.Fatalf("removal = %v", err)
				}
				want := []string{p.SessionID}
				if !end {
					want = append(want, others...)
				}
				if got := sessionIDsOf(t, w.fixture, w.alice.ID); !slices.Equal(got, sorted(want)) {
					t.Errorf("alice's sessions = %v, want %v", got, sorted(want))
				}
				if got := sessionIDsOf(t, w.fixture, w.root.ID); !slices.Contains(got, roots) {
					t.Errorf("root's sessions = %v, want %s kept", got, roots)
				}
				var ended []string
				for _, ev := range w.events.all()[mark:] {
					if ev.Kind == account.EventUserSessionsRevoked {
						ended = append(ended, ev.SessionIDs...)
					}
				}
				if wantEnded := map[bool][]string{true: others}[end]; !slices.Equal(sorted(ended), wantEnded) {
					t.Errorf("revoked event names %v, want %v", ended, wantEnded)
				}
			})
		}
	}
}

func sorted(s []string) []string {
	s = slices.Clone(s)
	slices.Sort(s)
	return s
}

// removalEndingOthers is a txScenario: rm with EndOtherSessions on alice,
// who holds two other sessions, committing the removal and the ended
// sessions together.
func removalEndingOthers(rm removal) func(t *testing.T, w *opWorld) (func(context.Context) error, func(*testing.T)) {
	return func(t *testing.T, w *opWorld) (func(context.Context) error, func(*testing.T)) {
		call := rm.prep(t, w)
		p := w.recent(t, w.alice)
		putSession(t, w.mem, liveSession(t, w.alice))
		putSession(t, w.mem, liveSession(t, w.alice))
		return func(ctx context.Context) error { return call(ctx, p, true) }, func(t *testing.T) {
			if got := sessionIDsOf(t, w.fixture, w.alice.ID); !slices.Equal(got, []string{p.SessionID}) {
				t.Errorf("alice's sessions = %v, want only %s", got, p.SessionID)
			}
		}
	}
}
