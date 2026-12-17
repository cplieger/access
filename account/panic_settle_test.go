package account_test

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/ratelimit"
)

// panicTransport is a breach transport that panics, as a broken
// integration would.
type panicTransport struct{}

func (panicTransport) RoundTrip(*http.Request) (*http.Response, error) { panic("breach transport") }

// admits reports whether l admits one more attempt a, cancelling it.
func admits(l *ratelimit.Limiter, a ratelimit.Attempt) bool {
	res, err := l.Attempt(a)
	if err != nil {
		return false
	}
	res.Cancel()
	return true
}

// TestPanicSettlesReservation pins that a panic leaves no reservation
// pending, where it would hold its slot until the window ages it out and
// survive the account's next success: an unwinding before or after a
// counted check gives the attempt back, and one inside a count keeps it
// counted, since the store may hold that count.
func TestPanicSettlesReservation(t *testing.T) {
	t.Parallel()
	ip := ratelimit.IPKey(localClient.IP())
	register := func(t *testing.T, f *sfFixture) (ratelimit.Attempt, func()) {
		mustOwner(t, f.mem, "root")
		return ratelimit.Attempt{IP: ip}, func() {
			_, _ = f.svc.RegisterPassword(t.Context(), localClient, account.Registration{Username: "newcomer", Password: access.NewSecret(acceptedPassword)})
		}
	}
	for _, tc := range []struct {
		name string
		// arrange builds the world on f and answers the window the
		// operation's reservation charges, and the operation, which panics.
		arrange      func(t *testing.T, f *sfFixture, fs *faultStore, hk *armed) (ratelimit.Attempt, func())
		rule, breach bool
		wantAdmitted bool
	}{
		{name: "a_draft_breach_lookup", rule: true, breach: true, wantAdmitted: true, arrange: func(t *testing.T, f *sfFixture, _ *faultStore, _ *armed) (ratelimit.Attempt, func()) {
			return register(t, f)
		}},
		{name: "a_session_op_prepare_breach_lookup", breach: true, wantAdmitted: true, arrange: func(t *testing.T, f *sfFixture, _ *faultStore, _ *armed) (ratelimit.Attempt, func()) {
			return register(t, f)
		}},
		{name: "a_sign_in_write_after_its_password_verified", wantAdmitted: true, arrange: func(t *testing.T, f *sfFixture, fs *faultStore, hk *armed) (ratelimit.Attempt, func()) {
			passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
			return ratelimit.Attempt{IP: ip}, func() {
				hk.arm(func(context.Context) { panicNextUpdate(hk, fs) })
				_, _ = f.svc.PasswordLogin(t.Context(), localClient, account.Credentials{Username: "alice", Password: access.NewSecret(goodPassword)})
			}
		}},
		{name: "a_change_breach_lookup_after_its_proof", breach: true, wantAdmitted: true, arrange: func(t *testing.T, f *sfFixture, _ *faultStore, _ *armed) (ratelimit.Attempt, func()) {
			alice := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
			pr := f.sessionPrincipal(t, alice, time.Now())
			return ratelimit.Attempt{OmitIP: true, Account: ratelimit.UserKey(alice.ID)}, func() {
				_, _ = f.svc.SetPassword(t.Context(), localClient, pr, access.NewSecret(goodPassword), access.NewSecret(acceptedPassword))
			}
		}},
		{name: "a_password_count_before_its_compare", arrange: func(t *testing.T, f *sfFixture, _ *faultStore, hk *armed) (ratelimit.Attempt, func()) {
			alice := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
			pr := f.sessionPrincipal(t, alice, time.Now())
			return ratelimit.Attempt{OmitIP: true, Account: ratelimit.UserKey(alice.ID)}, func() {
				hk.arm(func(context.Context) { hk.disarm(); panic("before verify") })
				_, _ = f.svc.StepUpPassword(t.Context(), localClient, pr, access.NewSecret(wrongPassword))
			}
		}},
		{name: "a_code_count_before_its_answer", arrange: func(t *testing.T, f *sfFixture, _ *faultStore, hk *armed) (ratelimit.Attempt, func()) {
			alice := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
			secret := sealTOTP(t, f.mem, f.sealer, alice)
			pr := f.sessionPrincipal(t, alice, time.Now().Add(-time.Hour))
			return ratelimit.Attempt{OmitIP: true, Account: ratelimit.UserKey(alice.ID)}, func() {
				hk.arm(func(context.Context) { hk.disarm(); panic("code counted") })
				_, _ = f.svc.StepUpCode(t.Context(), localClient, pr, codeNow(secret))
			}
		}},
		{name: "a_code_step_up_write_after_its_match", wantAdmitted: true, arrange: func(t *testing.T, f *sfFixture, fs *faultStore, hk *armed) (ratelimit.Attempt, func()) {
			alice := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
			secret := sealTOTP(t, f.mem, f.sealer, alice)
			pr := f.sessionPrincipal(t, alice, time.Now().Add(-time.Hour))
			return ratelimit.Attempt{OmitIP: true, Account: ratelimit.UserKey(alice.ID)}, func() {
				hk.arm(func(context.Context) { panicNextUpdate(hk, fs) })
				_, _ = f.svc.StepUpCode(t.Context(), localClient, pr, codeNow(secret))
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			fs := newFaultStore()
			var hk armed
			o := pwOptions{store: fs, limiter: func(c *ratelimit.Config) {
				c.IP = ratelimit.Rate{Limit: 1, Window: time.Hour}
				c.Account = ratelimit.Rate{Limit: 1, Window: time.Hour}
			}}
			o.hooks.BeforeVerify, o.hooks.CodeCounted = hk.hook, hk.hook
			r := account.Rules{Registration: account.RegistrationOpen, SetupTokenRequired: tokenless, RequireSecondFactor: tc.rule, HTTPSOrigin: testHTTPSOrigin}
			if tc.breach {
				r.Breach = account.BreachFailClosed
				o.edit = func(c *account.Config) { c.Breach = &http.Client{Transport: panicTransport{}} }
			}
			f := newSF(t, r, o)
			probe, op := tc.arrange(t, f, fs, &hk)
			func() {
				defer func() {
					if recover() == nil {
						t.Fatal("the operation did not panic")
					}
				}()
				op()
			}()
			if got := admits(f.limiter, probe); got != tc.wantAdmitted {
				t.Errorf("the next attempt on the window the panicked reservation charged admitted = %t, want %t", got, tc.wantAdmitted)
			}
		})
	}
}

// panicNextUpdate disarms hk and makes fs's next Update panic, once.
func panicNextUpdate(hk *armed, fs *faultStore) {
	hk.disarm()
	fs.onUpdate(func(context.Context, int) {
		fs.onUpdate(nil)
		panic("store")
	})
}
