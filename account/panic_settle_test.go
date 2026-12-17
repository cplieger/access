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

// How a panicked reservation settled, as settledAs reads it.
const (
	givenBack = "given back" // Cancel: the attempt neither counts nor forgives
	failed    = "failed"     // Fail: counted until an account success forgives it
	held      = "held"       // still pending, or an IP entry no success forgives
)

// settledAs reads how the reservation a panic unwound past settled on
// probe's window, which admits two attempts: both slots free is givenBack;
// one free until an account success on probe's bucket forgives the other is
// failed (ratelimit.Reservation.Succeed forgives settled failures, never
// attempts still being checked); anything else is held.
func settledAs(t *testing.T, l *ratelimit.Limiter, probe ratelimit.Attempt) string {
	t.Helper()
	free := func() int {
		var taken []*ratelimit.Reservation
		for range 2 {
			res, err := l.Attempt(probe)
			if err != nil {
				break
			}
			taken = append(taken, res)
		}
		for _, res := range taken {
			res.Cancel()
		}
		return len(taken)
	}
	if free() == 2 {
		return givenBack
	}
	res, err := l.Attempt(probe)
	if err != nil {
		t.Fatalf("the probe's success attempt = %v, want one slot free", err)
	}
	res.Succeed()
	if free() == 2 {
		return failed
	}
	return held
}

// TestPanicSettlesReservation pins that a panic leaves no reservation
// pending, where it would hold its slot until the window ages it out and
// survive the account's next success. Each independent holder settles by
// the state the check reached: a panic before a count is staged, or after
// the proof verified, gives the attempt back; one while the store may hold
// a count the proof has not answered fails it.
func TestPanicSettlesReservation(t *testing.T) {
	t.Parallel()
	ip := ratelimit.Attempt{IP: ratelimit.IPKey(localClient.IP())}
	own := func(u *access.User) ratelimit.Attempt {
		return ratelimit.Attempt{OmitIP: true, Account: ratelimit.UserKey(u.ID)}
	}
	register := func(t *testing.T, f *sfFixture) (ratelimit.Attempt, func()) {
		mustOwner(t, f.mem, "root")
		return ip, func() {
			_, _ = f.svc.RegisterPassword(t.Context(), localClient, account.Registration{Username: "newcomer", Password: access.NewSecret(acceptedPassword)})
		}
	}
	// holding is ann, an admin who is no owner, holding every method,
	// with a session principal and the code her secret gives at now.
	holding := func(t *testing.T, f *sfFixture) (heldAccount, access.Principal, string) {
		storeHolding(t, f, "root", true, access.MethodPassword, access.MethodTOTP)
		h := storeHolding(t, f, "ann", false, access.MethodPassword, access.MethodTOTP, access.MethodRecoveryCode, access.MethodPasskey)
		return h, f.sessionPrincipal(t, h.u, f.now()), codeAt(h.secret, f.now())
	}
	// afterCount makes the Update after the next count panic: the commit
	// of the change a verified password or matched code backs.
	afterCount := func(hk *panicHooks, fs *faultStore) {
		hk.at.arm(func(context.Context) { panicNextUpdate(&hk.at, fs) })
	}
	for _, tc := range []struct {
		name string
		// arrange builds the world on f and answers the window the
		// operation's reservation charges, and the operation, which panics.
		arrange      func(t *testing.T, f *sfFixture, fs *faultStore, hk *panicHooks) (ratelimit.Attempt, func())
		want         string
		rule, breach bool
	}{
		{name: "a_draft_breach_lookup", rule: true, breach: true, want: givenBack, arrange: func(t *testing.T, f *sfFixture, _ *faultStore, _ *panicHooks) (ratelimit.Attempt, func()) {
			return register(t, f)
		}},
		{name: "a_session_op_prepare_breach_lookup", breach: true, want: givenBack, arrange: func(t *testing.T, f *sfFixture, _ *faultStore, _ *panicHooks) (ratelimit.Attempt, func()) {
			return register(t, f)
		}},
		{name: "a_sign_in_write_after_its_password_verified", want: givenBack, arrange: func(t *testing.T, f *sfFixture, fs *faultStore, hk *panicHooks) (ratelimit.Attempt, func()) {
			passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
			return ip, func() {
				afterCount(hk, fs)
				_, _ = f.svc.PasswordLogin(t.Context(), localClient, account.Credentials{Username: "alice", Password: access.NewSecret(goodPassword)})
			}
		}},
		{name: "a_setup_token_check_read", want: givenBack, arrange: func(t *testing.T, f *sfFixture, fs *faultStore, _ *panicHooks) (ratelimit.Attempt, func()) {
			return ip, func() {
				fs.onRead(func(name string) {
					if name == "OneTimeTokenByHash" {
						panic("store")
					}
				})
				_, _ = f.svc.CheckSetupToken(t.Context(), localClient, access.NewSecret("not-the-token"))
			}
		}},
		{name: "a_change_breach_lookup_after_its_proof", breach: true, want: givenBack, arrange: func(t *testing.T, f *sfFixture, _ *faultStore, _ *panicHooks) (ratelimit.Attempt, func()) {
			alice := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
			pr := f.sessionPrincipal(t, alice, f.now())
			return own(alice), func() {
				_, _ = f.svc.SetPassword(t.Context(), localClient, pr, access.NewSecret(goodPassword), access.NewSecret(acceptedPassword))
			}
		}},
		{name: "a_password_count_before_its_compare", want: failed, arrange: func(t *testing.T, f *sfFixture, _ *faultStore, hk *panicHooks) (ratelimit.Attempt, func()) {
			alice := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
			pr := f.sessionPrincipal(t, alice, f.now())
			return own(alice), func() {
				hk.at.arm(func(context.Context) { hk.at.disarm(); panic("before verify") })
				_, _ = f.svc.StepUpPassword(t.Context(), localClient, pr, access.NewSecret(wrongPassword))
			}
		}},
		{name: "a_password_after_its_verified_compare", want: givenBack, arrange: func(t *testing.T, f *sfFixture, _ *faultStore, hk *panicHooks) (ratelimit.Attempt, func()) {
			alice := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
			pr := f.sessionPrincipal(t, alice, f.now())
			return own(alice), func() {
				hk.after.arm(func(context.Context) { hk.after.disarm(); panic("after verify") })
				_, _ = f.svc.StepUpPassword(t.Context(), localClient, pr, access.NewSecret(goodPassword))
			}
		}},
		{name: "a_step_up_write_after_its_password", want: givenBack, arrange: func(t *testing.T, f *sfFixture, fs *faultStore, hk *panicHooks) (ratelimit.Attempt, func()) {
			alice := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
			pr := f.sessionPrincipal(t, alice, f.now())
			return own(alice), func() {
				afterCount(hk, fs)
				_, _ = f.svc.StepUpPassword(t.Context(), localClient, pr, access.NewSecret(goodPassword))
			}
		}},
		{name: "a_password_removal_write_after_its_proof", want: givenBack, arrange: func(t *testing.T, f *sfFixture, fs *faultStore, hk *panicHooks) (ratelimit.Attempt, func()) {
			h, pr, _ := holding(t, f)
			return own(h.u), func() {
				afterCount(hk, fs)
				_, _ = f.svc.RemovePassword(t.Context(), localClient, pr, access.NewSecret(goodPassword))
			}
		}},
		{name: "a_code_count_with_a_wrong_code", want: failed, arrange: func(t *testing.T, f *sfFixture, _ *faultStore, hk *panicHooks) (ratelimit.Attempt, func()) {
			h, pr, _ := holding(t, f)
			return own(h.u), func() {
				hk.at.arm(func(context.Context) { hk.at.disarm(); panic("code counted") })
				_, _ = f.svc.StepUpCode(t.Context(), localClient, pr, wrongCodeAt(h.secret, f.now()))
			}
		}},
		{name: "a_code_count_with_a_matching_code", want: givenBack, arrange: func(t *testing.T, f *sfFixture, _ *faultStore, hk *panicHooks) (ratelimit.Attempt, func()) {
			h, pr, code := holding(t, f)
			return own(h.u), func() {
				hk.at.arm(func(context.Context) { hk.at.disarm(); panic("code counted") })
				_, _ = f.svc.StepUpCode(t.Context(), localClient, pr, code)
			}
		}},
		{name: "a_code_step_up_write_after_its_match", want: givenBack, arrange: func(t *testing.T, f *sfFixture, fs *faultStore, hk *panicHooks) (ratelimit.Attempt, func()) {
			h, pr, code := holding(t, f)
			return own(h.u), func() {
				afterCount(hk, fs)
				_, _ = f.svc.StepUpCode(t.Context(), localClient, pr, code)
			}
		}},
		{name: "a_recovery_code_replacement_after_its_proof", want: givenBack, arrange: func(t *testing.T, f *sfFixture, fs *faultStore, hk *panicHooks) (ratelimit.Attempt, func()) {
			h, pr, code := holding(t, f)
			return own(h.u), func() {
				afterCount(hk, fs)
				_, _ = f.svc.RegenerateRecoveryCode(t.Context(), clientAt(1), pr, account.ProofCode(code))
			}
		}},
		{name: "a_totp_replacement_after_its_proof", want: givenBack, arrange: func(t *testing.T, f *sfFixture, fs *faultStore, hk *panicHooks) (ratelimit.Attempt, func()) {
			h, pr, code := holding(t, f)
			e, err := f.svc.BeginTOTP(t.Context(), pr)
			if err != nil {
				t.Fatalf("BeginTOTP = %v", err)
			}
			in := account.TOTPFinish{Ticket: e.Ticket, Code: codeAt(secretOf(t, e), f.now()), CurrentCode: code}
			return own(h.u), func() {
				afterCount(hk, fs)
				_, _ = f.svc.FinishTOTP(t.Context(), clientAt(1), pr, in)
			}
		}},
		{name: "a_totp_removal_after_its_proof", want: givenBack, arrange: func(t *testing.T, f *sfFixture, fs *faultStore, hk *panicHooks) (ratelimit.Attempt, func()) {
			h, pr, code := holding(t, f)
			return own(h.u), func() {
				afterCount(hk, fs)
				_ = f.svc.RemoveTOTP(t.Context(), clientAt(1), pr, account.Removal{Proof: account.ProofCode(code)})
			}
		}},
		{name: "a_passkey_removal_after_its_proof", want: givenBack, arrange: func(t *testing.T, f *sfFixture, fs *faultStore, hk *panicHooks) (ratelimit.Attempt, func()) {
			h, pr, code := holding(t, f)
			return own(h.u), func() {
				afterCount(hk, fs)
				_ = f.svc.RemovePasskey(t.Context(), clientAt(1), pr, h.passkey, account.Removal{Proof: account.ProofCode(code)})
			}
		}},
		{name: "a_passkey_registration_begin_after_its_proof", want: givenBack, arrange: func(t *testing.T, f *sfFixture, fs *faultStore, hk *panicHooks) (ratelimit.Attempt, func()) {
			h, pr, code := holding(t, f)
			return own(h.u), func() {
				afterCount(hk, fs)
				_, _ = f.svc.PasskeyRegisterBegin(t.Context(), clientAt(1), pr, account.ProofCode(code))
			}
		}},
		{name: "a_recovery_code_count_before_its_compare", want: failed, arrange: func(t *testing.T, f *sfFixture, _ *faultStore, hk *panicHooks) (ratelimit.Attempt, func()) {
			u, ticket, _ := recoveryTicket(t, f, clientAt(1))
			return own(u), func() {
				hk.at.arm(func(context.Context) { hk.at.disarm(); panic("code counted") })
				_, _ = f.svc.SignInWithRecoveryCode(t.Context(), clientAt(1), ticket, knownRecoveryShown)
			}
		}},
		{name: "a_recovery_code_clear_after_its_match", want: givenBack, arrange: func(t *testing.T, f *sfFixture, fs *faultStore, hk *panicHooks) (ratelimit.Attempt, func()) {
			u, ticket, _ := recoveryTicket(t, f, clientAt(1))
			return own(u), func() {
				afterCount(hk, fs)
				_, _ = f.svc.SignInWithRecoveryCode(t.Context(), clientAt(1), ticket, knownRecoveryShown)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			fs := newFaultStore()
			var hk panicHooks
			o := pwOptions{store: fs, limiter: func(c *ratelimit.Config) {
				c.IP = ratelimit.Rate{Limit: 2, Window: time.Hour}
				c.Account = ratelimit.Rate{Limit: 2, Window: time.Hour}
			}}
			o.hooks.BeforeVerify, o.hooks.CodeCounted, o.hooks.AfterVerify = hk.at.hook, hk.at.hook, hk.after.hook
			r := account.Rules{Registration: account.RegistrationOpen, SetupTokenRequired: tokenless, RequireSecondFactor: tc.rule, HTTPSOrigin: testHTTPSOrigin}
			if tc.breach {
				r.Breach = account.BreachFailClosed
				o.edit = func(c *account.Config) { c.Breach = &http.Client{Transport: panicTransport{}} }
			}
			f := newSF(t, r, o)
			now := time.Now()
			f.at.Store(&now)
			probe, op := tc.arrange(t, f, fs, &hk)
			func() {
				defer func() {
					if recover() == nil {
						t.Fatal("the operation did not panic")
					}
				}()
				op()
			}()
			if got := settledAs(t, f.limiter, probe); got != tc.want {
				t.Errorf("the reservation the panic unwound past settled as %q, want %q", got, tc.want)
			}
		})
	}
}

// TestAdminLinkLookupPanicGivesBack pins that a panic in the admin link's
// read-only lookup, after its admission, gives back the attempt and its
// untrusted slot: the check counted nothing.
func TestAdminLinkLookupPanicGivesBack(t *testing.T) {
	t.Parallel()
	fs := newFaultStore()
	o := pwOptions{store: fs, limiter: func(c *ratelimit.Config) { c.IP = ratelimit.Rate{Limit: 2, Window: time.Hour} }}
	o.hooks.Admitted = func(context.Context) {
		fs.onRead(func(name string) {
			if name == "TemporaryPasswordByUserID" {
				fs.onRead(nil)
				panic("store")
			}
		})
	}
	f, _, alice := adminLinkFixture(t, o, nil)
	secret := issueFor(t, f, socket, alice, account.TemporaryPasswordOptions{}).Password.Reveal()
	pending := f.pendingFor(t, "alice-sub")
	before := account.AllowanceUsed(f.svc)
	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("the admin link did not panic")
			}
		}()
		_ = f.adminLink(t, localClient, pending, "alice", secret)
	}()
	if got := settledAs(t, f.limiter, ratelimit.Attempt{IP: ratelimit.IPKey(localClient.IP())}); got != givenBack {
		t.Errorf("the admin link's reservation settled as %q, want %q", got, givenBack)
	}
	if got := account.AllowanceUsed(f.svc); got != before {
		t.Errorf("untrusted slots taken = %d, want %d: the panicked lookup counted nothing", got, before)
	}
}

// panicHooks arms the test hooks a case panics in: at is BeforeVerify and
// CodeCounted, which fire once the store holds the count; after is
// AfterVerify.
type panicHooks struct{ at, after armed }

// panicNextUpdate arms one panic in fs's next Update, disarming hk.
func panicNextUpdate(hk *armed, fs *faultStore) {
	hk.disarm()
	fs.onUpdate(func(context.Context, int) {
		fs.onUpdate(nil)
		panic("store")
	})
}
