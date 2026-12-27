package account_test

import (
	"context"
	"errors"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/ratelimit"
)

// injected is the value every panic these tests inject carries, besides
// the fault store's errFault, so a case fails on a panic of the code's own.
type injected string

type panicTransport struct{}

func (panicTransport) RoundTrip(*http.Request) (*http.Response, error) {
	panic(injected("breach transport"))
}

// mustPanicInjected runs op and fails t unless it panics with an injected
// value.
func mustPanicInjected(t *testing.T, op func()) {
	t.Helper()
	defer func() {
		switch v := recover().(type) {
		case nil:
			t.Fatal("the operation did not panic")
		case injected:
		case error:
			if !errors.Is(v, errFault) {
				t.Fatalf("the operation panicked with %v, want an injected panic", v)
			}
		default:
			t.Fatalf("the operation panicked with %v, want an injected panic", v)
		}
	}()
	op()
}

// How a panicked reservation settled, as settledAs reads it.
const (
	givenBack = "given back" // Cancel: the attempt neither counts nor forgives
	failed    = "failed"     // Fail: counted until an account success forgives it
	held      = "held"       // still pending: no success forgives it
	forgiven  = "forgiven"   // Succeed: the earlier failure is forgiven too
	counted   = "counted"    // failed or held, on an IP window no success forgives
)

// settleWindow is the limit of the windows settledAs reads: the earlier
// failure seedFailure leaves, the panicked attempt, and one more.
const settleWindow = 3

// seedFailure settles one failed attempt on probe's window before the
// operation runs, so an unintended success shows as forgiving it.
func seedFailure(t *testing.T, l *ratelimit.Limiter, probe ratelimit.Attempt) {
	t.Helper()
	res, err := l.Attempt(probe)
	if err != nil {
		t.Fatalf("the seeded failure's attempt = %v", err)
	}
	res.Fail()
}

// settledAs reads how the reservation a panic unwound past settled on
// probe's window, after seedFailure. A success on an account's bucket
// forgives its settled failures, never an attempt still being checked or an
// IP entry (ratelimit.Reservation.Succeed).
func settledAs(t *testing.T, l *ratelimit.Limiter, probe ratelimit.Attempt) string {
	t.Helper()
	free := func() int {
		var taken []*ratelimit.Reservation
		for range settleWindow {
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
	switch free() {
	case settleWindow:
		return forgiven
	case settleWindow - 1:
		return givenBack
	}
	res, err := l.Attempt(probe)
	if err != nil {
		t.Fatalf("the probe's success attempt = %v, want one slot free", err)
	}
	res.Succeed()
	switch free() {
	case settleWindow:
		return failed
	case settleWindow - 1:
		return held
	}
	return counted
}

// TestPanicSettlesReservation pins that a panic leaves no reservation
// pending, where it would hold its slot until the window ages it out and
// survive the account's next success. Each independent holder settles by
// the state the check reached: a panic before a count is staged, or after
// the proof verified, gives the attempt back; one while the store may hold
// a count the proof has not answered fails it. The untrusted allowance
// slot follows the count: given back unless the store may hold it.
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
	// alice is a password user the next sign-in names, and its window.
	alice := func(t *testing.T, f *sfFixture) ratelimit.Attempt {
		return own(passwordUser(t, f.mem, f.hasher, "alice", goodPassword))
	}
	signIn := func(t *testing.T, f *sfFixture, password string) {
		_, _ = f.svc.PasswordLogin(t.Context(), localClient, account.Credentials{Username: "alice", Password: access.NewSecret(password)})
	}
	for _, tc := range []struct {
		name string
		// arrange builds the world on f and answers the window the
		// operation's reservation charges, and the operation, which panics.
		arrange      func(t *testing.T, f *sfFixture, fs *faultStore, hk *panicHooks) (ratelimit.Attempt, func())
		want         string
		slots        int // untrusted allowance slots the operation leaves taken
		rule, breach bool
	}{
		{name: "a_draft_breach_lookup", rule: true, breach: true, want: givenBack, arrange: func(t *testing.T, f *sfFixture, _ *faultStore, _ *panicHooks) (ratelimit.Attempt, func()) {
			return register(t, f)
		}},
		{name: "a_session_op_prepare_breach_lookup", breach: true, want: givenBack, arrange: func(t *testing.T, f *sfFixture, _ *faultStore, _ *panicHooks) (ratelimit.Attempt, func()) {
			return register(t, f)
		}},
		{name: "a_sign_in_write_after_its_password_verified", want: givenBack, slots: 1, arrange: func(t *testing.T, f *sfFixture, fs *faultStore, hk *panicHooks) (ratelimit.Attempt, func()) {
			return alice(t, f), func() {
				afterCount(hk, fs)
				signIn(t, f, goodPassword)
			}
		}},
		{name: "a_sign_in_count_before_it_stages", want: givenBack, arrange: func(t *testing.T, f *sfFixture, fs *faultStore, hk *panicHooks) (ratelimit.Attempt, func()) {
			return alice(t, f), func() {
				hk.admitted.arm(func(context.Context) { hk.admitted.disarm(); fs.panicWrite(1) })
				signIn(t, f, wrongPassword)
			}
		}},
		{name: "a_sign_in_count_once_staged", want: failed, slots: 1, arrange: func(t *testing.T, f *sfFixture, fs *faultStore, hk *panicHooks) (ratelimit.Attempt, func()) {
			return alice(t, f), func() {
				hk.admitted.arm(func(context.Context) { hk.admitted.disarm(); fs.panicOnceStaged() })
				signIn(t, f, wrongPassword)
			}
		}},
		{name: "a_setup_token_check_read", want: givenBack, arrange: func(t *testing.T, f *sfFixture, fs *faultStore, _ *panicHooks) (ratelimit.Attempt, func()) {
			return ip, func() {
				fs.onRead(func(name string) {
					if name == "OneTimeTokenByHash" {
						panic(injected("store"))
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
				hk.at.arm(func(context.Context) { hk.at.disarm(); panic(injected("before verify")) })
				_, _ = f.svc.StepUpPassword(t.Context(), localClient, pr, access.NewSecret(wrongPassword))
			}
		}},
		{name: "a_password_after_its_verified_compare", want: givenBack, arrange: func(t *testing.T, f *sfFixture, _ *faultStore, hk *panicHooks) (ratelimit.Attempt, func()) {
			alice := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
			pr := f.sessionPrincipal(t, alice, f.now())
			return own(alice), func() {
				hk.after.arm(func(context.Context) { hk.after.disarm(); panic(injected("after verify")) })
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
				hk.at.arm(func(context.Context) { hk.at.disarm(); panic(injected("code counted")) })
				_, _ = f.svc.StepUpCode(t.Context(), localClient, pr, access.NewSecret(wrongCodeAt(h.secret, f.now())))
			}
		}},
		{name: "a_code_hook_after_an_unstaged_refusal", want: givenBack, arrange: func(t *testing.T, f *sfFixture, _ *faultStore, hk *panicHooks) (ratelimit.Attempt, func()) {
			h, pr, _ := holding(t, f)
			return own(h.u), func() {
				hk.at.arm(func(context.Context) { hk.at.disarm(); panic(injected("code counted")) })
				_, _ = f.svc.StepUpCode(t.Context(), localClient, pr, access.NewSecret("abcdef"))
			}
		}},
		{name: "a_code_count_with_a_matching_code", want: givenBack, arrange: func(t *testing.T, f *sfFixture, _ *faultStore, hk *panicHooks) (ratelimit.Attempt, func()) {
			h, pr, code := holding(t, f)
			return own(h.u), func() {
				hk.at.arm(func(context.Context) { hk.at.disarm(); panic(injected("code counted")) })
				_, _ = f.svc.StepUpCode(t.Context(), localClient, pr, access.NewSecret(code))
			}
		}},
		{name: "a_code_step_up_write_after_its_match", want: givenBack, arrange: func(t *testing.T, f *sfFixture, fs *faultStore, hk *panicHooks) (ratelimit.Attempt, func()) {
			h, pr, code := holding(t, f)
			return own(h.u), func() {
				afterCount(hk, fs)
				_, _ = f.svc.StepUpCode(t.Context(), localClient, pr, access.NewSecret(code))
			}
		}},
		{name: "a_recovery_code_replacement_after_its_proof", want: givenBack, arrange: func(t *testing.T, f *sfFixture, fs *faultStore, hk *panicHooks) (ratelimit.Attempt, func()) {
			h, pr, code := holding(t, f)
			return own(h.u), func() {
				afterCount(hk, fs)
				_, _ = f.svc.RegenerateRecoveryCode(t.Context(), clientAt(1), pr, account.ProofCode(access.NewSecret(code)))
			}
		}},
		{name: "a_totp_replacement_after_its_proof", want: givenBack, arrange: func(t *testing.T, f *sfFixture, fs *faultStore, hk *panicHooks) (ratelimit.Attempt, func()) {
			h, pr, code := holding(t, f)
			e, err := f.svc.BeginTOTP(t.Context(), pr)
			if err != nil {
				t.Fatalf("BeginTOTP = %v", err)
			}
			in := account.TOTPFinish{Ticket: e.Ticket, Code: access.NewSecret(codeAt(secretOf(t, e), f.now())), CurrentCode: access.NewSecret(code)}
			return own(h.u), func() {
				afterCount(hk, fs)
				_, _ = f.svc.FinishTOTP(t.Context(), clientAt(1), pr, in)
			}
		}},
		{name: "a_totp_removal_after_its_proof", want: givenBack, arrange: func(t *testing.T, f *sfFixture, fs *faultStore, hk *panicHooks) (ratelimit.Attempt, func()) {
			h, pr, code := holding(t, f)
			return own(h.u), func() {
				afterCount(hk, fs)
				_ = f.svc.RemoveTOTP(t.Context(), clientAt(1), pr, account.Removal{Proof: account.ProofCode(access.NewSecret(code))})
			}
		}},
		{name: "a_passkey_removal_after_its_proof", want: givenBack, arrange: func(t *testing.T, f *sfFixture, fs *faultStore, hk *panicHooks) (ratelimit.Attempt, func()) {
			h, pr, code := holding(t, f)
			return own(h.u), func() {
				afterCount(hk, fs)
				_ = f.svc.RemovePasskey(t.Context(), clientAt(1), pr, h.passkey, account.Removal{Proof: account.ProofCode(access.NewSecret(code))})
			}
		}},
		{name: "a_passkey_registration_begin_after_its_proof", want: givenBack, arrange: func(t *testing.T, f *sfFixture, fs *faultStore, hk *panicHooks) (ratelimit.Attempt, func()) {
			h, pr, code := holding(t, f)
			return own(h.u), func() {
				afterCount(hk, fs)
				_, _ = f.svc.PasskeyRegisterBegin(t.Context(), clientAt(1), pr, account.ProofCode(access.NewSecret(code)))
			}
		}},
		{name: "a_recovery_code_count_before_its_compare", want: failed, slots: 1, arrange: func(t *testing.T, f *sfFixture, _ *faultStore, hk *panicHooks) (ratelimit.Attempt, func()) {
			u, ticket, _ := recoveryTicket(t, f, clientAt(1))
			return own(u), func() {
				hk.at.arm(func(context.Context) { hk.at.disarm(); panic(injected("code counted")) })
				_, _ = f.svc.SignInWithRecoveryCode(t.Context(), clientAt(1), ticket, access.NewSecret(knownRecoveryShown))
			}
		}},
		{name: "a_second_step_user_read_after_its_admission", want: givenBack, arrange: func(t *testing.T, f *sfFixture, fs *faultStore, _ *panicHooks) (ratelimit.Attempt, func()) {
			u, ticket, _ := recoveryTicket(t, f, clientAt(1))
			return own(u), func() {
				fs.onRead(func(name string) {
					if name == "UserByID" {
						panic(injected("store"))
					}
				})
				_, _ = f.svc.SignInWithRecoveryCode(t.Context(), clientAt(1), ticket, access.NewSecret(knownRecoveryShown))
			}
		}},
		{name: "a_recovery_code_clear_after_its_match", want: givenBack, slots: 1, arrange: func(t *testing.T, f *sfFixture, fs *faultStore, hk *panicHooks) (ratelimit.Attempt, func()) {
			u, ticket, _ := recoveryTicket(t, f, clientAt(1))
			return own(u), func() {
				afterCount(hk, fs)
				_, _ = f.svc.SignInWithRecoveryCode(t.Context(), clientAt(1), ticket, access.NewSecret(knownRecoveryShown))
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			fs := newFaultStore()
			var hk panicHooks
			o := pwOptions{store: fs, limiter: func(c *ratelimit.Config) {
				c.IP = ratelimit.Rate{Limit: settleWindow, Window: time.Hour}
				c.Account = ratelimit.Rate{Limit: settleWindow, Window: time.Hour}
			}}
			o.hooks.BeforeVerify, o.hooks.CodeCounted, o.hooks.AfterVerify = hk.at.hook, hk.at.hook, hk.after.hook
			o.hooks.Admitted = hk.admitted.hook
			r := account.Rules{Registration: account.RegistrationOpen, SetupTokenRequired: tokenless, RequireSecondFactor: tc.rule, HTTPSOrigin: testHTTPSOrigin}
			if tc.breach {
				r.Breach = account.BreachFailClosed
				o.edit = func(c *account.Config) { c.Breach = &http.Client{Transport: panicTransport{}} }
			}
			f := newSF(t, r, o)
			now := time.Now()
			f.at.Store(&now)
			probe, op := tc.arrange(t, f, fs, &hk)
			seedFailure(t, f.limiter, probe)
			before := account.AllowanceUsed(f.svc)
			mustPanicInjected(t, op)
			if got := settledAs(t, f.limiter, probe); got != tc.want {
				t.Errorf("the reservation the panic unwound past settled as %q, want %q", got, tc.want)
			}
			if got := account.AllowanceUsed(f.svc) - before; got != tc.slots {
				t.Errorf("untrusted slots left taken = %d, want %d", got, tc.slots)
			}
		})
	}
}

// TestPanicAfterALockReleasesIt pins a panic between a lock's acquisition
// and its hand-over, here from a configured clock that panics on its reads
// counted from the lock wait: the redemption's per-user lock and a second
// step's ticket lock, also when the panic comes before its ceremony take,
// are released, so the next issue of the user, or the next step of the
// ticket, takes them.
func TestPanicAfterALockReleasesIt(t *testing.T) {
	t.Parallel()
	ticketFree := func(f *sfFixture, ticket access.Secret) func(context.Context) error {
		return func(ctx context.Context) error {
			release, err := account.HoldTicket(ctx, f.svc, ticket)
			if err == nil {
				release()
			}
			return err
		}
	}
	for _, tc := range []struct {
		// run arranges the world on f and answers the operation, which
		// panics, and the next taker of its lock.
		run   func(t *testing.T, f *sfFixture) (op func(), next func(context.Context) error)
		name  string
		rules account.Rules
		reads int64 // the clock read, from the lock wait's hook on, that panics
	}{
		{name: "a_redemption_after_its_code_lock", reads: 1, run: func(t *testing.T, f *sfFixture) (func(), func(context.Context) error) {
			u := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
			issued := issueCode(t, f, u, account.AdminCodeOptions{Lost: account.LostNothing})
			return func() { _, _ = f.svc.RedeemAdminCode(t.Context(), clientAt(1), issued.Code) }, func(ctx context.Context) error {
				_, err := f.svc.IssueAdminCode(ctx, socket, u.ID, account.AdminCodeOptions{Lost: account.LostNothing})
				return err
			}
		}},
		{name: "a_second_step_after_its_ticket_lock", reads: 1, run: func(t *testing.T, f *sfFixture) (func(), func(context.Context) error) {
			_, ticket, _ := recoveryTicket(t, f, clientAt(1))
			return func() { _, _ = f.svc.SignInWithCode(t.Context(), clientAt(1), ticket, access.NewSecret("000000")) }, ticketFree(f, ticket)
		}},
		{name: "a_ceremony_take_after_its_ticket_lock", reads: 2, rules: account.Rules{RequireSecondFactor: true, HTTPSOrigin: testHTTPSOrigin}, run: func(t *testing.T, f *sfFixture) (func(), func(context.Context) error) {
			f.enrol(t, passwordUser(t, f.mem, f.hasher, "alice", goodPassword), accesstest.NewPasskeyDevice(t))
			out, err := f.step1(t.Context(), clientAt(1), "alice", goodPassword)
			ticket := pending(t, out, err, account.NextSecondFactor, access.MethodPasskey, access.MethodRecoveryCode).Ticket
			pc, err := f.svc.SecondFactorPasskeyBegin(t.Context(), clientAt(1), ticket)
			if err != nil {
				t.Fatalf("the begin = %v", err)
			}
			return func() { _, _ = f.svc.SecondFactorPasskeyFinish(t.Context(), clientAt(1), pc.ID, unreadBody{t}) }, ticketFree(f, ticket)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var armed atomic.Bool
			var reads atomic.Int64
			arm := func() {
				if armed.CompareAndSwap(true, false) {
					reads.Store(tc.reads)
				}
			}
			o := pwOptions{edit: func(c *account.Config) {
				next := c.Now
				c.Now = func() time.Time {
					if reads.Add(-1) == 0 {
						panic(injected("clock"))
					}
					return next()
				}
			}, hooks: account.Hooks{StepLockWait: func(context.Context) { arm() }, CodeLockWait: func(context.Context, int64) { arm() }}}
			f := newSF(t, tc.rules, o)
			op, next := tc.run(t, f)
			armed.Store(true)
			mustPanicInjected(t, op)
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			if err := next(ctx); err != nil {
				t.Errorf("the lock's next taker after the panic = %v, want the lock free", err)
			}
		})
	}
}

// panicHooks arms the test hooks a case panics in: at is BeforeVerify,
// which fires once the store holds the count, and CodeCounted, which fires
// once a code's count Update returned, stored or not; after is AfterVerify;
// admitted is Admitted, before the count.
type panicHooks struct{ at, after, admitted armed }

func panicNextUpdate(hk *armed, fs *faultStore) {
	hk.disarm()
	fs.onUpdate(func(context.Context, int) {
		fs.onUpdate(nil)
		panic(injected("store"))
	})
}
