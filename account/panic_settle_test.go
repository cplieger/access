package account_test

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/ratelimit"
	"github.com/cplieger/go/core/masked"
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
		mustOwner(t, f.mem, "root@home")
		return ip, func() {
			_, _ = f.svc.RegisterPassword(t.Context(), localClient, account.Registration{Username: "newcomer@home", Password: masked.NewSecret(acceptedPassword)})
		}
	}
	// holding is ann, an admin who is no owner, holding every method,
	// with a session principal and the code her secret gives at now.
	holding := func(t *testing.T, f *sfFixture) (heldAccount, access.Principal, string) {
		storeHolding(t, f, "root@home", true, access.MethodPassword, access.MethodTOTP)
		h := storeHolding(t, f, "ann@home", false, access.MethodPassword, access.MethodTOTP, access.MethodRecoveryCode, access.MethodPasskey)
		return h, f.sessionPrincipal(t, h.u, f.now()), codeAt(h.secret, f.now())
	}
	// afterCount makes the Update after the next count panic: the commit
	// of the change a verified password or matched code backs.
	afterCount := func(hk *panicHooks, fs *faultStore) {
		hk.at.arm(func(context.Context) { panicNextUpdate(&hk.at, fs) })
	}
	// alice is a password user the next sign-in names, and its window.
	alice := func(t *testing.T, f *sfFixture) ratelimit.Attempt {
		return own(passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword))
	}
	signIn := func(t *testing.T, f *sfFixture, password string) {
		_, _ = f.svc.PasswordLogin(t.Context(), localClient, account.Credentials{Username: "alice@home", Password: masked.NewSecret(password)})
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
				_, _ = f.svc.CheckSetupToken(t.Context(), localClient, masked.NewSecret("not-the-token"))
			}
		}},
		{name: "a_change_breach_lookup_after_its_proof", breach: true, want: givenBack, arrange: func(t *testing.T, f *sfFixture, _ *faultStore, _ *panicHooks) (ratelimit.Attempt, func()) {
			alice := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
			pr := f.sessionPrincipal(t, alice, f.now())
			return own(alice), func() {
				_, _ = f.svc.SetPassword(t.Context(), localClient, pr, toPassword(goodPassword, acceptedPassword))
			}
		}},
		{name: "a_password_count_before_its_compare", want: failed, arrange: func(t *testing.T, f *sfFixture, _ *faultStore, hk *panicHooks) (ratelimit.Attempt, func()) {
			alice := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
			pr := f.sessionPrincipal(t, alice, f.now())
			return own(alice), func() {
				hk.at.arm(func(context.Context) { hk.at.disarm(); panic(injected("before verify")) })
				_, _ = f.svc.StepUpPassword(t.Context(), localClient, pr, masked.NewSecret(wrongPassword), "")
			}
		}},
		{name: "a_password_after_its_verified_compare", want: givenBack, arrange: func(t *testing.T, f *sfFixture, _ *faultStore, hk *panicHooks) (ratelimit.Attempt, func()) {
			alice := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
			pr := f.sessionPrincipal(t, alice, f.now())
			return own(alice), func() {
				hk.after.arm(func(context.Context) { hk.after.disarm(); panic(injected("after verify")) })
				_, _ = f.svc.StepUpPassword(t.Context(), localClient, pr, masked.NewSecret(goodPassword), "")
			}
		}},
		{name: "a_step_up_write_after_its_password", want: givenBack, arrange: func(t *testing.T, f *sfFixture, fs *faultStore, hk *panicHooks) (ratelimit.Attempt, func()) {
			alice := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
			pr := f.sessionPrincipal(t, alice, f.now())
			return own(alice), func() {
				afterCount(hk, fs)
				_, _ = f.svc.StepUpPassword(t.Context(), localClient, pr, masked.NewSecret(goodPassword), "")
			}
		}},
		{name: "a_password_removal_write_after_its_proof", want: givenBack, arrange: func(t *testing.T, f *sfFixture, fs *faultStore, hk *panicHooks) (ratelimit.Attempt, func()) {
			h, pr, _ := holding(t, f)
			return own(h.u), func() {
				afterCount(hk, fs)
				_, _ = f.svc.RemovePassword(t.Context(), localClient, pr, masked.NewSecret(goodPassword))
			}
		}},
		{name: "a_code_count_with_a_wrong_code", want: failed, arrange: func(t *testing.T, f *sfFixture, _ *faultStore, hk *panicHooks) (ratelimit.Attempt, func()) {
			h, pr, _ := holding(t, f)
			return own(h.u), func() {
				hk.at.arm(func(context.Context) { hk.at.disarm(); panic(injected("code counted")) })
				_, _ = f.svc.StepUpCode(t.Context(), localClient, pr, wrongCodeAt(h.secret, f.now()))
			}
		}},
		{name: "a_code_hook_after_an_unstaged_refusal", want: givenBack, arrange: func(t *testing.T, f *sfFixture, _ *faultStore, hk *panicHooks) (ratelimit.Attempt, func()) {
			h, pr, _ := holding(t, f)
			return own(h.u), func() {
				hk.at.arm(func(context.Context) { hk.at.disarm(); panic(injected("code counted")) })
				_, _ = f.svc.StepUpCode(t.Context(), localClient, pr, "abcdef")
			}
		}},
		{name: "a_code_count_with_a_matching_code", want: givenBack, arrange: func(t *testing.T, f *sfFixture, _ *faultStore, hk *panicHooks) (ratelimit.Attempt, func()) {
			h, pr, code := holding(t, f)
			return own(h.u), func() {
				hk.at.arm(func(context.Context) { hk.at.disarm(); panic(injected("code counted")) })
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
		{name: "a_step_up_by_both_with_a_wrong_code", want: failed, arrange: func(t *testing.T, f *sfFixture, _ *faultStore, hk *panicHooks) (ratelimit.Attempt, func()) {
			h, pr, _ := holding(t, f)
			return own(h.u), func() {
				hk.after.arm(func(context.Context) {
					hk.at.arm(func(context.Context) { hk.at.disarm(); panic(injected("code counted")) })
				})
				_, _ = f.svc.StepUpPassword(t.Context(), localClient, pr, masked.NewSecret(goodPassword), wrongCodeAt(h.secret, f.now()))
			}
		}},
		{name: "a_step_up_write_after_both", want: givenBack, arrange: func(t *testing.T, f *sfFixture, fs *faultStore, hk *panicHooks) (ratelimit.Attempt, func()) {
			h, pr, code := holding(t, f)
			return own(h.u), func() {
				hk.after.arm(func(context.Context) { afterCount(hk, fs) })
				_, _ = f.svc.StepUpPassword(t.Context(), localClient, pr, masked.NewSecret(goodPassword), code)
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
			e, err := f.svc.BeginTOTP(t.Context(), account.Client{}, pr)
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
		{name: "a_recovery_code_count_before_its_compare", want: failed, slots: 1, arrange: func(t *testing.T, f *sfFixture, _ *faultStore, hk *panicHooks) (ratelimit.Attempt, func()) {
			u, ticket, _ := recoveryTicket(t, f, clientAt(1))
			return ratelimit.Attempt{OmitIP: true, Account: ratelimit.StepKey(u.ID)}, func() {
				hk.at.arm(func(context.Context) { hk.at.disarm(); panic(injected("code counted")) })
				_, _ = f.svc.SignInWithRecoveryCode(t.Context(), clientAt(1), ticket, knownRecoveryShown)
			}
		}},
		{name: "a_recovery_code_clear_after_its_match", want: givenBack, slots: 1, arrange: func(t *testing.T, f *sfFixture, fs *faultStore, hk *panicHooks) (ratelimit.Attempt, func()) {
			u, ticket, _ := recoveryTicket(t, f, clientAt(1))
			return ratelimit.Attempt{OmitIP: true, Account: ratelimit.StepKey(u.ID)}, func() {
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
				c.IP = ratelimit.Rate{Limit: settleWindow, Window: time.Hour}
				c.Account = ratelimit.Rate{Limit: settleWindow, Window: time.Hour}
			}}
			o.hooks.BeforeVerify, o.hooks.CodeCounted, o.hooks.AfterVerify = hk.at.hook, hk.at.hook, hk.after.hook
			o.hooks.Admitted = hk.admitted.hook
			r := account.Rules{Registration: account.RegistrationOpen, RegistrationRights: plainRights, SetupTokenRequired: tokenless, RequireSecondFactor: tc.rule, HTTPSOrigin: testHTTPSOrigin}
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

// TestAdminLinkLookupPanicGivesBack pins that a panic in the admin link's
// read-only lookup, after its admission, gives back the attempt: the check
// counted nothing.
func TestAdminLinkLookupPanicGivesBack(t *testing.T) {
	t.Parallel()
	fs := newFaultStore()
	o := pwOptions{store: fs, limiter: func(c *ratelimit.Config) { c.IP = ratelimit.Rate{Limit: settleWindow, Window: time.Hour} }}
	o.hooks.Admitted = func(context.Context) {
		fs.onRead(func(name string) {
			if name == "TemporaryPasswordByUserID" {
				fs.onRead(nil)
				panic(injected("store"))
			}
		})
	}
	f, _, alice := adminLinkFixture(t, o, nil)
	secret := issueFor(t, f, socket, alice, account.TemporaryPasswordOptions{}).Password.Reveal()
	pending := f.pendingFor(t, "alice-sub")
	probe := ratelimit.Attempt{IP: ratelimit.IPKey(localClient.IP())}
	seedFailure(t, f.limiter, probe)
	mustPanicInjected(t, func() { _ = f.adminLink(t, localClient, pending, "alice@home", secret) })
	if got := settledAs(t, f.limiter, probe); got != givenBack {
		t.Errorf("the admin link's reservation settled as %q, want %q", got, givenBack)
	}
}

// TestAdminLinkTakesNoAllowanceSlot pins that an untrusted admin link takes
// no slot of the allowance, which bounds the failure records the store
// keeps: an admin link writes none, so a spent allowance refuses none of
// its tries, and its failures still count on the limiter.
func TestAdminLinkTakesNoAllowanceSlot(t *testing.T) {
	t.Parallel()
	f, _, alice := adminLinkFixture(t, pwOptions{edit: noTick, limiter: func(c *ratelimit.Config) {
		c.Account = ratelimit.Rate{Limit: 2, Window: time.Hour}
	}}, nil)
	secret := issueFor(t, f, socket, alice, account.TemporaryPasswordOptions{}).Password.Reveal()
	account.LeaveAllowance(f.svc, 0)
	attacker := f.pendingFor(t, "attacker-sub")
	for i := range 2 {
		if err := f.adminLink(t, localClient, attacker, "alice@home", wrongPassword); !errors.Is(err, account.ErrInvalidCredentials) {
			t.Fatalf("wrong secret %d with the allowance spent = %v, want ErrInvalidCredentials", i+1, err)
		}
	}
	var refused *ratelimit.RefusedError
	if err := f.adminLink(t, localClient, attacker, "alice@home", secret); !errors.As(err, &refused) || refused.Dimension == "untrusted" {
		t.Errorf("the third try on the identity = %v, want the limiter's refusal of its two failures", err)
	}
	if err := f.adminLink(t, localClient, f.pendingFor(t, "alice-sub"), "alice@home", secret); err != nil {
		t.Errorf("alice's own link with the allowance spent = %v, want linked", err)
	}
	if got := account.AllowanceUsed(f.svc); got != account.MaxUntrustedCounts {
		t.Errorf("untrusted slots taken = %d, want %d: the links took none and gave none back", got, account.MaxUntrustedCounts)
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
