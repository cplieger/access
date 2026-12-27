package account_test

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/ratelimit"
	"github.com/cplieger/access/totp"
)

// raiseDevices raises name's stored DeviceGeneration by one, as an admin
// code issued with the answer second_factor or everything does, so every
// device cookie sealed before it counts as none.
func raiseDevices(t testing.TB, s account.Store, name string) {
	t.Helper()
	ctx := context.WithoutCancel(t.Context())
	u, found, err := s.UserByUsername(ctx, name)
	if err != nil || !found {
		t.Fatalf("UserByUsername(%s) = %t, %v", name, found, err)
	}
	u.DeviceGeneration++
	if err := s.UpdateUser(ctx, u); err != nil {
		t.Fatalf("UpdateUser: %v", err)
	}
}

// TestOldBrowserGuessesCountUntrusted pins what a raise takes from a lost
// device: its wrong guesses count in the person's untrusted context, which
// anyone with the name already reaches, never in the trusted one its cookie
// earned before.
func TestOldBrowserGuessesCountUntrusted(t *testing.T) {
	t.Parallel()
	for _, raised := range []bool{false, true} {
		t.Run(map[bool]string{false: "control", true: "raised"}[raised], func(t *testing.T) {
			t.Parallel()
			p := newPW(t, pwOptions{})
			passwordUser(t, p.mem, p.hasher, "alice", goodPassword)
			c := clientAt(1)
			c.Device = p.deviceCookie(t, clientAt(1), "alice", goodPassword)
			if raised {
				raiseDevices(t, p.mem, "alice")
			}
			if _, err := p.login(t.Context(), c, "alice", wrongPassword); !errors.Is(err, account.ErrInvalidCredentials) {
				t.Fatalf("a wrong password = %v, want ErrInvalidCredentials", err)
			}
			trusted, _ := failureOf(t, p.mem, p.svc, "alice", access.MethodPassword, true)
			untrusted, _ := failureOf(t, p.mem, p.svc, "alice", access.MethodPassword, false)
			if want := map[bool]int{false: 1, true: 0}[raised]; trusted.Count != want || untrusted.Count != 1-want {
				t.Errorf("trusted count %d, untrusted count %d; want %d and %d", trusted.Count, untrusted.Count, want, 1-want)
			}
		})
	}
}

// TestRaisedGenerationMakesEveryBrowserNew pins the compare at step 1's
// known-browser read through Rules.RequireSecondFactor, under which only a
// known browser may enrol a first factor.
func TestRaisedGenerationMakesEveryBrowserNew(t *testing.T) {
	t.Parallel()
	f := newSF(t, account.Rules{}, pwOptions{})
	passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
	old := f.deviceCookie(t, clientAt(1), "alice", goodPassword)
	c := clientAt(2)
	c.Device = old
	f.set(account.Rules{RequireSecondFactor: true, HTTPSOrigin: testHTTPSOrigin})
	out, err := f.step1(t.Context(), c, "alice", goodPassword)
	pending(t, out, err, account.NextEnrol, access.MethodTOTP, access.MethodPasskey)

	raiseDevices(t, f.mem, "alice")
	if out, err = f.step1(t.Context(), c, "alice", goodPassword); !errors.Is(err, account.ErrEnrolNeedsKnownDevice) {
		t.Fatalf("the old browser after a raise = %+v, %v, want ErrEnrolNeedsKnownDevice", out.Pending, err)
	}
	f.set(account.Rules{})
	in, err := f.login(t.Context(), c, "alice", goodPassword)
	if err != nil || in.DeviceCookie.IsZero() {
		t.Fatalf("a sign-in after the raise = %v (cookie %t), want one with a device cookie", err, !in.DeviceCookie.IsZero())
	}
	c.Device = in.DeviceCookie
	f.set(account.Rules{RequireSecondFactor: true, HTTPSOrigin: testHTTPSOrigin})
	out, err = f.step1(t.Context(), c, "alice", goodPassword)
	pending(t, out, err, account.NextEnrol, access.MethodTOTP, access.MethodPasskey)
}

// TestRaiseBetweenAdmissionAndWrite pins where each compare runs: in the
// read or write that decides its step, so a raise after a step's admission,
// trusted or not, ends that step and a count committed before it stays.
func TestRaiseBetweenAdmissionAndWrite(t *testing.T) {
	t.Parallel()
	known := func(t *testing.T, f *sfFixture) account.Client {
		t.Helper()
		c := clientAt(1)
		c.Device = f.knownDevice("alice")
		return c
	}
	noTrustedCount := func(t *testing.T, f *sfFixture, m access.Method) {
		t.Helper()
		if rec, _ := failureOf(t, f.mem, f.svc, "alice", m, true); rec.Count != 0 {
			t.Errorf("trusted %s record = %+v, want no count", m, rec)
		}
	}
	for _, trusted := range []bool{true, false} {
		for _, at := range []string{"after_the_admission", "after_the_count"} {
			t.Run(map[bool]string{true: "step_1_", false: "untrusted_step_1_"}[trusted]+at, func(t *testing.T) {
				t.Parallel()
				var hk armed
				o := pwOptions{}
				if at == "after_the_admission" {
					o.hooks.Admitted = hk.hook
				} else {
					o.hooks.BeforeVerify = hk.hook
				}
				f := newSF(t, account.Rules{}, o)
				u := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
				sealTOTP(t, f.mem, f.sealer, u)
				c := clientAt(1)
				if trusted {
					c = known(t, f)
				}
				hk.arm(func(context.Context) { raiseDevices(t, f.mem, "alice") })
				out, err := f.step1(t.Context(), c, "alice", goodPassword)
				hk.disarm()
				if !errors.Is(err, account.ErrInvalidCredentials) || out.Pending != nil || !out.SignedIn.Token.IsZero() || !out.SignedIn.DeviceCookie.IsZero() {
					t.Fatalf("step 1 across a raise = %+v, %v; want ErrInvalidCredentials with no ticket, session or cookie", out, err)
				}
				want := map[string]int{"after_the_admission": 0, "after_the_count": 1}[at]
				if rec, _ := failureOf(t, f.mem, f.svc, "alice", access.MethodPassword, trusted); rec.Count != want {
					t.Errorf("password record (trusted %t) = %+v, want count %d", trusted, rec, want)
				}
			})
		}
	}
	t.Run("later_step_after_step_1", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, account.Rules{}, pwOptions{})
		u := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
		secret := sealTOTP(t, f.mem, f.sealer, u)
		c := known(t, f)
		out, err := f.step1(t.Context(), c, "alice", goodPassword)
		ticket := pending(t, out, err, account.NextSecondFactor, access.MethodTOTP).Ticket
		raiseDevices(t, f.mem, "alice")
		if _, err := f.svc.SignInWithCode(t.Context(), c, ticket, access.NewSecret(codeNow(secret))); !errors.Is(err, access.ErrTokenInvalid) {
			t.Fatalf("the code step after a raise = %v, want access.ErrTokenInvalid", err)
		}
		if _, live := account.TicketOf(f.svc, ticket); live {
			t.Error("the ticket outlived the raise")
		}
		for _, trusted := range []bool{true, false} {
			if _, found := failureOf(t, f.mem, f.svc, "alice", access.MethodTOTP, trusted); found {
				t.Errorf("a TOTP record (trusted %t) was written", trusted)
			}
		}
	})
	t.Run("recovery_code_step_after_step_1", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, secondFactorRule(true), pwOptions{})
		u := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
		storeKnownRecoveryCode(t, f, u)
		c := known(t, f)
		out, err := f.step1(t.Context(), c, "alice", goodPassword)
		ticket := pending(t, out, err, account.NextSecondFactor, access.MethodRecoveryCode).Ticket
		raiseDevices(t, f.mem, "alice")
		reserved := f.counted.reserved.Load()
		if _, err := f.svc.SignInWithRecoveryCode(t.Context(), c, ticket, access.NewSecret(knownRecoveryShown)); !errors.Is(err, access.ErrTokenInvalid) {
			t.Fatalf("the recovery-code step after a raise = %v, want access.ErrTokenInvalid", err)
		}
		if got := f.counted.reserved.Load() - reserved; got != 0 {
			t.Errorf("the step reserved %d hash permits after the raise, want none: the compare runs right after the admission", got)
		}
		for _, trusted := range []bool{true, false} {
			if _, found := failureOf(t, f.mem, f.svc, "alice", access.MethodRecoveryCode, trusted); found {
				t.Errorf("a recovery-code record (trusted %t) was written", trusted)
			}
		}
	})
	for _, trusted := range []bool{true, false} {
		t.Run(map[bool]string{true: "later_step_after_its_count", false: "untrusted_later_step_after_its_count"}[trusted], func(t *testing.T) {
			t.Parallel()
			var hk armed
			o := pwOptions{}
			o.hooks.CodeCounted = hk.hook
			f := newSF(t, account.Rules{}, o)
			u := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
			secret := sealTOTP(t, f.mem, f.sealer, u)
			c := clientAt(1)
			if trusted {
				c = known(t, f)
			}
			out, err := f.step1(t.Context(), c, "alice", goodPassword)
			ticket := pending(t, out, err, account.NextSecondFactor, access.MethodTOTP).Ticket
			hk.arm(func(context.Context) { raiseDevices(t, f.mem, "alice") })
			in, err := f.svc.SignInWithCode(t.Context(), c, ticket, access.NewSecret(codeNow(secret)))
			hk.disarm()
			if !errors.Is(err, access.ErrTokenInvalid) || !in.SignedIn.Token.IsZero() {
				t.Fatalf("the code step across a raise = %v (session %t), want access.ErrTokenInvalid and none", err, !in.SignedIn.Token.IsZero())
			}
			if _, live := account.TicketOf(f.svc, ticket); live {
				t.Error("the ticket outlived the raise")
			}
		})
	}
	// A session's own checks: the raise lands after ownCheck trusted the
	// cookie, so the count's write, or the success write, ends that trust.
	t.Run("password_step_up", func(t *testing.T) {
		t.Parallel()
		var hk armed
		o := pwOptions{}
		o.hooks.Admitted = hk.hook
		f := newSF(t, account.Rules{}, o)
		u := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
		pr := f.sessionPrincipal(t, u, time.Now().Add(-time.Hour))
		c := known(t, f)
		hk.arm(func(context.Context) { raiseDevices(t, f.mem, "alice") })
		_, err := f.svc.StepUpPassword(t.Context(), c, pr, access.NewSecret(goodPassword))
		hk.disarm()
		if !errors.Is(err, account.ErrInvalidCredentials) {
			t.Fatalf("StepUpPassword across a raise = %v, want ErrInvalidCredentials", err)
		}
		noTrustedCount(t, f, access.MethodPassword)
	})
	// StepUpCode reads the user again before its admission, so the raise
	// lands as the count's Update starts, before the count, from a browser
	// the account trusts or one it does not: no failure record either way.
	for _, from := range []string{"trusted", "untrusted"} {
		t.Run("code_step_up_"+from, func(t *testing.T) {
			t.Parallel()
			fs := newFaultStore()
			f := newSF(t, account.Rules{}, pwOptions{store: fs})
			u := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
			secret := sealTOTP(t, f.mem, f.sealer, u)
			pr := f.sessionPrincipal(t, u, time.Now().Add(-time.Hour))
			c := clientAt(1)
			if from == "trusted" {
				c = known(t, f)
			}
			var fired atomic.Bool
			fs.onUpdate(func(context.Context, int) {
				if fired.CompareAndSwap(false, true) {
					raiseDevices(t, f.mem, "alice")
				}
			})
			if _, err := f.svc.StepUpCode(t.Context(), c, pr, access.NewSecret(codeNow(secret))); codeReason(err) != account.ReasonCodeInvalid || !fired.Load() {
				t.Fatalf("StepUpCode across a raise = %v, want the code refused", err)
			}
			for _, trusted := range []bool{true, false} {
				if _, found := failureOf(t, f.mem, f.svc, "alice", access.MethodTOTP, trusted); found {
					t.Errorf("a TOTP record (trusted %t) was written", trusted)
				}
			}
		})
	}
	t.Run("code_step_up_after_its_count", func(t *testing.T) {
		t.Parallel()
		var hk armed
		o := pwOptions{}
		o.hooks.CodeCounted = hk.hook
		f := newSF(t, account.Rules{}, o)
		u := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
		secret := sealTOTP(t, f.mem, f.sealer, u)
		pr := f.sessionPrincipal(t, u, time.Now().Add(-time.Hour))
		c := known(t, f)
		storeFailure(t, f.mem, f.svc, account.FailureCount{Method: access.MethodTOTP, Trusted: true, Count: 3}, "alice")
		hk.arm(func(context.Context) { raiseDevices(t, f.mem, "alice") })
		_, err := f.svc.StepUpCode(t.Context(), c, pr, access.NewSecret(codeNow(secret)))
		hk.disarm()
		if codeReason(err) != account.ReasonCodeInvalid {
			t.Fatalf("StepUpCode across a raise after its count = %v, want the code refused", err)
		}
		if rec, _ := failureOf(t, f.mem, f.svc, "alice", access.MethodTOTP, true); rec.Count != 4 {
			t.Errorf("trusted TOTP record = %+v, want its count kept at 4, not reset", rec)
		}
	})
}

// TestStepUpLockReadAfterRaise pins step-up's lock read, before the limiter
// and the count, under the user's stored generation: after a raise an old
// browser's step-up reads the untrusted record, not its trusted lock.
func TestStepUpLockReadAfterRaise(t *testing.T) {
	t.Parallel()
	for _, m := range []access.Method{access.MethodPassword, access.MethodTOTP} {
		for _, raised := range []bool{false, true} {
			t.Run(string(m)+map[bool]string{false: "_control", true: "_raised"}[raised], func(t *testing.T) {
				t.Parallel()
				fs := newFaultStore()
				f := newSF(t, account.Rules{}, pwOptions{store: fs})
				u := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
				var secret []byte
				if m == access.MethodTOTP {
					secret = sealTOTP(t, f.mem, f.sealer, u)
				}
				c := clientAt(1)
				c.Device = f.limiter.DeviceCookie(ratelimit.UserKey(u.ID), 0, access.Secret{})
				storeFailure(t, f.mem, f.svc, account.FailureCount{Method: m, Trusted: true, Count: account.FailureCap, Locked: true, LockedAt: time.Now()}, "alice")
				if raised {
					raiseDevices(t, f.mem, "alice")
				}
				stored, _, err := f.mem.UserByID(t.Context(), u.ID)
				if err != nil {
					t.Fatalf("UserByID: %v", err)
				}
				pr := f.sessionPrincipal(t, stored, time.Now().Add(-time.Hour))
				updates := fs.updates.Load()
				if m == access.MethodPassword {
					_, err = f.svc.StepUpPassword(t.Context(), c, pr, access.NewSecret(goodPassword))
				} else {
					_, err = f.svc.StepUpCode(t.Context(), c, pr, access.NewSecret(codeNow(secret)))
				}
				if (err == nil) != raised {
					t.Errorf("step-up by %s with the trusted record locked = %v; want a refusal only while the cookie is current", m, err)
				}
				if n := fs.updates.Load() - updates; !raised && n != 0 {
					t.Errorf("the refused step-up ran %d Updates, want none: the lock read refuses before the count", n)
				}
			})
		}
	}
}

// TestOldGenerationCookieGoesOnAsNewDevice pins the known-browser read's
// compare through the hash share the sign-in verifies on: a new device's
// is the anonymous one.
func TestOldGenerationCookieGoesOnAsNewDevice(t *testing.T) {
	t.Parallel()
	for _, raised := range []bool{false, true} {
		t.Run(map[bool]string{false: "control", true: "raised"}[raised], func(t *testing.T) {
			t.Parallel()
			p := newPW(t, pwOptions{})
			alice := passwordUser(t, p.mem, p.hasher, "alice", goodPassword)
			c := clientAt(1)
			c.Device = p.limiter.DeviceCookie(ratelimit.UserKey(alice.ID), 0, access.Secret{})
			if raised {
				raiseDevices(t, p.mem, "alice")
			}
			before := p.counted.anonymous.Load()
			if _, err := p.login(t.Context(), c, "alice", goodPassword); err != nil {
				t.Fatalf("alice's sign-in = %v", err)
			}
			if got, want := p.counted.anonymous.Load()-before, map[bool]int64{false: 0, true: 1}[raised]; got != want {
				t.Errorf("anonymous permits = %d, want %d: a cookie sealed before the raise is a new device's", got, want)
			}
		})
	}
}

func TestRaiseEndsPendingEnrolment(t *testing.T) {
	t.Parallel()
	for _, right := range []bool{false, true} {
		t.Run(map[bool]string{false: "wrong_code", true: "right_code"}[right], func(t *testing.T) {
			t.Parallel()
			f := newSF(t, secondFactorRule(true), pwOptions{})
			passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
			c := clientAt(1)
			c.Device = f.knownDevice("alice")
			ticket, secret := enrolmentBegun(t, f, c)
			raiseDevices(t, f.mem, "alice")
			code := wrongCodeAt(secret, f.now())
			if right {
				code = codeAt(secret, f.now())
			}
			if _, err := f.svc.PendingTOTPFinish(t.Context(), c, ticket, access.NewSecret(code)); !errors.Is(err, access.ErrTokenInvalid) {
				t.Fatalf("the enrolment finish after a raise = %v, want access.ErrTokenInvalid", err)
			}
			if _, live := account.TicketOf(f.svc, ticket); live {
				t.Error("the ticket outlived the raise")
			}
		})
	}
}

func TestEnrolmentFinishOrder(t *testing.T) {
	t.Parallel()
	t.Run("request_charge_first", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, secondFactorRule(true), pwOptions{limiter: func(c *ratelimit.Config) { c.Request = ratelimit.Rate{Limit: 1, Window: time.Hour} }})
		passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
		c := clientAt(1)
		c.Device = f.knownDevice("alice")
		ticket, secret := enrolmentBegun(t, f, c)
		raiseDevices(t, f.mem, "alice")
		_, err := f.svc.PendingTOTPFinish(t.Context(), c, ticket, access.NewSecret(codeAt(secret, f.now())))
		if re, limited := errors.AsType[*ratelimit.RefusedError](err); !limited || re.Dimension != "request" {
			t.Errorf("a stale finish with the request budget spent = %v, want the request dimension's *ratelimit.RefusedError", err)
		}
		if !live(f, ticket) {
			t.Error("the request charge's refusal ended the ticket")
		}
	})
	t.Run("refused_codes_hand_the_attempt_back", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, secondFactorRule(true), pwOptions{limiter: ipLimit(1)})
		passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
		c := clientAt(1)
		c.Device = f.knownDevice("alice")
		ticket, secret := enrolmentBegun(t, f, c)
		if _, err := f.svc.PendingTOTPFinish(t.Context(), c, ticket, access.NewSecret(wrongCodeAt(secret, f.now()))); !errors.Is(err, account.ErrCodeInvalid) {
			t.Fatalf("a wrong code = %v, want ErrCodeInvalid", err)
		}
		_, err := f.svc.PendingTOTPFinish(t.Context(), c, ticket, access.NewSecret("12345"))
		if _, malformed := errors.AsType[*account.MalformedError](err); !malformed {
			t.Fatalf("a malformed code = %v, want a *MalformedError", err)
		}
		if out, err := f.svc.PendingTOTPFinish(t.Context(), c, ticket, access.NewSecret(codeAt(secret, f.now()))); err != nil || out.SignedIn.Token.IsZero() {
			t.Errorf("the right code after two refused ones, with one attempt per IP = %v (session %t), want a sign-in", err, !out.SignedIn.Token.IsZero())
		}
	})
	t.Run("refused_codes_keep_earlier_failures", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			code    func(secret []byte, at time.Time) string
			refused func(error) bool
			name    string
		}{
			{name: "wrong_code", code: wrongCodeAt, refused: func(err error) bool { return errors.Is(err, account.ErrCodeInvalid) }},
			{name: "malformed_code", code: func([]byte, time.Time) string { return "12345" }, refused: func(err error) bool {
				m, malformed := errors.AsType[*account.MalformedError](err)
				return malformed && m.Field == "code"
			}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				f := newSF(t, secondFactorRule(true), pwOptions{limiter: func(c *ratelimit.Config) { c.Device = ratelimit.Rate{Limit: 3, Window: time.Hour} }})
				passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
				c := clientAt(1)
				c.Device = f.knownDevice("alice")
				f.failN(t, c, "alice", 2)
				ticket, secret := enrolmentBegun(t, f, c)
				if _, err := f.svc.PendingTOTPFinish(t.Context(), c, ticket, access.NewSecret(tc.code(secret, f.now()))); !tc.refused(err) {
					t.Fatalf("the finish = %v, want the %s refused", err, tc.name)
				}
				f.failN(t, c, "alice", 1)
				_, err := f.step1(t.Context(), c, "alice", wrongPassword)
				if re, limited := errors.AsType[*ratelimit.RefusedError](err); !limited || re.Dimension != "device" {
					t.Errorf("the fourth wrong password, after a refused finish = %v, want the device dimension's *ratelimit.RefusedError", err)
				}
			})
		}
	})
}

// enrolmentBegun is alice's password step 1 from c under a second-factor
// rule, then PendingTOTPBegin on its enrolment ticket: the ticket and the
// secret drawn.
func enrolmentBegun(t *testing.T, f *sfFixture, c account.Client) (access.Secret, []byte) {
	t.Helper()
	out, err := f.step1(t.Context(), c, "alice", goodPassword)
	ticket := pending(t, out, err, account.NextEnrol, access.MethodTOTP, access.MethodPasskey).Ticket
	e, err := f.svc.PendingTOTPBegin(t.Context(), c, ticket)
	if err != nil {
		t.Fatalf("PendingTOTPBegin = %v", err)
	}
	return ticket, secretOf(t, account.TOTPEnrolment{Text: e.Text})
}

func TestStaleStepReleasesItsReservation(t *testing.T) {
	t.Parallel()
	f := newSF(t, account.Rules{}, pwOptions{limiter: ipLimit(1)})
	u := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
	secret := sealTOTP(t, f.mem, f.sealer, u)
	c := clientAt(1)
	c.Device = f.knownDevice("alice")
	out, err := f.step1(t.Context(), c, "alice", goodPassword)
	ticket := pending(t, out, err, account.NextSecondFactor, access.MethodTOTP).Ticket
	raiseDevices(t, f.mem, "alice")
	if _, err := f.svc.SignInWithCode(t.Context(), c, ticket, access.NewSecret(codeNow(secret))); !errors.Is(err, access.ErrTokenInvalid) {
		t.Fatalf("the code step after a raise = %v, want access.ErrTokenInvalid", err)
	}
	out, err = f.step1(t.Context(), c, "alice", goodPassword)
	pending(t, out, err, account.NextSecondFactor, access.MethodTOTP)
}

// TestRaiseBeforeTheCodeCount pins the count's own recheck at a later step:
// the raise lands as the count's Update starts, after the admission's read.
func TestRaiseBeforeTheCodeCount(t *testing.T) {
	t.Parallel()
	fs := newFaultStore()
	f := newSF(t, account.Rules{}, pwOptions{store: fs})
	u := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
	secret := sealTOTP(t, f.mem, f.sealer, u)
	c := clientAt(1)
	c.Device = f.knownDevice("alice")
	out, err := f.step1(t.Context(), c, "alice", goodPassword)
	ticket := pending(t, out, err, account.NextSecondFactor, access.MethodTOTP).Ticket
	var fired atomic.Bool
	fs.onUpdate(func(context.Context, int) {
		if fired.CompareAndSwap(false, true) {
			raiseDevices(t, f.mem, "alice")
		}
	})
	if _, err := f.svc.SignInWithCode(t.Context(), c, ticket, access.NewSecret(codeNow(secret))); !errors.Is(err, access.ErrTokenInvalid) || !fired.Load() {
		t.Fatalf("the code step across a raise = %v, want access.ErrTokenInvalid", err)
	}
	for _, trusted := range []bool{true, false} {
		if _, found := failureOf(t, f.mem, f.svc, "alice", access.MethodTOTP, trusted); found {
			t.Errorf("a TOTP record (trusted %t) was written", trusted)
		}
	}
}

func TestOwnCheckAdmitsOnTheStoredUser(t *testing.T) {
	t.Parallel()
	for _, op := range []string{"step_up", "password_change", "removal"} {
		t.Run(op, func(t *testing.T) {
			t.Parallel()
			f := newSF(t, secondFactorRule(false), pwOptions{})
			h := storeHolding(t, f, "alice", false, access.MethodPassword)
			c := clientAt(1)
			if op == "removal" {
				addPasskey(t, f.mem, h.u, f.rp.ID())
				c = localClient
			}
			c.Device = f.knownDevice("alice")
			pr := f.sessionPrincipal(t, h.u, time.Now())
			raiseDevices(t, f.mem, "alice")
			var err error
			switch op {
			case "step_up":
				_, err = f.svc.StepUpPassword(t.Context(), c, pr, access.NewSecret(wrongPassword))
			case "password_change":
				_, err = f.svc.SetPassword(t.Context(), c, pr, access.NewSecret(wrongPassword), access.NewSecret(newPassword))
			default:
				_, err = f.svc.RemovePassword(t.Context(), c, pr, access.NewSecret(wrongPassword))
			}
			if !errors.Is(err, account.ErrInvalidCredentials) {
				t.Fatalf("%s with a wrong password after a raise = %v, want ErrInvalidCredentials", op, err)
			}
			trusted, _ := failureOf(t, f.mem, f.svc, "alice", access.MethodPassword, true)
			untrusted, _ := failureOf(t, f.mem, f.svc, "alice", access.MethodPassword, false)
			if trusted.Count != 0 || untrusted.Count != 1 {
				t.Errorf("trusted count %d, untrusted count %d; want 0 and 1", trusted.Count, untrusted.Count)
			}
		})
	}
}

// TestOwnSecretCheckAcrossARaise raises the generation after an own-secret
// check's admission, from a browser it does not trust: the check is refused
// at its deciding write, which makes none of its changes (a raise between a
// step's admission and its write ends that step). Raised before the call,
// after the principal was read (removal_older_principal), the check is
// admitted under the new generation, is done, and its cookie seals that
// generation.
func TestOwnSecretCheckAcrossARaise(t *testing.T) {
	t.Parallel()
	for _, op := range []string{"password_step_up", "code_step_up", "password_change", "removal", "removal_older_principal"} {
		t.Run(op, func(t *testing.T) {
			t.Parallel()
			var hk armed
			o := pwOptions{}
			if op == "code_step_up" {
				o.hooks.CodeCounted = hk.hook
			} else {
				o.hooks.Admitted = hk.hook
			}
			f := newSF(t, secondFactorRule(false), o)
			h := storeHolding(t, f, "alice", false, access.MethodPassword)
			c := clientAt(1)
			var secret []byte
			switch op {
			case "code_step_up":
				secret = sealTOTP(t, f.mem, f.sealer, h.u)
			case "removal", "removal_older_principal":
				addPasskey(t, f.mem, h.u, f.rp.ID())
				c = localClient
			}
			pr := f.sessionPrincipal(t, h.u, time.Now())
			raise := func(context.Context) { raiseDevices(t, f.mem, "alice") }
			if op == "removal_older_principal" {
				raise(t.Context())
			} else {
				hk.arm(raise)
			}
			var (
				is  account.Issued
				err error
			)
			switch op {
			case "password_step_up":
				is, err = f.svc.StepUpPassword(t.Context(), c, pr, access.NewSecret(goodPassword))
			case "code_step_up":
				is, err = f.svc.StepUpCode(t.Context(), c, pr, access.NewSecret(codeNow(secret)))
			case "password_change":
				var set account.PasswordSet
				set, err = f.svc.SetPassword(t.Context(), c, pr, access.NewSecret(goodPassword), access.NewSecret(newPassword))
				is = set.Issued
			default:
				is, err = f.svc.RemovePassword(t.Context(), c, pr, access.NewSecret(goodPassword))
			}
			hk.disarm()
			if op != "removal_older_principal" {
				want := account.ErrInvalidCredentials
				if op == "code_step_up" {
					want = account.ErrCodeInvalid
				}
				if !errors.Is(err, want) || !is.DeviceCookie.IsZero() {
					t.Fatalf("%s admitted before a raise = %+v, %v; want %v and no cookie", op, is, err, want)
				}
				if stored := storedUser(t, f.mem, h.u.ID); !stored.PasswordHash.Equal(h.u.PasswordHash) {
					t.Errorf("%s admitted before a raise changed the password", op)
				}
				return
			}
			if err != nil {
				t.Fatalf("%s after a raise = %v, want it done", op, err)
			}
			if id, generation, ok := f.limiter.KnownBrowser(is.DeviceCookie); id != h.u.ID || generation != 1 || !ok {
				t.Errorf("the returned cookie seals (%d, %d, %t), want (%d, 1, true)", id, generation, ok, h.u.ID)
			}
		})
	}
}

// TestTrustedProofSettlesPastTheRequest ends the request with the work a
// trusted session's right code backs, under a store that honours each
// read's context, so only a recheck under the settle's own context spends
// the code.
func TestTrustedProofSettlesPastTheRequest(t *testing.T) {
	t.Parallel()
	for _, op := range []string{"regenerate_recovery_code", "replace_totp"} {
		t.Run(op, func(t *testing.T) {
			t.Parallel()
			fs := newFaultStore()
			fs.honourCtx.Store(true)
			stop := &derivationStop{ended: true}
			f := newSF(t, account.Rules{}, pwOptions{store: fs, hooks: account.Hooks{WrapHasher: stop.wrap}})
			u := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
			secret := sealTOTP(t, f.mem, f.sealer, u)
			c := clientAt(1)
			c.Device = f.knownDevice("alice")
			at := f.now()
			pr := f.sessionPrincipal(t, u, at)
			var err error
			if op == "regenerate_recovery_code" {
				storeRecoveryCode(t, f.mem, u)
				_, err = f.svc.RegenerateRecoveryCode(stop.arm(t), c, pr, account.ProofCode(access.NewSecret(codeAt(secret, at))))
			} else {
				e, beginErr := f.svc.BeginTOTP(t.Context(), pr)
				if beginErr != nil {
					t.Fatalf("BeginTOTP = %v", beginErr)
				}
				in := account.TOTPFinish{Ticket: e.Ticket, Code: access.NewSecret(codeAt(secretOf(t, e), at)), CurrentCode: access.NewSecret(codeAt(secret, at))}
				_, err = f.svc.FinishTOTP(stop.arm(t), c, pr, in)
			}
			stop.disarm()
			if !errors.Is(err, access.ErrHashBusy) {
				t.Fatalf("%s with the request ended after a right code = %v, want access.ErrHashBusy", op, err)
			}
			if got := storedTOTP(t, f.mem, u).LastStep; got != totp.Step(at) {
				t.Errorf("LastStep = %d, want %d: the verified code was not spent (RFC 6238 §5.2)", got, totp.Step(at))
			}
		})
	}
}
