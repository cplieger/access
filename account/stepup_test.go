package account_test

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/internal/failreason"
	"github.com/cplieger/access/ratelimit"
	"github.com/cplieger/go/core/masked"
)

// signedInVia stores a full session of u whose AuthMethod is method,
// signed in now, and returns its principal and token.
func (f *fixture) signedInVia(t testing.TB, u *access.User, method access.Method) (access.Principal, masked.Secret) {
	t.Helper()
	now := time.Now()
	return f.principalOf(t, &access.Session{
		ID: newSessionID(t), UserID: u.ID,
		AuthMethod: method, CreatedAt: now, LastActivity: now, AuthTime: now,
	})
}

func (p *pwFixture) stepUp(ctx context.Context, c account.Client, pr access.Principal, pw string) (account.Issued, error) {
	return p.svc.StepUpPassword(ctx, c, pr, masked.NewSecret(pw), "")
}

// failStepUps makes n wrong step-ups of pr from c and requires each to be
// ErrInvalidCredentials.
func (p *pwFixture) failStepUps(t *testing.T, c account.Client, pr access.Principal, n int) {
	t.Helper()
	for range n {
		if _, err := p.stepUp(t.Context(), c, pr, wrongPassword); !errors.Is(err, account.ErrInvalidCredentials) {
			t.Fatalf("wrong step-up = %v, want ErrInvalidCredentials", err)
		}
	}
}

func TestStepUpPassword(t *testing.T) {
	t.Parallel()
	t.Run("rotates_and_resets", func(t *testing.T) {
		t.Parallel()
		p := newPW(t, pwOptions{})
		u := passwordUser(t, p.mem, p.hasher, "alice@home", goodPassword)
		pr, oldToken := p.signedInVia(t, u, access.MethodPasskey)
		p.failStepUps(t, localClient, pr, 3)
		if rec, _ := record(t, p.mem, p.svc, "alice@home"); rec.Count != 3 {
			t.Fatalf("untrusted record after three wrong step-ups = %+v, want count 3", rec)
		}
		before := time.Now()
		is, err := p.stepUp(t.Context(), localClient, pr, goodPassword)
		if err != nil {
			t.Fatalf("StepUpPassword = %v, want a rotation", err)
		}
		if is.Token.IsZero() || is.DeviceCookie.IsZero() {
			t.Errorf("Issued token zero %t, device cookie zero %t; want both set", is.Token.IsZero(), is.DeviceCookie.IsZero())
		}
		if is.Session.ID != pr.SessionID || is.Session.AuthMethod != access.MethodPassword || is.Session.AuthTime.Before(before) {
			t.Errorf("Issued.Session = %+v, want session %s with AuthMethod password and AuthTime from now", is.Session, pr.SessionID)
		}
		if _, err := p.authenticate(t.Context(), oldToken); err == nil {
			t.Error("the pre-rotation token still authenticates")
		}
		next, err := p.authenticate(t.Context(), is.Token)
		if err != nil {
			t.Fatalf("the rotated token = %v, want a principal", err)
		}
		if next.SessionID != pr.SessionID || next.Method != access.MethodPassword || !next.AuthTime.Equal(is.Session.AuthTime) {
			t.Errorf("rotated principal = %+v, want session %s re-proved by password at %v", next, pr.SessionID, is.Session.AuthTime)
		}
		if rec, found := record(t, p.mem, p.svc, "alice@home"); found {
			t.Errorf("record = %+v after the step-up, want none", rec)
		}
		up := eventsOf(p.events, account.EventSteppedUp)
		want := account.EventActor{SessionID: pr.SessionID, UserID: u.ID}
		if len(up) != 1 || up[0].UserID != u.ID || up[0].Method != access.MethodPassword || up[0].Actor != want ||
			len(up[0].SessionIDs) != 1 || up[0].SessionIDs[0] != pr.SessionID {
			t.Errorf("EventSteppedUp = %+v, want one for alice's session %s by password", up, pr.SessionID)
		}
		cookie := localClient
		cookie.Device = is.DeviceCookie
		if _, err := p.stepUp(t.Context(), cookie, next, wrongPassword); !errors.Is(err, account.ErrInvalidCredentials) {
			t.Fatalf("wrong step-up with the issued device cookie = %v", err)
		}
		if n := triesOn(t, p.mem, is.DeviceCookie); n != 1 {
			t.Errorf("tries on the browser after a wrong step-up with the issued cookie = %d, want 1", n)
		}
	})
	t.Run("wrong_password_keeps_session", func(t *testing.T) {
		t.Parallel()
		p := newPW(t, pwOptions{})
		u := passwordUser(t, p.mem, p.hasher, "alice@home", goodPassword)
		pr, token := p.signedInVia(t, u, access.MethodPasskey)
		if _, err := p.stepUp(t.Context(), localClient, pr, wrongPassword); !errors.Is(err, account.ErrInvalidCredentials) || failreason.Of(err) != "" {
			t.Fatalf("wrong step-up = %v, reason %q; want ErrInvalidCredentials with no reason", err, failreason.Of(err))
		}
		again, err := p.authenticate(t.Context(), token)
		if err != nil || again.Method != access.MethodPasskey || !again.AuthTime.Equal(pr.AuthTime) {
			t.Errorf("session after a wrong step-up = %+v, %v; want it unchanged", again, err)
		}
		if got := eventsOf(p.events, account.EventSteppedUp); len(got) != 0 {
			t.Errorf("EventSteppedUp after a wrong step-up = %v, want none", got)
		}
	})
	t.Run("locked_refuses_right_password", func(t *testing.T) {
		t.Parallel()
		p := newPW(t, pwOptions{})
		u := passwordUser(t, p.mem, p.hasher, "alice@home", goodPassword)
		pr, _ := p.signedInVia(t, u, access.MethodPasskey)
		seedLock(t, p.mem, p.svc, "alice@home", false)
		zero := p.counted.zeroCompared()
		_, err := p.stepUp(t.Context(), localClient, pr, goodPassword)
		if !errors.Is(err, account.ErrInvalidCredentials) || failreason.Of(err) != failreason.MethodLocked {
			t.Errorf("right step-up while the untrusted context is locked = %v, reason %q; want ErrInvalidCredentials, reason %q",
				err, failreason.Of(err), failreason.MethodLocked)
		}
		if err != nil && err.Error() != account.ErrInvalidCredentials.Error() {
			t.Errorf("locked step-up text = %q, want the sentinel's %q", err, account.ErrInvalidCredentials)
		}
		if got := p.counted.zeroCompared(); got != zero {
			t.Errorf("zero-hash comparisons = %d, want %d: the admission refuses a locked record before any comparison", got, zero)
		}
	})
	t.Run("not_a_session", func(t *testing.T) {
		t.Parallel()
		p := newPW(t, pwOptions{})
		u := passwordUser(t, p.mem, p.hasher, "alice@home", goodPassword)
		f := p.fixture
		for name, pr := range map[string]access.Principal{
			"key":    f.keyPrincipal(t, u, "read"),
			"bypass": f.bypassPrincipal(t),
			"zero":   {Secure: true},
		} {
			if _, err := p.stepUp(t.Context(), localClient, pr, goodPassword); !errors.Is(err, account.ErrSessionRequired) {
				t.Errorf("StepUpPassword(%s) = %v, want ErrSessionRequired", name, err)
			}
		}
		if n := p.counted.reserved.Load(); n != 0 {
			t.Errorf("refused step-ups reserved %d permits, want none", n)
		}
	})
	t.Run("session_gone", func(t *testing.T) {
		t.Parallel()
		var hk armed
		p := newPW(t, pwOptions{hooks: account.Hooks{AfterVerify: hk.hook}})
		u := passwordUser(t, p.mem, p.hasher, "alice@home", goodPassword)
		pr, _ := p.signedInVia(t, u, access.MethodPasskey)
		hk.arm(func(ctx context.Context) {
			if err := p.mem.DeleteSession(ctx, access.SessionRef{ID: pr.SessionID, UserID: u.ID}); err != nil {
				t.Errorf("DeleteSession: %v", err)
			}
		})
		if _, err := p.stepUp(t.Context(), localClient, pr, goodPassword); !errors.Is(err, account.ErrSessionGone) {
			t.Errorf("step-up of a session ended after its verify = %v, want ErrSessionGone", err)
		}
		if rec, _ := record(t, p.mem, p.svc, "alice@home"); rec.Count != 1 {
			t.Errorf("record after the refused success Update = %+v, want the attempt still counted", rec)
		}
		if got := eventsOf(p.events, account.EventSteppedUp); len(got) != 0 {
			t.Errorf("EventSteppedUp = %v, want none", got)
		}
	})
}

// TestStepUpLimitsAccountAndDevice: a step-up is limited on the account and
// device dimensions only, since its caller already holds a full session.
func TestStepUpLimitsAccountAndDevice(t *testing.T) {
	t.Parallel()
	refusedIn := func(t *testing.T, err error, dim string) {
		t.Helper()
		if re, ok := errors.AsType[*ratelimit.RefusedError](err); !ok || re.Dimension != dim {
			t.Errorf("step-up past the %s window = %v, want a *ratelimit.RefusedError in %q", dim, err, dim)
		}
	}
	t.Run("ip_neither_checked_nor_charged", func(t *testing.T) {
		t.Parallel()
		p := newPW(t, pwOptions{limiter: ipLimit(1)})
		u := passwordUser(t, p.mem, p.hasher, "alice@home", goodPassword)
		pr, _ := p.signedInVia(t, u, access.MethodPasskey)
		p.failStepUps(t, localClient, pr, 3)
		ipOnly := ratelimit.Attempt{IP: ratelimit.IPKey(localClient.IP())}
		res, err := p.limiter.Attempt(ipOnly)
		if err != nil {
			t.Fatalf("IP-only attempt after three wrong step-ups = %v, want admitted: a step-up charged the IP", err)
		}
		res.Fail()
		if _, err := p.limiter.Attempt(ipOnly); err == nil {
			t.Fatal("the IP window of one admitted a second attempt; the fixture is not limiting the IP")
		}
		if _, err := p.stepUp(t.Context(), localClient, pr, goodPassword); err != nil {
			t.Errorf("right step-up from an IP whose window is spent = %v, want a rotation", err)
		}
	})
	t.Run("account_window_refuses", func(t *testing.T) {
		t.Parallel()
		p := newPW(t, pwOptions{limiter: func(c *ratelimit.Config) { c.Account = ratelimit.Rate{Limit: 2, Window: time.Hour} }})
		u := passwordUser(t, p.mem, p.hasher, "alice@home", goodPassword)
		pr, _ := p.signedInVia(t, u, access.MethodPasskey)
		p.failStepUps(t, localClient, pr, 2)
		_, err := p.stepUp(t.Context(), localClient, pr, goodPassword)
		refusedIn(t, err, "account")
	})
	t.Run("a_known_browser_ends_after_ten", func(t *testing.T) {
		t.Parallel()
		p := newPW(t, pwOptions{})
		u := passwordUser(t, p.mem, p.hasher, "alice@home", goodPassword)
		known := localClient
		known.Device = p.deviceCookie(t, localClient, "alice@home", goodPassword)
		pr, _ := p.signedInVia(t, u, access.MethodPasskey)
		p.failStepUps(t, known, pr, access.BrowserFailures)
		if rec, found := record(t, p.mem, p.svc, "alice@home"); found {
			t.Errorf("record = %+v, want the ten counted on the browser alone", rec)
		}
		p.failStepUps(t, known, pr, 1)
		if rec, _ := record(t, p.mem, p.svc, "alice@home"); rec.Count != 1 {
			t.Errorf("record after the eleventh = %+v, want it counted as a new browser's", rec)
		}
	})
}

// TestStepUpLockedRefusedBeforeLimiter pins the step-up refusal order: a
// method locked in the request's trust context is refused before the
// limiter, a code before its syntax, so the answer is the lock's whether
// the account window is open or full, and the refused step-ups take no
// attempt and no hash permit.
func TestStepUpLockedRefusedBeforeLimiter(t *testing.T) {
	t.Parallel()
	oneAttempt := func(c *ratelimit.Config) { c.Account = ratelimit.Rate{Limit: 1, Window: time.Hour} }
	attempt := func(u *access.User) ratelimit.Attempt {
		return ratelimit.Attempt{OmitIP: true, Account: ratelimit.UserKey(u.ID)}
	}
	// fill spends the window's one attempt, so a limiter asked before the
	// lock answers its own refusal.
	fill := func(t *testing.T, l *ratelimit.Limiter, u *access.User) {
		t.Helper()
		res, err := l.Attempt(attempt(u))
		if err != nil {
			t.Fatalf("the window's one attempt = %v, want admitted", err)
		}
		res.Fail()
		if _, err := l.Attempt(attempt(u)); !errors.Is(err, ratelimit.ErrRefused) {
			t.Fatalf("an attempt in the full window = %v, want ErrRefused", err)
		}
	}
	// windowAsLeft checks the refused step-ups took no attempt and gave
	// none back: an open window still admits its one, a full one refuses.
	windowAsLeft := func(t *testing.T, l *ratelimit.Limiter, u *access.User, full bool) {
		t.Helper()
		res, err := l.Attempt(attempt(u))
		switch {
		case full && !errors.Is(err, ratelimit.ErrRefused):
			t.Errorf("attempt after the refused step-ups = %v, want ErrRefused: the window is still full", err)
		case !full && err != nil:
			t.Errorf("attempt after the refused step-ups = %v, want admitted: a refused step-up took the window's one attempt", err)
		case !full:
			res.Fail()
		}
	}
	for _, full := range []bool{false, true} {
		window := map[bool]string{false: "open_window", true: "full_window"}[full]
		t.Run("password_"+window, func(t *testing.T) {
			t.Parallel()
			p := newPW(t, pwOptions{limiter: oneAttempt})
			u := passwordUser(t, p.mem, p.hasher, "alice@home", goodPassword)
			pr, _ := p.signedInVia(t, u, access.MethodPasskey)
			seedLock(t, p.mem, p.svc, "alice@home", false)
			if full {
				fill(t, p.limiter, u)
			}
			for range 3 {
				_, err := p.stepUp(t.Context(), localClient, pr, goodPassword)
				if !errors.Is(err, account.ErrInvalidCredentials) || failreason.Of(err) != failreason.MethodLocked {
					t.Fatalf("step-up of a locked password = %v (reason %q), want ErrInvalidCredentials, method_locked", err, failreason.Of(err))
				}
			}
			if n := p.counted.reserved.Load(); n != 0 {
				t.Errorf("the refused step-ups reserved %d hash permits, want none", n)
			}
			windowAsLeft(t, p.limiter, u, full)
		})
		t.Run("code_"+window, func(t *testing.T) {
			t.Parallel()
			f := newSF(t, account.Rules{}, pwOptions{limiter: oneAttempt})
			u := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
			secret := sealTOTP(t, f.mem, f.sealer, u)
			storeFailure(t, f.mem, f.svc, account.FailureCount{Method: access.MethodTOTP, Count: account.FailureCap, Locked: true, LockedAt: time.Now().Add(-time.Hour)}, "alice@home")
			pr, _ := f.signedInVia(t, u, access.MethodPasskey)
			if full {
				fill(t, f.limiter, u)
			}
			for _, code := range []string{codeNow(secret), "not a code", codeNow(secret)} {
				_, err := f.svc.StepUpCode(t.Context(), localClient, pr, code)
				if ce, ok := errors.AsType[*account.CodeError](err); !ok || ce.Reason != account.ReasonMethodLocked {
					t.Fatalf("step-up with %q on a locked code = %v, want a CodeError with reason method_locked", code, err)
				}
			}
			windowAsLeft(t, f.limiter, u, full)
		})
	}
}

func TestStepUpCountsWhileAllowanceSpent(t *testing.T) {
	t.Parallel()
	p := newPW(t, pwOptions{edit: noTick})
	u := passwordUser(t, p.mem, p.hasher, "alice@home", goodPassword)
	pr, _ := p.signedInVia(t, u, access.MethodPasskey)
	account.LeaveAllowance(p.svc, 0)
	_, err := p.login(t.Context(), clientAt(1), "ghost", wrongPassword)
	if refused, ok := errors.AsType[*ratelimit.RefusedError](err); !ok || refused.Dimension != "untrusted" {
		t.Fatalf("untrusted sign-in with the allowance spent = %v, want the untrusted refusal", err)
	}
	p.failStepUps(t, clientAt(2), pr, 1)
	if rec, _ := record(t, p.mem, p.svc, "alice@home"); rec.Count != 1 {
		t.Errorf("untrusted record after a wrong step-up with the allowance spent = %+v, want count 1", rec)
	}
	compared := p.counted.verified()
	if len(compared) != 1 || !compared[0].Equal(u.PasswordHash) {
		t.Errorf("compared %d hashes, want alice's stored hash once", len(compared))
	}
	if _, err := p.stepUp(t.Context(), clientAt(2), pr, goodPassword); err != nil {
		t.Errorf("right step-up with the allowance spent = %v, want a rotation", err)
	}
	if got := account.AllowanceUsed(p.svc); got != account.MaxUntrustedCounts {
		t.Errorf("allowance used = %d, want %d: a step-up takes no slot", got, account.MaxUntrustedCounts)
	}
}

// TestEachKnownBrowserHasItsOwnTries: ten failures on one browser, by sign-in
// and step-up together, end that one alone, so a stolen cookie locks no other
// browser of its person.
func TestEachKnownBrowserHasItsOwnTries(t *testing.T) {
	t.Parallel()
	p := newPW(t, pwOptions{})
	u := passwordUser(t, p.mem, p.hasher, "alice@home", goodPassword)
	laptop, phone := clientAt(1), clientAt(2)
	laptop.Device = p.deviceCookie(t, laptop, "alice@home", goodPassword)
	phone.Device = p.deviceCookie(t, phone, "alice@home", goodPassword)
	pr, _ := p.signedInVia(t, u, access.MethodPasskey)
	p.failN(t, laptop, "alice@home", 6)
	p.failStepUps(t, laptop, pr, 4)
	if n, m := triesOn(t, p.mem, laptop.Device), triesOn(t, p.mem, phone.Device); n != access.BrowserFailures || m != 0 {
		t.Errorf("tries = %d on the laptop and %d on the phone, want %d and 0", n, m, access.BrowserFailures)
	}
	if rec, found := record(t, p.mem, p.svc, "alice@home"); found {
		t.Errorf("record = %+v, want none", rec)
	}
	if _, err := p.stepUp(t.Context(), phone, pr, goodPassword); err != nil {
		t.Errorf("a step-up from the phone = %v, want it to pass", err)
	}
}

// TestStepUpWithBoth: whoever has a password and an authenticator app and no passkey
// confirms themselves in full with both at once (NIST SP 800-63B-4 sec. 2.2.3), as a
// sign-in asks them, where either alone does not.
func TestStepUpWithBoth(t *testing.T) {
	t.Parallel()
	setup := func(t *testing.T) (*sfFixture, *access.User, []byte) {
		t.Helper()
		f := newSF(t, account.Rules{}, pwOptions{})
		u := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
		return f, u, sealTOTP(t, f.mem, f.sealer, u)
	}
	both := func(t *testing.T, f *sfFixture, pr access.Principal, password, code string) (account.Issued, error) {
		t.Helper()
		return f.svc.StepUpPassword(t.Context(), localClient, pr, masked.NewSecret(password), code)
	}
	t.Run("a_full_step_up", func(t *testing.T) {
		t.Parallel()
		f, u, secret := setup(t)
		old := f.now().Add(-time.Hour)
		pr := f.sessionPrincipalAt(t, u, f.now(), old)
		me, err := f.svc.Me(t.Context(), localClient, pr)
		if err != nil || !me.Methods.StepUpWithCode || slices.Contains(me.Methods.StepUp, access.MethodPassword) {
			t.Errorf("Me offers %+v, %v; want the password with a code and not alone", me.Methods, err)
		}
		if _, err := both(t, f, pr, goodPassword, ""); !errors.Is(err, account.ErrSecondFactorHeld) {
			t.Errorf("the password alone = %v, want ErrSecondFactorHeld", err)
		}
		code := codeAt(secret, f.now())
		is, err := both(t, f, pr, goodPassword, code)
		if err != nil {
			t.Fatalf("StepUpPassword with a code = %v", err)
		}
		if is.Session.AuthTime.Before(f.now().Add(-time.Minute)) || is.Session.StepUpTime.IsZero() || is.Session.AuthMethod != access.MethodPassword {
			t.Errorf("the session = %+v, want a full sign-in of now", is.Session)
		}
		if evs := eventsOf(f.events, account.EventSteppedUp); len(evs) != 1 || evs[0].Method != access.MethodPassword {
			t.Errorf("stepped_up = %+v, want one by password", evs)
		}
		if _, err := f.svc.StepUpCode(t.Context(), localClient, f.sessionPrincipal(t, u, f.now()), code); codeReason(err) != account.ReasonCodeReused {
			t.Errorf("the same code once more = %v, want code_reused", err)
		}
	})
	t.Run("either_one_wrong", func(t *testing.T) {
		t.Parallel()
		f, u, secret := setup(t)
		pr := f.sessionPrincipalAt(t, u, f.now(), f.now().Add(-time.Hour))
		code := codeAt(secret, f.now())
		if _, err := both(t, f, pr, wrongPassword, code); !errors.Is(err, account.ErrInvalidCredentials) {
			t.Errorf("a wrong password = %v, want ErrInvalidCredentials", err)
		}
		if n := failures(t, f, u, access.MethodTOTP); n != 0 {
			t.Errorf("after a wrong password the app has %d failures, want none: its code was not looked at", n)
		}
		if _, err := both(t, f, pr, goodPassword, wrongCodeAt(secret, f.now())); codeReason(err) != account.ReasonCodeInvalid {
			t.Errorf("a wrong code = %v, want code_invalid", err)
		}
		if p, c := failures(t, f, u, access.MethodPassword), failures(t, f, u, access.MethodTOTP); p != 0 || c != 1 {
			t.Errorf("then the failures are %d and %d, want none of the password, which was right, and one of the code", p, c)
		}
		if _, err := both(t, f, pr, goodPassword, code); err != nil {
			t.Errorf("both right = %v, want it to go through: the code was never spent", err)
		}
		if p, c := failures(t, f, u, access.MethodPassword), failures(t, f, u, access.MethodTOTP); p != 0 || c != 0 {
			t.Errorf("at last the failures are %d and %d, want none", p, c)
		}
	})
	t.Run("no_app", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, account.Rules{}, pwOptions{})
		u := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
		pr := f.sessionPrincipal(t, u, f.now())
		if me, err := f.svc.Me(t.Context(), localClient, pr); err != nil || me.Methods.StepUpWithCode {
			t.Errorf("Me offers a code beside the password (%v) to somebody with no app", err)
		}
		if _, err := both(t, f, pr, goodPassword, "123456"); codeReason(err) != account.ReasonCodeInvalid {
			t.Errorf("with a code of nothing = %v, want code_invalid", err)
		}
	})
}

// TestStepUpWithBothAtTheLimit: the password, which was right, takes no try from the code,
// neither of the browser's nor of the account's window, and a wrong code forgives nothing.
func TestStepUpWithBothAtTheLimit(t *testing.T) {
	t.Parallel()
	t.Run("the_last_try_of_a_known_browser", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, account.Rules{}, pwOptions{})
		u := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
		secret := sealTOTP(t, f.mem, f.sealer, u)
		cookie := knownCookie(t, f.mem, u)
		c := localClient
		c.Device = cookie
		pr := f.sessionPrincipal(t, u, f.now())
		setTries(t, f.mem, cookie, access.BrowserFailures-2)
		if _, err := f.svc.StepUpPassword(t.Context(), c, pr, masked.NewSecret(goodPassword), wrongCodeAt(secret, f.now())); codeReason(err) != account.ReasonCodeInvalid {
			t.Fatalf("a wrong code = %v, want code_invalid", err)
		}
		if b := browserOf(t, f.mem, cookie); b == nil || b.Failures != access.BrowserFailures-1 {
			t.Fatalf("the browser = %+v, want one try more, the code's", b)
		}
		if _, err := f.svc.StepUpPassword(t.Context(), c, pr, masked.NewSecret(goodPassword), codeAt(secret, f.now())); err != nil {
			t.Errorf("both right with one try left = %v, want it to go through", err)
		}
	})
	t.Run("the_window_of_the_account", func(t *testing.T) {
		t.Parallel()
		const most = 3
		f := newSF(t, account.Rules{}, pwOptions{limiter: func(c *ratelimit.Config) { c.Account = ratelimit.Rate{Limit: most, Window: time.Hour} }})
		u := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
		secret := sealTOTP(t, f.mem, f.sealer, u)
		pr := f.sessionPrincipal(t, u, f.now())
		try := func(code string) error {
			_, err := f.svc.StepUpPassword(t.Context(), localClient, pr, masked.NewSecret(goodPassword), code)
			return err
		}
		for i := range most {
			if err := try(wrongCodeAt(secret, f.now())); codeReason(err) != account.ReasonCodeInvalid {
				t.Fatalf("wrong code %d = %v, want code_invalid", i+1, err)
			}
		}
		var limited *ratelimit.RefusedError
		if err := try(codeAt(secret, f.now())); !errors.As(err, &limited) {
			t.Errorf("after %d wrong codes the next = %v, want it limited: a right password forgives none of them", most, err)
		}
	})
	t.Run("an_older_hash", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, account.Rules{}, pwOptions{previous: true})
		u := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
		u.PasswordHash = olderProfileHash(t, goodPassword)
		if err := f.mem.UpdateUser(t.Context(), u); err != nil {
			t.Fatal(err)
		}
		secret := sealTOTP(t, f.mem, f.sealer, u)
		if _, err := f.svc.StepUpPassword(t.Context(), localClient, f.sessionPrincipal(t, u, f.now()), masked.NewSecret(goodPassword), codeAt(secret, f.now())); err != nil {
			t.Errorf("a password whose hash is made anew on the way = %v, want it to go through", err)
		}
		if now := storedUser(t, f.mem, u.ID); now.PasswordHash.Equal(u.PasswordHash) {
			t.Error("the older hash is still stored")
		}
	})
}

// failures is how many failures of m the record of u counts.
func failures(t *testing.T, f *sfFixture, u *access.User, m access.Method) int {
	t.Helper()
	rec, _ := failureOf(t, f.mem, f.svc, u.Username, m)
	return rec.Count
}
