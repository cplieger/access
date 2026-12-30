package account_test

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/internal/failreason"
	"github.com/cplieger/access/ratelimit"
)

// callNames is calls' store method names, in order.
func callNames(calls []storeCall) []string {
	names := make([]string, len(calls))
	for i, c := range calls {
		names[i] = c.name
	}
	return names
}

// ownReads is what a request with a browser's cookie reads before anything
// else: the browser and its user.
var ownReads = []string{"BrowserByHash", "UserByID"}

func startsWith(names, want []string) bool {
	return len(names) >= len(want) && slices.Equal(names[:len(want)], want)
}

// requireNewBrowsersFailure requires username's one failed password on the new
// browsers' record and none on the browser cookie names.
func requireNewBrowsersFailure(t *testing.T, p *pwFixture, username string, cookie access.Secret) {
	t.Helper()
	if rec, _ := failureOf(t, p.mem, p.svc, username, access.MethodPassword); rec.Count != 1 {
		t.Errorf("%s's record of new browsers = %+v, want the one failure", username, rec)
	}
	if got := triesOn(t, p.mem, cookie); got != 0 {
		t.Errorf("tries on the cookie's own browser = %d, want none", got)
	}
}

// TestForeignCookieNeverLooksUpTypedName pins the known-browser read: a
// browser's cookie reads its own row and user and never the typed name, so one
// account's cookie learns nothing of another name. A cookie that does not match
// goes on as a new browser, from the IP check on, as no cookie would.
func TestForeignCookieNeverLooksUpTypedName(t *testing.T) {
	t.Parallel()
	setup := func(t *testing.T) (*pwFixture, *faultStore, *access.User) {
		t.Helper()
		fs := newFaultStore()
		p := newPW(t, pwOptions{store: fs, limiter: ipLimit(1)})
		alice := passwordUser(t, p.mem, p.hasher, "alice@home", goodPassword)
		passwordUser(t, p.mem, p.hasher, "bob@home", goodPassword)
		return p, fs, alice
	}
	for _, typed := range []string{"bob@home", "nobody@home"} {
		t.Run("typing_"+typed+"_from_a_full_IP", func(t *testing.T) {
			t.Parallel()
			p, fs, alice := setup(t)
			if _, err := p.login(t.Context(), clientAt(1), "carol@home", wrongPassword); !errors.Is(err, account.ErrInvalidCredentials) {
				t.Fatalf("the IP's one attempt = %v, want ErrInvalidCredentials", err)
			}
			c := clientAt(1)
			c.Device = knownCookie(t, p.mem, alice)
			fs.resetRecord()
			_, err := p.login(t.Context(), c, typed, goodPassword)
			if refused, ok := errors.AsType[*ratelimit.RefusedError](err); !ok || refused.Dimension != "ip" {
				t.Errorf("alice's cookie typing %s = %v, want the IP's refusal", typed, err)
			}
			if names := callNames(fs.recorded()); len(names) != 0 {
				t.Errorf("store calls = %v, want none: a full IP ends the request before its cookie is looked up", names)
			}
		})
	}
	t.Run("a_matching_cookie_reads_no_name_first", func(t *testing.T) {
		t.Parallel()
		p, fs, alice := setup(t)
		c := clientAt(2)
		c.Device = knownCookie(t, p.mem, alice)
		fs.resetRecord()
		if _, err := p.login(t.Context(), c, "alice@home", goodPassword); err != nil {
			t.Fatalf("alice's known browser = %v, want a sign-in", err)
		}
		calls := fs.recorded()
		if names := callNames(calls); !startsWith(names, ownReads) {
			t.Fatalf("store calls = %v, want %v first", names, ownReads)
		}
		for _, call := range calls {
			if call.name == "UserByUsername" && call.update == 0 {
				t.Errorf("store calls = %v: the known browser looked the name up outside the count", callNames(calls))
			}
		}
	})
	t.Run("a_foreign_cookie_signs_in_as_a_new_browser", func(t *testing.T) {
		t.Parallel()
		p, _, alice := setup(t)
		c := clientAt(2)
		c.Device = knownCookie(t, p.mem, alice)
		if _, err := p.login(t.Context(), c, "bob@home", wrongPassword); !errors.Is(err, account.ErrInvalidCredentials) {
			t.Fatalf("alice's cookie typing a wrong password for bob = %v, want ErrInvalidCredentials", err)
		}
		requireNewBrowsersFailure(t, p, "bob@home", c.Device)
		c.Peer = clientAt(3).Peer // the IP's one attempt is spent
		in, err := p.login(t.Context(), c, "bob@home", goodPassword)
		if err != nil || in.User == nil || in.User.Username != "bob@home" {
			t.Fatalf("alice's cookie typing bob's password = %+v, %v, want bob signed in", in.User, err)
		}
		requireOtherBrowser(t, p.mem, c.Device, in.DeviceCookie)
	})
	t.Run("a_disabled_accounts_cookie_goes_on_as_a_new_browser", func(t *testing.T) {
		t.Parallel()
		p, _, alice := setup(t)
		c := clientAt(2)
		c.Device = knownCookie(t, p.mem, alice)
		alice.Enabled = false
		if err := p.mem.UpdateUser(t.Context(), alice); err != nil {
			t.Fatalf("UpdateUser: %v", err)
		}
		if _, err := p.login(t.Context(), c, "alice@home", goodPassword); !errors.Is(err, account.ErrInvalidCredentials) {
			t.Fatalf("a disabled account's known browser = %v, want ErrInvalidCredentials", err)
		}
		requireNewBrowsersFailure(t, p, "alice@home", c.Device)
	})
}

// TestEachKnownBrowserHasItsOwnWindow pins the window of a known browser: each
// password try from it takes one of its places, right or wrong, once its cookie
// and the typed name match. Past it a try is a new browser's, under the limits
// and the record of those; every other browser keeps its own.
func TestEachKnownBrowserHasItsOwnWindow(t *testing.T) {
	t.Parallel()
	const limit = 3
	setup := func(t *testing.T, edit func(*ratelimit.Config)) (*pwFixture, *faultStore, *access.User) {
		t.Helper()
		fs := newFaultStore()
		p := newPW(t, pwOptions{store: fs, limiter: func(c *ratelimit.Config) {
			c.Known = ratelimit.Rate{Limit: limit, Window: time.Hour}
			if edit != nil {
				edit(c)
			}
		}})
		return p, fs, passwordUser(t, p.mem, p.hasher, "alice@home", goodPassword)
	}
	browser := func(t *testing.T, p *pwFixture, i int, u *access.User) account.Client {
		t.Helper()
		c := clientAt(i)
		c.Device = knownCookie(t, p.mem, u)
		return c
	}
	wrong := func(t *testing.T, p *pwFixture, c account.Client, username string) {
		t.Helper()
		if _, err := p.login(t.Context(), c, username, wrongPassword); !errors.Is(err, account.ErrInvalidCredentials) {
			t.Fatalf("a wrong password for %s = %v, want ErrInvalidCredentials", username, err)
		}
	}
	signIn := func(t *testing.T, p *pwFixture, c *account.Client) {
		t.Helper()
		in, err := p.login(t.Context(), *c, "alice@home", goodPassword)
		if err != nil {
			t.Fatalf("alice's known browser = %v, want a sign-in", err)
		}
		c.Device = in.DeviceCookie
	}
	t.Run("every_answer_takes_a_place", func(t *testing.T) {
		t.Parallel()
		p, _, alice := setup(t, nil)
		c, other := browser(t, p, 1, alice), browser(t, p, 2, alice)
		signIn(t, p, &c)
		signIn(t, p, &c)
		wrong(t, p, c, "alice@home")
		if got := triesOn(t, p.mem, c.Device); got != 1 {
			t.Errorf("tries on the browser = %d, want its one failure", got)
		}
		wrong(t, p, c, "alice@home")
		if got := triesOn(t, p.mem, c.Device); got != 1 {
			t.Errorf("tries on the browser past its window = %d, want the 1 from before", got)
		}
		requireNewBrowsersFailure(t, p, "alice@home", other.Device)
		wrong(t, p, other, "alice@home")
		if got := triesOn(t, p.mem, other.Device); got != 1 {
			t.Errorf("tries on her other browser once the first one's window is full = %d, want 1", got)
		}
	})
	t.Run("a_cookie_that_does_not_match_takes_no_place", func(t *testing.T) {
		t.Parallel()
		p, _, alice := setup(t, nil)
		passwordUser(t, p.mem, p.hasher, "bob@home", goodPassword)
		c := browser(t, p, 1, alice)
		for range limit + 1 {
			if _, err := p.login(t.Context(), c, "bob@home", goodPassword); err != nil {
				t.Fatalf("alice's cookie typing bob's password = %v, want bob signed in", err)
			}
		}
		wrong(t, p, c, "alice@home")
		if got := triesOn(t, p.mem, c.Device); got != 1 {
			t.Errorf("tries on alice's browser = %d, want 1: somebody else's sign-ins filled its window", got)
		}
	})
	t.Run("a_cookie_of_no_browser_reads_once_a_token", func(t *testing.T) {
		t.Parallel()
		p, fs, _ := setup(t, nil)
		for name, tc := range map[string]struct {
			cookie access.Secret
			reads  int
		}{
			"a_token_nobody_has": {account.NewBrowserToken(), 1},
			"too_short":          {access.NewSecret("0123456789abcdef"), 0},
			"another_alphabet":   {access.NewSecret(strings.Repeat("Z", 64)), 0},
			"two_nobody_has":     {access.NewSecret(account.NewBrowserToken().Reveal() + "." + account.NewBrowserToken().Reveal()), 2},
			"more_than_four":     {access.NewSecret(strings.Repeat(account.NewBrowserToken().Reveal()+".", 4) + account.NewBrowserToken().Reveal()), 0},
		} {
			c := clientAt(1)
			c.Device = tc.cookie
			fs.resetRecord()
			if _, err := p.login(t.Context(), c, "alice@home", goodPassword); err != nil {
				t.Fatalf("%s: %v, want alice signed in as on a new browser", name, err)
			}
			got := 0
			for _, call := range fs.recorded() {
				if call.name == "BrowserByHash" && call.update == 0 {
					got++
				}
			}
			if got != tc.reads {
				t.Errorf("%s: the cookie was looked up %d times before the count, want %d", name, got, tc.reads)
			}
		}
	})
	t.Run("the_new_browsers_limits_apply_past_it", func(t *testing.T) {
		t.Parallel()
		p, fs, alice := setup(t, func(c *ratelimit.Config) {
			c.IP = ratelimit.Rate{Limit: 1, Window: time.Hour}
			c.Account = ratelimit.Rate{Limit: 1, Window: time.Hour}
		})
		past := browser(t, p, 10, alice)
		for i := range limit {
			past.Peer = clientAt(10 + i).Peer
			signIn(t, p, &past)
		}
		wrong(t, p, clientAt(20), "carol@home")
		past.Peer = clientAt(20).Peer
		fs.resetRecord()
		_, err := p.login(t.Context(), past, "alice@home", goodPassword)
		if refused, ok := errors.AsType[*ratelimit.RefusedError](err); !ok || refused.Dimension != "ip" {
			t.Errorf("a try past the window from a full IP = %v, want the IP's refusal", err)
		}
		if names := callNames(fs.recorded()); len(names) != 0 {
			t.Errorf("a try past the window from a full IP made the store calls %v, want none", names)
		}
		wrong(t, p, clientAt(21), "alice@home")
		past.Peer = clientAt(22).Peer
		_, err = p.login(t.Context(), past, "alice@home", goodPassword)
		if !errors.Is(err, account.ErrInvalidCredentials) || failreason.Of(err) != failreason.AccountLimited {
			t.Errorf("a try past the window on a full account window = %v (reason %q), want the masked answer", err, failreason.Of(err))
		}
		if rec, _ := failureOf(t, p.mem, p.svc, "alice@home", access.MethodPassword); rec.Count != 1 {
			t.Errorf("alice's record of new browsers = %+v after the masked try, want its one failure alone", rec)
		}
	})
}

// TestSecondStepKeepsStepOnesBrowser pins one decision per sign-in on the
// browser it comes from, its admission's: a second step counts as the known
// browser's step 1 ran on while the request still comes from it, and as no
// other's, so a try past a full Known window, a cookie added or swapped after
// step 1 and a replaced ticket keep step 1's answer.
func TestSecondStepKeepsStepOnesBrowser(t *testing.T) {
	t.Parallel()
	// fixture's Service clock stands still, so every code a subtest makes
	// is right, or wrong, at the step the Service reads.
	fixture := func(t *testing.T, r account.Rules, edit func(*ratelimit.Config)) *sfFixture {
		t.Helper()
		f := newSF(t, r, pwOptions{limiter: func(c *ratelimit.Config) {
			c.Known = ratelimit.Rate{Limit: 1, Window: time.Hour}
			if edit != nil {
				edit(c)
			}
		}})
		now := time.Now()
		f.at.Store(&now)
		return f
	}
	setup := func(t *testing.T, edit func(*ratelimit.Config)) (*sfFixture, *access.User, []byte) {
		t.Helper()
		f := fixture(t, account.Rules{}, edit)
		u := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
		return f, u, sealTOTP(t, f.mem, f.sealer, u)
	}
	// fullAccountWindow is a window of one attempt from a new browser an hour,
	// which fillAccountWindow fills.
	fullAccountWindow := func(c *ratelimit.Config) { c.Account = ratelimit.Rate{Limit: 1, Window: time.Hour} }
	fillAccountWindow := func(t *testing.T, f *sfFixture) {
		t.Helper()
		if _, err := f.login(t.Context(), clientAt(9), "alice@home", wrongPassword); !errors.Is(err, account.ErrInvalidCredentials) {
			t.Fatalf("the window's one failure from a new browser = %v, want ErrInvalidCredentials", err)
		}
	}
	// enrolTOTP is a TOTP enrolment's begin and finish on ticket from c; a
	// finish from step 1's known browser is admitted beside the full account
	// window, and one from any other is refused on it.
	enrolTOTP := func(t *testing.T, f *sfFixture, c account.Client, ticket access.Secret, known bool) {
		t.Helper()
		e, err := f.svc.PendingTOTPBegin(t.Context(), c, ticket)
		if err != nil {
			t.Fatalf("PendingTOTPBegin = %v", err)
		}
		_, err = f.svc.PendingTOTPFinish(t.Context(), c, ticket, codeAt(secretOf(t, account.TOTPEnrolment{URI: e.URI, Text: e.Text}), f.now()))
		refused, limited := errors.AsType[*ratelimit.RefusedError](err)
		switch {
		case known && err != nil:
			t.Errorf("the enrolment finish from step 1's browser = %v, want it admitted", err)
		case !known && (!limited || refused.Dimension != "account"):
			t.Errorf("the enrolment finish from another browser = %v, want the full account window's refusal", err)
		}
	}
	from := func(i int, device access.Secret) account.Client {
		c := clientAt(i)
		c.Device = device
		return c
	}
	ticketFrom := func(t *testing.T, f *sfFixture, c account.Client, methods ...access.Method) access.Secret {
		t.Helper()
		out, err := f.step1(t.Context(), c, "alice@home", goodPassword)
		return pending(t, out, err, account.NextSecondFactor, methods...).Ticket
	}
	// countedOnIt makes one wrong-code try on ticket from c and answers whether
	// it counted on c's own browser and not on the new browsers' record.
	countedOnIt := func(t *testing.T, f *sfFixture, c account.Client, ticket access.Secret, secret []byte) bool {
		t.Helper()
		if _, err := f.svc.SignInWithCode(t.Context(), c, ticket, wrongCodeAt(secret, f.now())); codeReason(err) != account.ReasonCodeInvalid {
			t.Fatalf("a wrong code = %v, want ReasonCodeInvalid", err)
		}
		rec, onRecord := totpFailures(t, f.mem, f.svc, "alice@home")
		tries := 0
		if !c.Device.IsZero() {
			tries = triesOn(t, f.mem, c.Device)
		}
		if onRecord == (tries == 1) || rec.Count+tries != 1 {
			t.Fatalf("the new browsers' record %+v (%t) and %d tries on the browser, want one failure in one of them", rec, onRecord, tries)
		}
		return tries == 1
	}
	t.Run("step_ones_browser_is_known_at_the_second", func(t *testing.T) {
		t.Parallel()
		f, _, secret := setup(t, nil)
		x := f.knownDevice("alice@home")
		if !countedOnIt(t, f, from(1, x), ticketFrom(t, f, from(1, x), access.MethodTOTP), secret) {
			t.Error("a second step from step 1's known browser counted as a new one's")
		}
	})
	// A sign-in completed in another tab gives the same browser another cookie.
	t.Run("another_cookie_of_step_ones_browser_stays_known", func(t *testing.T) {
		t.Parallel()
		f, _, secret := setup(t, nil)
		x := f.knownDevice("alice@home")
		ticket := ticketFrom(t, f, from(1, x), access.MethodTOTP)
		if !countedOnIt(t, f, from(1, nextCookie(t, f.mem, x)), ticket, secret) {
			t.Error("a second step from step 1's browser with its next cookie counted as a new one's")
		}
	})
	for name, cookies := range map[string]func(x, y access.Secret) (step1, step2 access.Secret){
		"another_browser_of_the_account": func(x, y access.Secret) (access.Secret, access.Secret) { return x, y },
		"no_cookie_at_the_second_step":   func(x, _ access.Secret) (access.Secret, access.Secret) { return x, access.Secret{} },
		"a_cookie_added_after_step_1":    func(x, _ access.Secret) (access.Secret, access.Secret) { return access.Secret{}, x },
	} {
		t.Run(name+"_is_a_new_browser", func(t *testing.T) {
			t.Parallel()
			f, _, secret := setup(t, nil)
			step1, step2 := cookies(f.knownDevice("alice@home"), f.knownDevice("alice@home"))
			if countedOnIt(t, f, from(1, step2), ticketFrom(t, f, from(1, step1), access.MethodTOTP), secret) {
				t.Error("a second step counted on a browser step 1 did not run on")
			}
		})
	}
	t.Run("a_try_past_the_known_window_stays_a_new_browsers", func(t *testing.T) {
		t.Parallel()
		f, _, secret := setup(t, nil)
		x := f.knownDevice("alice@home")
		ticketFrom(t, f, from(1, x), access.MethodTOTP)
		past := ticketFrom(t, f, from(1, x), access.MethodTOTP)
		if countedOnIt(t, f, from(1, x), past, secret) {
			t.Error("the second step of a sign-in admitted past the Known window counted on its browser")
		}
	})
	// Both replacements of a ticket, a recovery code's and a temporary
	// password's staged replacement, keep step 1's browser for the enrolment
	// finish, which meets a full account window, even when the replacing
	// request comes from another.
	for name, swap := range map[string]bool{"keeps_step_ones_browser": false, "refuses_another": true} {
		finish := func(f *sfFixture, x access.Secret) account.Client {
			if swap {
				return from(1, f.knownDevice("alice@home"))
			}
			return from(1, x)
		}
		t.Run("a_recovered_ticket_"+name, func(t *testing.T) {
			t.Parallel()
			f, u, _ := setup(t, fullAccountWindow)
			storeKnownRecoveryCode(t, f, u)
			x, other := f.knownDevice("alice@home"), f.knownDevice("alice@home")
			ticket := ticketFrom(t, f, from(1, x), access.MethodTOTP, access.MethodRecoveryCode)
			out, err := f.svc.SignInWithRecoveryCode(t.Context(), from(1, other), ticket, knownRecoveryShown)
			replaced := recovered(t, out, err, access.MethodTOTP, access.MethodPasskey).Ticket
			fillAccountWindow(t, f)
			enrolTOTP(t, f, finish(f, x), replaced, !swap)
		})
		t.Run("a_staged_password_ticket_"+name, func(t *testing.T) {
			t.Parallel()
			f := fixture(t, account.Rules{RequireSecondFactor: true, HTTPSOrigin: testHTTPSOrigin}, fullAccountWindow)
			mustOwner(t, f.mem, "root@home")
			alice := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
			temporary := issueTemp(t, f, account.OutOfBand("cli"), alice)
			x, other := f.knownDevice("alice@home"), f.knownDevice("alice@home")
			out, err := f.step1(t.Context(), from(1, x), "alice@home", temporary)
			ticket := pending(t, out, err, account.NextSetCredential, access.MethodPassword, access.MethodPasskey).Ticket
			out, err = f.svc.SetCredentialPassword(t.Context(), from(1, other), ticket, access.NewSecret(chosenPassword))
			staged := pending(t, out, err, account.NextEnrol, access.MethodTOTP, access.MethodPasskey).Ticket
			fillAccountWindow(t, f)
			enrolTOTP(t, f, finish(f, x), staged, !swap)
		})
	}
	// Every ticket an existing user's sign-in mints or replaces carries step
	// 1's browser; the drafts' helpers (setupDraft, inviteDraft, the
	// registration draft) check theirs.
	t.Run("every_ticket_carries_step_ones_binding", func(t *testing.T) {
		t.Parallel()
		bound := func(t *testing.T, f *sfFixture, what string, ticket access.Secret, known bool) {
			t.Helper()
			if got, ok := account.TicketOf(f.svc, ticket); !ok || !got.Bound || got.Known != known {
				t.Errorf("%s: ticket %+v (live %t), want bound and known %t", what, got, ok, known)
			}
		}
		f, u, _ := setup(t, nil)
		storeKnownRecoveryCode(t, f, u)
		x := f.knownDevice("alice@home")
		bound(t, f, "a password from a new browser", ticketFrom(t, f, from(2, access.Secret{}), access.MethodTOTP, access.MethodRecoveryCode), false)
		ticket := ticketFrom(t, f, from(1, x), access.MethodTOTP, access.MethodRecoveryCode)
		bound(t, f, "a password from a known browser", ticket, true)
		out, err := f.svc.SignInWithRecoveryCode(t.Context(), from(1, x), ticket, knownRecoveryShown)
		bound(t, f, "the recovered replacement", recovered(t, out, err, access.MethodTOTP, access.MethodPasskey).Ticket, true)
		g := fixture(t, account.Rules{RequireSecondFactor: true, HTTPSOrigin: testHTTPSOrigin}, nil)
		mustOwner(t, g.mem, "root@home")
		alice := passwordUser(t, g.mem, g.hasher, "alice@home", goodPassword)
		y := g.knownDevice("alice@home")
		out, err = g.step1(t.Context(), from(1, y), "alice@home", issueTemp(t, g, account.OutOfBand("cli"), alice))
		ticket = pending(t, out, err, account.NextSetCredential, access.MethodPassword, access.MethodPasskey).Ticket
		bound(t, g, "a temporary password from a known browser", ticket, true)
		out, err = g.svc.SetCredentialPassword(t.Context(), from(1, y), ticket, access.NewSecret(chosenPassword))
		bound(t, g, "the staged replacement", pending(t, out, err, account.NextEnrol, access.MethodTOTP, access.MethodPasskey).Ticket, true)
		out, err = g.step1(t.Context(), from(3, access.Secret{}), "alice@home", issueTemp(t, g, account.OutOfBand("cli"), alice))
		bound(t, g, "a temporary password from a new browser", pending(t, out, err, account.NextSetCredential, access.MethodPassword, access.MethodPasskey).Ticket, false)
	})
}

// TestPasskeySecondStepKeepsStepOnesBrowser: a passkey second step is a known
// browser's only on step 1's, as every later step is. With the new browsers'
// account window full, step 1's browser finishes with its next cookie and
// another browser of the account meets the full window.
func TestPasskeySecondStepKeepsStepOnesBrowser(t *testing.T) {
	t.Parallel()
	for name, same := range map[string]bool{"step_ones_browser_finishes": true, "another_browser_meets_the_full_window": false} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			p := newPK(t, pwOptions{
				rules:   func() account.Rules { return account.Rules{RequireSecondFactor: true, HTTPSOrigin: testHTTPSOrigin} },
				limiter: func(c *ratelimit.Config) { c.Account = ratelimit.Rate{Limit: 1, Window: time.Hour} },
			})
			u := passwordUser(t, p.mem, p.hasher, "alice@home", goodPassword)
			dev := accesstest.NewPasskeyDevice(t)
			p.enrol(t, u, dev)
			x := knownCookie(t, p.mem, u)
			step1 := clientAt(1)
			step1.Device = x
			out, err := p.step1(t.Context(), step1, "alice@home", goodPassword)
			ticket := pending(t, out, err, account.NextSecondFactor, access.MethodPasskey, access.MethodRecoveryCode).Ticket
			if _, err := p.login(t.Context(), clientAt(9), "alice@home", wrongPassword); !errors.Is(err, account.ErrInvalidCredentials) {
				t.Fatalf("the window's one failure from a new browser = %v, want ErrInvalidCredentials", err)
			}
			finish := clientAt(1)
			if same {
				finish.Device = nextCookie(t, p.mem, x)
			} else {
				finish.Device = knownCookie(t, p.mem, u)
			}
			pc, err := p.svc.SecondFactorPasskeyBegin(t.Context(), finish, ticket)
			if err != nil {
				t.Fatalf("SecondFactorPasskeyBegin = %v", err)
			}
			_, err = p.svc.SecondFactorPasskeyFinish(t.Context(), finish, pc.ID, bytes.NewReader(dev.Assert(pc.Options)))
			refused, limited := errors.AsType[*ratelimit.RefusedError](err)
			switch {
			case same && err != nil:
				t.Errorf("the passkey finish from step 1's browser = %v, want it admitted", err)
			case !same && (!limited || refused.Dimension != "account"):
				t.Errorf("the passkey finish from another browser = %v, want the full account window's refusal", err)
			}
		})
	}
}

// A ticket to bind the first second factor rests on step 1's browser until the
// write that binds it: one that is forgotten, or ends, in between binds none.
func TestAnEndedBrowserBindsNoFirstFactor(t *testing.T) {
	t.Parallel()
	for name, end := range map[string]func(t *testing.T, f *sfFixture, cookie access.Secret){
		"forgotten": func(t *testing.T, f *sfFixture, cookie access.Secret) {
			t.Helper()
			b := browserOf(t, f.mem, cookie)
			if err := accesstest.Direct(f.mem).DeleteBrowser(t.Context(), access.BrowserRef{ID: b.ID, UserID: b.UserID}); err != nil {
				t.Fatalf("DeleteBrowser: %v", err)
			}
		},
		"ten_failures": func(t *testing.T, f *sfFixture, cookie access.Secret) {
			t.Helper()
			setTries(t, f.mem, cookie, access.BrowserFailures)
		},
		"not_at_all": func(*testing.T, *sfFixture, access.Secret) {},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newSF(t, secondFactorRule(true), pwOptions{})
			mustOwner(t, f.mem, "root@home")
			u := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
			c := clientAt(1)
			c.Device = f.knownDevice("alice@home")
			out, err := f.step1(t.Context(), c, "alice@home", goodPassword)
			ticket := pending(t, out, err, account.NextEnrol, access.MethodTOTP, access.MethodPasskey).Ticket
			e, err := f.svc.PendingTOTPBegin(t.Context(), c, ticket)
			if err != nil {
				t.Fatalf("PendingTOTPBegin = %v", err)
			}
			end(t, f, c.Device)
			_, err = f.svc.PendingTOTPFinish(t.Context(), c, ticket, codeAt(secretOf(t, account.TOTPEnrolment{URI: e.URI, Text: e.Text}), f.now()))
			_, bound := totpRecord(t, f.mem, u.ID)
			if name == "not_at_all" {
				if err != nil || !bound {
					t.Errorf("PendingTOTPFinish = %v, bound %t; want the factor bound", err, bound)
				}
				return
			}
			if !errors.Is(err, access.ErrTokenInvalid) || bound {
				t.Errorf("PendingTOTPFinish = %v, bound %t; want ErrTokenInvalid and nothing bound", err, bound)
			}
		})
	}
}

// A copy of a browser's cookie is worth nothing once its person has signed in
// there, also for a try the copy had begun before that.
func TestATryUnderWayEndsWithItsToken(t *testing.T) {
	t.Parallel()
	for name, password := range map[string]string{"wrong": wrongPassword, "right": goodPassword} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var hk armed
			p := newPW(t, pwOptions{edit: noTick, hooks: account.Hooks{Admitted: hk.hook}})
			u := passwordUser(t, p.mem, p.hasher, "alice@home", goodPassword)
			c := clientAt(1)
			c.Device = knownCookie(t, p.mem, u)
			var next access.Secret
			hk.arm(func(context.Context) {
				hk.disarm()
				next = nextCookie(t, p.mem, c.Device)
			})
			if in, err := p.login(t.Context(), c, "alice@home", password); !errors.Is(err, account.ErrInvalidCredentials) {
				t.Errorf("a try whose token ended before it was counted = %+v, %v; want ErrInvalidCredentials", in.User, err)
			}
			if next.IsZero() {
				t.Fatal("fixture: the hook never ran")
			}
			if got := triesOn(t, p.mem, next); got != 0 {
				t.Errorf("tries on the browser with its next token = %d, want none", got)
			}
		})
	}
}

// A right try takes back only its own count: once another sign-in there has
// started the count anew, it leaves that alone.
func TestARightTryTakesNothingBackFromTheNextToken(t *testing.T) {
	t.Parallel()
	fs := newFaultStore()
	p := newPW(t, pwOptions{store: fs, edit: noTick})
	u := passwordUser(t, p.mem, p.hasher, "alice@home", goodPassword)
	c := clientAt(1)
	c.Device = knownCookie(t, p.mem, u)
	var next access.Secret
	updates := 0
	fs.beforeUpdate = func(context.Context, int) {
		if updates++; updates == 2 { // the first counted the try, this one takes it back
			next = nextCookie(t, p.mem, c.Device)
			setTries(t, p.mem, next, 1)
		}
	}
	if _, err := p.login(t.Context(), c, "alice@home", goodPassword); err != nil {
		t.Fatalf("the right password = %v, want a sign-in", err)
	}
	if next.IsZero() {
		t.Fatal("fixture: the sign-in made no second Update")
	}
	if got := triesOn(t, p.mem, next); got != 1 {
		t.Errorf("tries on the browser with its next token = %d, want the 1 counted there", got)
	}
}

// A browser that only somebody else has signed in on is a new one for a person's
// own checks too: a right password there is right, and a wrong one counts on the
// new browsers' record.
func TestSomebodyElsesBrowserIsNewForOnesOwnChecks(t *testing.T) {
	t.Parallel()
	p := newPW(t, pwOptions{})
	alice, bob := passwordUser(t, p.mem, p.hasher, "alice@home", goodPassword), passwordUser(t, p.mem, p.hasher, "bob@home", goodPassword)
	c := localClient
	c.Device = knownCookie(t, p.mem, bob)
	pr := p.sessionPrincipal(t, alice, time.Now())
	if _, err := p.svc.StepUpPassword(t.Context(), c, pr, access.NewSecret(wrongPassword)); !errors.Is(err, account.ErrInvalidCredentials) {
		t.Fatalf("alice's wrong password = %v, want ErrInvalidCredentials", err)
	}
	requireNewBrowsersFailure(t, p, "alice@home", c.Device)
	is, err := p.svc.StepUpPassword(t.Context(), c, pr, access.NewSecret(goodPassword))
	if err != nil {
		t.Fatalf("alice's right password on bob's browser = %v, want her stepped up", err)
	}
	requireOtherBrowser(t, p.mem, c.Device, is.DeviceCookie)
}

// anyBrowser is a store that answers every token with one browser, as one that
// compares hashes loosely would.
type anyBrowser struct {
	account.Store
	b *access.Browser
}

func (s anyBrowser) View(ctx context.Context, fn func(account.Tx) error) error {
	return s.Store.View(ctx, func(tx account.Tx) error { return fn(anyBrowserTx{tx, s.b}) })
}

func (s anyBrowser) Update(ctx context.Context, fn func(account.Tx) error) error {
	return s.Store.Update(ctx, func(tx account.Tx) error { return fn(anyBrowserTx{tx, s.b}) })
}

type anyBrowserTx struct {
	account.Tx
	b *access.Browser
}

func (t anyBrowserTx) BrowserByHash(context.Context, access.Hash) (access.Browser, bool, error) {
	return *t.b, true, nil
}

func TestAStoresWrongBrowserIsNobodys(t *testing.T) {
	t.Parallel()
	var b access.Browser
	p := newPW(t, pwOptions{edit: func(c *account.Config) { c.Store = anyBrowser{c.Store, &b} }})
	u := passwordUser(t, p.mem, p.hasher, "alice@home", goodPassword)
	cookie := knownCookie(t, p.mem, u)
	b = *browserOf(t, p.mem, cookie)
	c := clientAt(1)
	c.Device = account.NewBrowserToken()
	if _, err := p.login(t.Context(), c, "alice@home", wrongPassword); !errors.Is(err, account.ErrInvalidCredentials) {
		t.Fatalf("a wrong password = %v, want ErrInvalidCredentials", err)
	}
	requireNewBrowsersFailure(t, p, "alice@home", cookie)
}
