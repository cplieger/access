package account_test

import (
	"bytes"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/internal/failreason"
	"github.com/cplieger/access/ratelimit"
)

// byIDReads is the single UserByID calls fs recorded, outside any Update:
// the cookie's own reads.
func byIDReads(fs *faultStore) int {
	n := 0
	for _, c := range fs.recorded() {
		if c.name == "UserByID" && c.update == 0 {
			n++
		}
	}
	return n
}

// callNames is calls' store method names, in order.
func callNames(calls []storeCall) []string {
	names := make([]string, len(calls))
	for i, c := range calls {
		names[i] = c.name
	}
	return names
}

// TestForeignCookieNeverLooksUpTypedName pins the known-browser read: a
// device cookie that opens reads its own user by ID and never the typed
// name, so one account's cookie learns nothing of another name. A cookie
// that does not match goes on as a new device, from the IP check on, as no
// cookie would.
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
	for _, typed := range []string{"bob@home", "nobody"} {
		t.Run("typing_"+typed+"_from_a_full_IP", func(t *testing.T) {
			t.Parallel()
			p, fs, alice := setup(t)
			if _, err := p.login(t.Context(), clientAt(1), "carol@home", wrongPassword); !errors.Is(err, account.ErrInvalidCredentials) {
				t.Fatalf("the IP's one attempt = %v, want ErrInvalidCredentials", err)
			}
			c := clientAt(1)
			c.Device = p.limiter.DeviceCookie(ratelimit.UserKey(alice.ID), 0, access.Secret{})
			fs.resetRecord()
			_, err := p.login(t.Context(), c, typed, goodPassword)
			if refused, ok := errors.AsType[*ratelimit.RefusedError](err); !ok || refused.Dimension != "ip" {
				t.Errorf("alice's cookie typing %s = %v, want the IP's refusal", typed, err)
			}
			if names := callNames(fs.recorded()); len(names) != 1 || names[0] != "UserByID" {
				t.Errorf("store calls = %v, want the cookie's own UserByID alone", names)
			}
		})
	}
	t.Run("a_matching_cookie_reads_no_name_first", func(t *testing.T) {
		t.Parallel()
		p, fs, alice := setup(t)
		c := clientAt(2)
		c.Device = p.limiter.DeviceCookie(ratelimit.UserKey(alice.ID), 0, access.Secret{})
		fs.resetRecord()
		if _, err := p.login(t.Context(), c, "alice@home", goodPassword); err != nil {
			t.Fatalf("alice's known browser = %v, want a sign-in", err)
		}
		calls := fs.recorded()
		if len(calls) == 0 || calls[0].name != "UserByID" {
			t.Fatalf("store calls = %v, want the cookie's UserByID first", callNames(calls))
		}
		for _, call := range calls {
			if call.name == "UserByUsername" && call.update == 0 {
				t.Errorf("store calls = %v: the known browser looked the name up outside the count", callNames(calls))
			}
		}
	})
	t.Run("a_foreign_cookie_signs_in_as_a_new_device", func(t *testing.T) {
		t.Parallel()
		p, _, alice := setup(t)
		c := clientAt(2)
		c.Device = p.limiter.DeviceCookie(ratelimit.UserKey(alice.ID), 0, access.Secret{})
		if _, err := p.login(t.Context(), c, "bob@home", wrongPassword); !errors.Is(err, account.ErrInvalidCredentials) {
			t.Fatalf("alice's cookie typing a wrong password for bob = %v, want ErrInvalidCredentials", err)
		}
		untrusted, _ := failureOf(t, p.mem, p.svc, "bob@home", access.MethodPassword, false)
		if _, found := failureOf(t, p.mem, p.svc, "bob@home", access.MethodPassword, true); found || untrusted.Count != 1 {
			t.Errorf("bob's untrusted record = %+v, trusted record found = %t, want the failure counted as a new device's", untrusted, found)
		}
		c.Peer = clientAt(3).Peer // the IP's one attempt is spent
		in, err := p.login(t.Context(), c, "bob@home", goodPassword)
		if err != nil || in.User == nil || in.User.Username != "bob@home" {
			t.Fatalf("alice's cookie typing bob's password = %+v, %v, want bob signed in", in.User, err)
		}
	})
	t.Run("a_disabled_accounts_cookie_goes_on_as_a_new_device", func(t *testing.T) {
		t.Parallel()
		p, _, alice := setup(t)
		alice.Enabled = false
		if err := p.mem.UpdateUser(t.Context(), alice); err != nil {
			t.Fatalf("UpdateUser: %v", err)
		}
		c := clientAt(2)
		c.Device = p.limiter.DeviceCookie(ratelimit.UserKey(alice.ID), 0, access.Secret{})
		if _, err := p.login(t.Context(), c, "alice@home", goodPassword); !errors.Is(err, account.ErrInvalidCredentials) {
			t.Fatalf("a disabled account's known browser = %v, want ErrInvalidCredentials", err)
		}
		untrusted, _ := failureOf(t, p.mem, p.svc, "alice@home", access.MethodPassword, false)
		if _, found := failureOf(t, p.mem, p.svc, "alice@home", access.MethodPassword, true); found || untrusted.Count != 1 {
			t.Errorf("untrusted record = %+v, trusted record found = %t, want the failure counted as a new device's", untrusted, found)
		}
	})
}

// TestTrustedWindowCountsEveryTry pins the account's Trusted window: every
// sign-in from a device cookie of one account, over all its browsers,
// successes, foreign names and a missing user included, shares one window
// on the sealed user ID, charged before the cookie's read. Past it a try
// goes on as a new device with no cookie read, as a request without a
// cookie would, under the new-device limits; another account keeps its
// own window.
func TestTrustedWindowCountsEveryTry(t *testing.T) {
	t.Parallel()
	const limit = 3
	setup := func(t *testing.T, edit func(*ratelimit.Config)) (*pwFixture, *faultStore, *access.User) {
		t.Helper()
		fs := newFaultStore()
		p := newPW(t, pwOptions{store: fs, limiter: func(c *ratelimit.Config) {
			c.Trusted = ratelimit.Rate{Limit: limit, Window: time.Hour}
			if edit != nil {
				edit(c)
			}
		}})
		return p, fs, passwordUser(t, p.mem, p.hasher, "alice@home", goodPassword)
	}
	browser := func(p *pwFixture, i int, u *access.User) account.Client {
		c := clientAt(i)
		c.Device = p.limiter.DeviceCookie(ratelimit.UserKey(u.ID), 0, access.Secret{})
		return c
	}
	// asNewDevice signs in with c and with a cookieless client of its
	// own address in turn, and wants the same store calls from both.
	asNewDevice := func(t *testing.T, p *pwFixture, fs *faultStore, c account.Client, i int) {
		t.Helper()
		fs.resetRecord()
		if _, err := p.login(t.Context(), c, "alice@home", goodPassword); err != nil {
			t.Fatalf("a try past the window = %v, want a sign-in as a new device", err)
		}
		past := callNames(fs.recorded())
		fs.resetRecord()
		if _, err := p.login(t.Context(), clientAt(i), "alice@home", goodPassword); err != nil {
			t.Fatalf("a sign-in without a cookie = %v", err)
		}
		if plain := callNames(fs.recorded()); !slices.Equal(past, plain) {
			t.Errorf("store calls past the window = %v, want a new device's %v", past, plain)
		}
	}
	t.Run("every_browser_and_every_answer", func(t *testing.T) {
		t.Parallel()
		p, fs, alice := setup(t, nil)
		bob := passwordUser(t, p.mem, p.hasher, "bob@home", goodPassword)
		if _, err := p.login(t.Context(), browser(p, 1, alice), "alice@home", goodPassword); err != nil {
			t.Fatalf("alice's first browser = %v, want a sign-in", err)
		}
		if _, err := p.login(t.Context(), browser(p, 2, alice), "alice@home", wrongPassword); !errors.Is(err, account.ErrInvalidCredentials) {
			t.Fatalf("alice's second browser = %v, want ErrInvalidCredentials", err)
		}
		if _, err := p.login(t.Context(), browser(p, 3, alice), "bob@home", goodPassword); err != nil {
			t.Fatalf("alice's third browser typing bob = %v, want bob signed in", err)
		}
		asNewDevice(t, p, fs, browser(p, 4, alice), 5)
		fs.resetRecord()
		if _, err := p.login(t.Context(), browser(p, 6, bob), "bob@home", goodPassword); err != nil {
			t.Fatalf("bob's browser after alice's window filled = %v, want a sign-in", err)
		}
		if names := callNames(fs.recorded()); len(names) == 0 || names[0] != "UserByID" {
			t.Errorf("bob's browser made the store calls %v, want its own UserByID first", names)
		}
	})
	t.Run("a_cookie_that_no_longer_matches_charges_once_per_try", func(t *testing.T) {
		t.Parallel()
		p, fs, alice := setup(t, nil)
		c := browser(p, 1, alice)
		alice.Enabled = false
		if err := p.mem.UpdateUser(t.Context(), alice); err != nil {
			t.Fatalf("UpdateUser: %v", err)
		}
		for i := range limit + 2 {
			fs.resetRecord()
			if _, err := p.login(t.Context(), c, "alice@home", goodPassword); !errors.Is(err, account.ErrInvalidCredentials) {
				t.Fatalf("a disabled account's cookie = %v, want ErrInvalidCredentials", err)
			}
			want := 0
			if i < limit {
				want = 1
			}
			if got := byIDReads(fs); got != want {
				t.Errorf("try %d read the cookie's user %d times, want %d: once inside the window, never past it", i+1, got, want)
			}
		}
	})
	t.Run("a_missing_user_still_costs_a_try", func(t *testing.T) {
		t.Parallel()
		p, fs, _ := setup(t, nil)
		c := clientAt(1)
		c.Device = p.limiter.DeviceCookie(ratelimit.UserKey(1<<40), 0, access.Secret{})
		for i := range limit {
			fs.resetRecord()
			if _, err := p.login(t.Context(), c, "alice@home", goodPassword); err != nil {
				t.Fatalf("a missing user's cookie typing alice = %v, want alice signed in as a new device", err)
			}
			if names := callNames(fs.recorded()); len(names) == 0 || names[0] != "UserByID" || byIDReads(fs) != 1 {
				t.Errorf("try %d made the store calls %v, want the cookie's one UserByID first", i+1, names)
			}
		}
		asNewDevice(t, p, fs, c, 2)
	})
	t.Run("the_new_device_limits_apply_past_it", func(t *testing.T) {
		t.Parallel()
		p, fs, alice := setup(t, func(c *ratelimit.Config) {
			c.IP = ratelimit.Rate{Limit: 1, Window: time.Hour}
			c.Account = ratelimit.Rate{Limit: 1, Window: time.Hour}
		})
		for i := range limit {
			if _, err := p.login(t.Context(), browser(p, 10+i, alice), "alice@home", goodPassword); err != nil {
				t.Fatalf("alice's browser %d = %v, want a sign-in", i, err)
			}
		}
		if _, err := p.login(t.Context(), clientAt(20), "carol@home", wrongPassword); !errors.Is(err, account.ErrInvalidCredentials) {
			t.Fatalf("the address's one attempt = %v, want ErrInvalidCredentials", err)
		}
		fs.resetRecord()
		_, err := p.login(t.Context(), browser(p, 20, alice), "alice@home", goodPassword)
		if refused, ok := errors.AsType[*ratelimit.RefusedError](err); !ok || refused.Dimension != "ip" {
			t.Errorf("a try past the window from a full IP = %v, want the IP's refusal", err)
		}
		if names := callNames(fs.recorded()); len(names) != 0 {
			t.Errorf("a try past the window from a full IP made the store calls %v, want none", names)
		}
		if _, err := p.login(t.Context(), clientAt(21), "alice@home", wrongPassword); !errors.Is(err, account.ErrInvalidCredentials) {
			t.Fatalf("alice's one new-device failure = %v, want ErrInvalidCredentials", err)
		}
		_, err = p.login(t.Context(), browser(p, 22, alice), "alice@home", goodPassword)
		if !errors.Is(err, account.ErrInvalidCredentials) || failreason.Of(err) != failreason.AccountLimited {
			t.Errorf("a try past the window on a full new-device window = %v (reason %q), want the masked answer", err, failreason.Of(err))
		}
		if rec, _ := failureOf(t, p.mem, p.svc, "alice@home", access.MethodPassword, false); rec.Count != 1 {
			t.Errorf("alice's new-device record = %+v after the masked try, want its one failure alone", rec)
		}
	})
}

// TestSecondStepKeepsStepOnesDevice pins one device-trust decision per
// sign-in, its admission's: a second step trusts the cookie step 1 trusted
// while the request still presents it, and no other, so a try past a full
// Trusted window, a cookie added or swapped after step 1 and a replaced
// ticket keep step 1's answer.
func TestSecondStepKeepsStepOnesDevice(t *testing.T) {
	t.Parallel()
	// fixture's Service clock stands still, so every code a subtest makes
	// is right, or wrong, at the step the Service reads.
	fixture := func(t *testing.T, r account.Rules, edit func(*ratelimit.Config)) *sfFixture {
		t.Helper()
		f := newSF(t, r, pwOptions{limiter: func(c *ratelimit.Config) {
			c.Trusted = ratelimit.Rate{Limit: 1, Window: time.Hour}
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
	// fullAccountWindow fills alice's window of attempts without a device
	// cookie, an Account rate of one an hour, with one new device's failure.
	fullAccountWindow := func(c *ratelimit.Config) { c.Account = ratelimit.Rate{Limit: 1, Window: time.Hour} }
	fillAccountWindow := func(t *testing.T, f *sfFixture) {
		t.Helper()
		if _, err := f.login(t.Context(), clientAt(9), "alice@home", wrongPassword); !errors.Is(err, account.ErrInvalidCredentials) {
			t.Fatalf("the window's one new-device failure = %v, want ErrInvalidCredentials", err)
		}
	}
	// enrolTOTP is a TOTP enrolment's begin and finish on ticket from c; a
	// finish from the device step 1 trusted is admitted on its device bucket,
	// and one from any other is refused on the full account window.
	enrolTOTP := func(t *testing.T, f *sfFixture, c account.Client, ticket access.Secret, trusted bool) {
		t.Helper()
		e, err := f.svc.PendingTOTPBegin(t.Context(), c, ticket)
		if err != nil {
			t.Fatalf("PendingTOTPBegin = %v", err)
		}
		_, err = f.svc.PendingTOTPFinish(t.Context(), c, ticket, codeAt(secretOf(t, account.TOTPEnrolment{URI: e.URI, Text: e.Text}), f.now()))
		refused, limited := errors.AsType[*ratelimit.RefusedError](err)
		switch {
		case trusted && err != nil:
			t.Errorf("the enrolment finish from step 1's device = %v, want its device bucket to admit it", err)
		case !trusted && (!limited || refused.Dimension != "account"):
			t.Errorf("the enrolment finish from another device = %v, want the full account window's refusal", err)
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
	// countedTrusted makes one wrong-code try on ticket from c and answers
	// whether its failure counted in the trusted record.
	countedTrusted := func(t *testing.T, f *sfFixture, c account.Client, ticket access.Secret, secret []byte) bool {
		t.Helper()
		if _, err := f.svc.SignInWithCode(t.Context(), c, ticket, wrongCodeAt(secret, f.now())); codeReason(err) != account.ReasonCodeInvalid {
			t.Fatalf("a wrong code = %v, want ReasonCodeInvalid", err)
		}
		trusted, inTrusted := totpFailures(t, f.mem, f.svc, "alice@home", true)
		untrusted, inUntrusted := totpFailures(t, f.mem, f.svc, "alice@home", false)
		switch {
		case inTrusted && trusted.Count == 1 && !inUntrusted:
			return true
		case inUntrusted && untrusted.Count == 1 && !inTrusted:
			return false
		}
		t.Fatalf("TOTP records trusted %+v (%t) and untrusted %+v (%t), want one failure in one of them", trusted, inTrusted, untrusted, inUntrusted)
		return false
	}
	t.Run("step_ones_cookie_keeps_its_trust", func(t *testing.T) {
		t.Parallel()
		f, _, secret := setup(t, nil)
		x := f.knownDevice("alice@home")
		if !countedTrusted(t, f, from(1, x), ticketFrom(t, f, from(1, x), access.MethodTOTP), secret) {
			t.Error("a second step from step 1's known browser counted as a new device's")
		}
	})
	// A sign-in completed in another tab seals the browser's cookie again
	// for the same device.
	t.Run("a_fresh_seal_of_step_ones_device_keeps_its_trust", func(t *testing.T) {
		t.Parallel()
		f, u, secret := setup(t, nil)
		x := f.knownDevice("alice@home")
		ticket := ticketFrom(t, f, from(1, x), access.MethodTOTP)
		if !countedTrusted(t, f, from(1, f.limiter.DeviceCookie(ratelimit.UserKey(u.ID), 0, x)), ticket, secret) {
			t.Error("a second step from a fresh seal of step 1's device counted as a new device's")
		}
	})
	for name, cookies := range map[string]func(x, y access.Secret) (step1, step2 access.Secret){
		"another_cookie_of_the_account": func(x, y access.Secret) (access.Secret, access.Secret) { return x, y },
		"no_cookie_at_the_second_step":  func(x, _ access.Secret) (access.Secret, access.Secret) { return x, access.Secret{} },
		"a_cookie_added_after_step_1":   func(x, _ access.Secret) (access.Secret, access.Secret) { return access.Secret{}, x },
	} {
		t.Run(name+"_is_a_new_device", func(t *testing.T) {
			t.Parallel()
			f, _, secret := setup(t, nil)
			step1, step2 := cookies(f.knownDevice("alice@home"), f.knownDevice("alice@home"))
			if countedTrusted(t, f, from(1, step2), ticketFrom(t, f, from(1, step1), access.MethodTOTP), secret) {
				t.Error("a second step trusted a cookie step 1 did not")
			}
		})
	}
	t.Run("a_try_past_the_trusted_window_stays_a_new_device", func(t *testing.T) {
		t.Parallel()
		f, _, secret := setup(t, nil)
		x := f.knownDevice("alice@home")
		ticketFrom(t, f, from(1, x), access.MethodTOTP)
		past := ticketFrom(t, f, from(1, x), access.MethodTOTP)
		if countedTrusted(t, f, from(1, x), past, secret) {
			t.Error("the second step of a sign-in admitted past the Trusted window trusted its cookie")
		}
	})
	// Both replacements of a ticket, a recovery code's and a temporary
	// password's staged replacement, keep step 1's device for the enrolment
	// finish, which meets a full account window, even when the replacing
	// request presents another device's cookie.
	for name, swap := range map[string]bool{"keeps_step_ones_cookie": false, "refuses_another_cookie": true} {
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
	// 1's device trust; the drafts' helpers (setupDraft, inviteDraft, the
	// registration draft) check theirs.
	t.Run("every_ticket_carries_step_ones_binding", func(t *testing.T) {
		t.Parallel()
		bound := func(t *testing.T, f *sfFixture, what string, ticket access.Secret, trusted bool) {
			t.Helper()
			if got, ok := account.TicketOf(f.svc, ticket); !ok || !got.Bound || got.Trusted != trusted {
				t.Errorf("%s: ticket %+v (live %t), want bound and trusted %t", what, got, ok, trusted)
			}
		}
		f, u, _ := setup(t, nil)
		storeKnownRecoveryCode(t, f, u)
		x := f.knownDevice("alice@home")
		bound(t, f, "a password from a new device", ticketFrom(t, f, from(2, access.Secret{}), access.MethodTOTP, access.MethodRecoveryCode), false)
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
		bound(t, g, "a temporary password from a new device", pending(t, out, err, account.NextSetCredential, access.MethodPassword, access.MethodPasskey).Ticket, false)
	})
}

// TestPasskeySecondStepKeepsStepOnesDevice: a passkey second step trusts
// only step 1's device, as every later step does. With the account window
// for untrusted clients full, a fresh seal of step 1's device finishes on
// its device bucket and another device's cookie meets the full window. The
// ratelimit tests cover a fresh seal past step 1's cookie's expiry.
func TestPasskeySecondStepKeepsStepOnesDevice(t *testing.T) {
	t.Parallel()
	for name, sameDevice := range map[string]bool{"a_fresh_seal_of_step_ones_device_finishes": true, "another_device_meets_the_full_window": false} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			p := newPK(t, pwOptions{
				rules:   func() account.Rules { return account.Rules{RequireSecondFactor: true, HTTPSOrigin: testHTTPSOrigin} },
				limiter: func(c *ratelimit.Config) { c.Account = ratelimit.Rate{Limit: 1, Window: time.Hour} },
			})
			u := passwordUser(t, p.mem, p.hasher, "alice@home", goodPassword)
			dev := accesstest.NewPasskeyDevice(t)
			p.enrol(t, u, dev)
			x := p.limiter.DeviceCookie(ratelimit.UserKey(u.ID), 0, access.Secret{})
			step1 := clientAt(1)
			step1.Device = x
			out, err := p.step1(t.Context(), step1, "alice@home", goodPassword)
			ticket := pending(t, out, err, account.NextSecondFactor, access.MethodPasskey, access.MethodRecoveryCode).Ticket
			if _, err := p.login(t.Context(), clientAt(9), "alice@home", wrongPassword); !errors.Is(err, account.ErrInvalidCredentials) {
				t.Fatalf("the window's one new-device failure = %v, want ErrInvalidCredentials", err)
			}
			finish := clientAt(1)
			finish.Device = p.limiter.DeviceCookie(ratelimit.UserKey(u.ID), 0, access.Secret{})
			if sameDevice {
				finish.Device = p.limiter.DeviceCookie(ratelimit.UserKey(u.ID), 0, x)
			}
			pc, err := p.svc.SecondFactorPasskeyBegin(t.Context(), finish, ticket)
			if err != nil {
				t.Fatalf("SecondFactorPasskeyBegin = %v", err)
			}
			_, err = p.svc.SecondFactorPasskeyFinish(t.Context(), finish, pc.ID, bytes.NewReader(dev.Assert(pc.Options)))
			refused, limited := errors.AsType[*ratelimit.RefusedError](err)
			switch {
			case sameDevice && err != nil:
				t.Errorf("the passkey finish from a fresh seal of step 1's device = %v, want its device bucket to admit it", err)
			case !sameDevice && (!limited || refused.Dimension != "account"):
				t.Errorf("the passkey finish from another device = %v, want the full account window's refusal", err)
			}
		})
	}
}
