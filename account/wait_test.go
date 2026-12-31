package account_test

import (
	"errors"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/internal/failreason"
	"github.com/cplieger/access/ratelimit"
	"github.com/cplieger/go/core/masked"
)

// attacked is an app where strangers fail on alice@home, from as many addresses as it takes.
type attacked struct {
	*sfFixture
	alice *access.User
	from  int
}

func newAttacked(t *testing.T, o pwOptions) *attacked {
	t.Helper()
	f := newSF(t, account.Rules{HTTPSOrigin: testHTTPSOrigin}, o)
	at := time.Now().Truncate(time.Millisecond) // it stands until pass
	f.at.Store(&at)
	return &attacked{sfFixture: f, alice: passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)}
}

func (a *attacked) pass(d time.Duration) {
	at := a.now().Add(d)
	a.at.Store(&at)
}

// fail is n wrong passwords on name, each from an address of its own, and none of them
// waits for the one before it.
func (a *attacked) fail(t *testing.T, name string, n int) {
	t.Helper()
	for i := range n {
		if i > 0 {
			a.waited(t, name)
		}
		a.from++
		if _, err := a.login(t.Context(), clientAt(1000+a.from), name, wrongPassword); !errors.Is(err, account.ErrInvalidCredentials) {
			t.Fatalf("a wrong password on %s = %v, want ErrInvalidCredentials", name, err)
		}
	}
}

// looked reports whether a password on name is compared now, by its count.
func (a *attacked) looked(t *testing.T, name, pw string) bool {
	t.Helper()
	before, _ := failureOf(t, a.mem, a.svc, name, access.MethodPassword)
	a.from++
	_, err := a.step1(t.Context(), clientAt(1000+a.from), name, pw)
	if err != nil && !errors.Is(err, account.ErrInvalidCredentials) {
		t.Fatalf("a sign-in on %s = %v", name, err)
	}
	after, _ := failureOf(t, a.mem, a.svc, name, access.MethodPassword)
	return after.Count != before.Count
}

// TestTheWaitDoubles from half a minute at the tenth wrong password in a row to twelve
// hours, the same for a name nobody has.
func TestTheWaitDoubles(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"alice@home", "nobody@home"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			a := newAttacked(t, pwOptions{})
			a.fail(t, name, 10)
			wait := 30 * time.Second
			for i := range 13 {
				a.pass(wait - time.Millisecond)
				if a.looked(t, name, wrongPassword) {
					t.Fatalf("a try before the end of wait %d of %s is looked at", i+1, wait)
				}
				a.pass(time.Millisecond)
				if !a.looked(t, name, wrongPassword) {
					t.Fatalf("a try after wait %d of %s is not looked at", i+1, wait)
				}
				wait = min(2*wait, 12*time.Hour)
			}
		})
	}
}

// TestATryDuringTheWait answers as a wrong password and is none: a right one too, and it
// makes the wait no longer.
func TestATryDuringTheWait(t *testing.T) {
	t.Parallel()
	a := newAttacked(t, pwOptions{})
	a.fail(t, "alice@home", 9)
	if !a.looked(t, "alice@home", wrongPassword) {
		t.Fatal("the tenth in a row is not looked at")
	}
	before, _ := failureOf(t, a.mem, a.svc, "alice@home", access.MethodPassword)
	a.pass(20 * time.Second)
	for _, pw := range []string{goodPassword, wrongPassword} {
		out, err := a.step1(t.Context(), clientAt(1), "alice@home", pw)
		if !errors.Is(err, account.ErrInvalidCredentials) || err.Error() != account.ErrInvalidCredentials.Error() || failreason.Of(err) != failreason.AccountWaiting {
			t.Errorf("%q during the wait = %+v, %v (%q); want the answer to a wrong password, for the log account_waiting", pw, out, err, failreason.Of(err))
		}
	}
	after, _ := failureOf(t, a.mem, a.svc, "alice@home", access.MethodPassword)
	if after.Count != before.Count || !after.LastAt.Equal(before.LastAt) || after.Revision == before.Revision {
		t.Errorf("the record = %+v, want %+v with another revision, or the store has less to do", after, before)
	}
	a.pass(10 * time.Second)
	if _, err := a.login(t.Context(), clientAt(1), "alice@home", goodPassword); err != nil {
		t.Errorf("the right password after the wait = %v, want a session", err)
	}
	if rec, _ := failureOf(t, a.mem, a.svc, "alice@home", access.MethodPassword); rec.Count != 0 || rec.Locked {
		t.Errorf("the record after a right password = %+v, want a count of 0", rec)
	}
}

// TestWhoGetsInDuringTheWait: everybody who has something better than a password on a
// browser nobody knows.
func TestWhoGetsInDuringTheWait(t *testing.T) {
	t.Parallel()
	a := newAttacked(t, pwOptions{})
	in, err := a.login(t.Context(), clientAt(1), "alice@home", goodPassword)
	if err != nil {
		t.Fatal(err)
	}
	known := clientAt(1)
	known.Device = in.DeviceCookie
	a.fail(t, "alice@home", 12)
	if _, err := a.login(t.Context(), known, "alice@home", goodPassword); err != nil {
		t.Errorf("a browser she uses = %v, want a session", err)
	}
	if a.looked(t, "alice@home", wrongPassword) {
		t.Error("her sign-in on a known browser ends the strangers' wait")
	}
	if !a.looked(t, "bob@home", wrongPassword) {
		t.Error("another name waits too")
	}
}

// TestATemporaryPasswordDuringAnAttack gets its person in, also while the wait or the
// account's window lets nobody else try. A wrong one still counts nothing.
func TestATemporaryPasswordDuringAnAttack(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		limiter func(*ratelimit.Config)
		fail    int
	}{
		"the_wait":           {fail: 12},
		"the_window_is_full": {fail: 3, limiter: func(c *ratelimit.Config) { c.Account = ratelimit.Rate{Limit: 3, Window: time.Hour} }},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			a := newAttacked(t, pwOptions{limiter: tc.limiter})
			temporary := issueTemp(t, a.sfFixture, account.OutOfBand("cli"), a.alice)
			a.fail(t, "alice@home", tc.fail)
			if a.looked(t, "alice@home", wrongPassword) {
				t.Fatal("the fixture lets a stranger try")
			}
			out, err := a.step1(t.Context(), clientAt(1), "alice@home", temporary)
			pending(t, out, err, account.NextSetCredential, access.MethodPassword, access.MethodPasskey)
		})
	}
}

// TestTheSecondStepDuringAnAttack: whoever has passed the first step, by a link or a
// temporary password, is not stopped at the code by the wrong passwords of others.
func TestTheSecondStepDuringAnAttack(t *testing.T) {
	t.Parallel()
	a := newAttacked(t, pwOptions{limiter: func(c *ratelimit.Config) { c.Account = ratelimit.Rate{Limit: 3, Window: time.Hour} }})
	secret := sealTOTP(t, a.mem, a.sealer, a.alice)
	temporary := issueTemp(t, a.sfFixture, account.OutOfBand("cli"), a.alice)
	a.fail(t, "alice@home", 3)
	out, err := a.step1(t.Context(), clientAt(1), "alice@home", temporary)
	ticket := pending(t, out, err, account.NextSecondFactor, access.MethodTOTP).Ticket
	for range 2 {
		if _, err := a.svc.SignInWithCode(t.Context(), clientAt(1), ticket, wrongCodeAt(secret, a.now())); !errors.Is(err, account.ErrCodeInvalid) {
			t.Fatalf("a wrong code = %v, want ErrCodeInvalid", err)
		}
	}
	out, err = a.svc.SignInWithCode(t.Context(), clientAt(1), ticket, codeAt(secret, a.now()))
	pending(t, out, err, account.NextSetCredential, access.MethodPassword, access.MethodPasskey)
}

// TestTheLockTakesWeeks of an attack that never stops, and a clock that is set back keeps
// nobody waiting for it.
func TestTheLockTakesWeeks(t *testing.T) {
	t.Parallel()
	a := newAttacked(t, pwOptions{})
	began := a.now()
	for tries := 0; ; tries++ {
		if rec, _ := failureOf(t, a.mem, a.svc, "alice@home", access.MethodPassword); rec.Locked {
			break
		}
		if tries > 2000 {
			t.Fatal("no lock after 2000 tries")
		}
		a.fail(t, "alice@home", 1)
		a.pass(4 * time.Hour)
	}
	if took := a.now().Sub(began); took < 35*24*time.Hour {
		t.Errorf("the lock came after %s, want five weeks or more", took)
	}

	b := newAttacked(t, pwOptions{})
	b.fail(t, "alice@home", 12)
	b.pass(-24 * time.Hour)
	if _, err := b.login(t.Context(), clientAt(1), "alice@home", goodPassword); err != nil {
		t.Errorf("the right password after the clock was set back = %v, want a session", err)
	}
}

// TestWhoSeesTheWait: an admin in the list of people, and its person on their own page.
func TestWhoSeesTheWait(t *testing.T) {
	t.Parallel()
	a := newAttacked(t, pwOptions{})
	owner := passwordUser(t, a.mem, a.hasher, "root@home", goodPassword)
	owner.Owner = true
	if err := a.mem.UpdateUser(t.Context(), owner); err != nil {
		t.Fatal(err)
	}
	same := func(a, b account.FailedTries) bool {
		return a.WaitUntil.Equal(b.WaitUntil) && a.LastAt.Equal(b.LastAt) && a.Method == b.Method && a.Count == b.Count && a.Locked == b.Locked
	}
	seen := func(want account.FailedTries, when string) {
		t.Helper()
		listed, err := a.svc.Users(t.Context(), a.sessionPrincipal(t, owner, a.now()))
		if err != nil {
			t.Fatal(err)
		}
		for i := range listed {
			tries := listed[i].PasswordTries
			if listed[i].User.ID == a.alice.ID && !same(tries, want) || listed[i].User.ID == owner.ID && tries != (account.FailedTries{}) {
				t.Errorf("%s the list says %+v of %s, want %+v of alice", when, tries, listed[i].User.Username, want)
			}
		}
		page, err := a.svc.Activity(t.Context(), a.sessionPrincipal(t, a.alice, a.now()), account.ActivityFilter{})
		if err != nil || len(page.FailedTries) != 1 || !same(page.FailedTries[0], want) {
			t.Errorf("%s her own page says %+v, %v; want %+v", when, page.FailedTries, err, want)
		}
	}
	last := a.now()
	a.fail(t, "alice@home", 9)
	seen(account.FailedTries{Method: access.MethodPassword, Count: 9, LastAt: last}, "after nine")
	a.fail(t, "alice@home", 1)
	seen(account.FailedTries{Method: access.MethodPassword, Count: 10, LastAt: last, WaitUntil: a.now().Add(30 * time.Second)}, "after ten")
	a.pass(30 * time.Second)
	seen(account.FailedTries{Method: access.MethodPassword, Count: 10, LastAt: last}, "after the wait")
	a.fail(t, "alice@home", 1)
	rec, _ := failureOf(t, a.mem, a.svc, "alice@home", access.MethodPassword)
	rec.Count, rec.Locked, rec.LockedAt = account.FailureCap, true, a.now()
	storeFailure(t, a.mem, a.svc, rec, "alice@home")
	seen(account.FailedTries{Method: access.MethodPassword, Count: account.FailureCap, Locked: true, LastAt: a.now()}, "once it is locked, which waits for nothing")
	storeFailure(t, a.mem, a.svc, account.FailureCount{Method: access.MethodTOTP, Count: 20, LastAt: a.now()}, "alice@home")
	page, err := a.svc.Activity(t.Context(), a.sessionPrincipal(t, a.alice, a.now()), account.ActivityFilter{})
	if err != nil {
		t.Fatal(err)
	}
	for _, tries := range page.FailedTries {
		if !tries.WaitUntil.IsZero() {
			t.Errorf("her page says %+v, want no wait: only a password waits", tries)
		}
	}
}

// TestTryingOnDuringTheWait takes nothing of the account's window, or its person would be
// kept out for an hour after a wait of half a minute.
func TestTryingOnDuringTheWait(t *testing.T) {
	t.Parallel()
	a := newAttacked(t, pwOptions{limiter: func(c *ratelimit.Config) { c.Account = ratelimit.DefaultConfig().Account }})
	a.fail(t, "alice@home", 10)
	for range 15 {
		if a.looked(t, "alice@home", wrongPassword) {
			t.Fatal("a try during the wait is looked at")
		}
	}
	a.pass(30 * time.Second)
	if _, err := a.login(t.Context(), clientAt(1), "alice@home", goodPassword); err != nil {
		t.Errorf("the right password when the wait is over = %v (%q), want a session", err, failreason.Of(err))
	}
}

// TestSomebodySignedInDuringTheWait confirms with their password all the same, also on a
// browser that is not known any more.
func TestSomebodySignedInDuringTheWait(t *testing.T) {
	t.Parallel()
	a := newAttacked(t, pwOptions{})
	a.fail(t, "alice@home", 12)
	if _, err := a.svc.StepUpPassword(t.Context(), clientAt(1), a.sessionPrincipal(t, a.alice, a.now()), masked.NewSecret(goodPassword), ""); err != nil {
		t.Errorf("a step-up during the wait = %v, want it done", err)
	}
}

// TestAnInvitedPersonDuringAnAttack sets up their second factor while strangers try
// passwords on the address, which nobody has yet.
func TestAnInvitedPersonDuringAnAttack(t *testing.T) {
	t.Parallel()
	f := newSF(t, ruleOn, pwOptions{limiter: func(c *ratelimit.Config) { c.Account = ratelimit.Rate{Limit: 2, Window: time.Hour} }})
	owner := mustOwner(t, f.mem, "root@home")
	ticket := inviteDraft(t, f, f.invite(t, f.sessionPrincipal(t, owner, time.Now()), userRights))
	for i := range 2 {
		f.failN(t, clientAt(i), "newcomer@home", 1)
	}
	if _, err := f.login(t.Context(), clientAt(3), "newcomer@home", wrongPassword); failreason.Of(err) != failreason.AccountLimited {
		t.Fatalf("the fixture's window is not full: %v (%q)", err, failreason.Of(err))
	}
	if _, _, err := pendingEnrolTOTP(t, f, localClient, ticket); err != nil {
		t.Errorf("their second factor = %v, want an account", err)
	}
}

// TestAPersonHearsOfAnAttack once for each row of wrong passwords, by an entry of their
// log, by the app's own way to tell people, and by mail.
func TestAPersonHearsOfAnAttack(t *testing.T) {
	t.Parallel()
	w := newLinkWorld(t, linkRules())
	a := &attacked{sfFixture: w.sfFixture, alice: w.alice}
	at := time.Now().Truncate(time.Millisecond)
	a.at.Store(&at)
	told := func(want int, when string) {
		t.Helper()
		w.post.mu.Lock()
		before := len(w.post.letters)
		w.post.mu.Unlock()
		had := len(eventsOf(a.events, account.EventPasswordAttacked))
		if err := account.SweepFailures(t.Context(), a.svc); err != nil {
			t.Fatal(err)
		}
		evs := eventsOf(a.events, account.EventPasswordAttacked)[had:]
		if len(evs) != want || want == 1 && (evs[0].UserID != a.alice.ID || evs[0].Method != access.MethodPassword) {
			t.Errorf("%s the events are %+v, want %d of alice from before", when, evs, want)
		}
		letters := w.notes(t)[before:]
		if len(letters) != want || want == 1 && (letters[0].Kind != account.LetterChange || letters[0].Change != account.EventPasswordAttacked || letters[0].To != "alice@home") {
			t.Errorf("%s the mails are %+v, want %d", when, letters, want)
		}
	}
	a.fail(t, "alice@home", 9)
	a.fail(t, "nobody@home", 12)
	told(0, "after nine")
	a.waited(t, "alice@home")
	a.fail(t, "alice@home", 1)
	a.pass(time.Minute)
	told(1, "after ten")
	a.waited(t, "alice@home")
	a.fail(t, "alice@home", 8)
	told(0, "after eight more")
	a.waited(t, "alice@home")
	if _, err := a.login(t.Context(), clientAt(1), "alice@home", goodPassword); err != nil {
		t.Fatal(err)
	}
	a.pass(time.Hour)
	a.fail(t, "alice@home", 10)
	told(0, "while the tenth may still be compared")
	a.pass(time.Minute)
	told(1, "after ten more, once she has signed in")

	if _, err := a.login(t.Context(), clientAt(1), "alice@home", goodPassword); err != nil {
		t.Fatal(err)
	}
	a.fail(t, "alice@home", 10)
	a.pass(-24 * time.Hour)
	told(1, "when the clock has been set back since the tenth")
}

// TestTheNewPasswordDuringAnAttack signs in where it was set: without that a temporary
// password would only lead back to a browser nobody knows, and to the same refusal.
func TestTheNewPasswordDuringAnAttack(t *testing.T) {
	t.Parallel()
	a := newAttacked(t, pwOptions{limiter: func(c *ratelimit.Config) { c.Account = ratelimit.Rate{Limit: 12, Window: time.Hour} }})
	temporary := issueTemp(t, a.sfFixture, account.OutOfBand("cli"), a.alice)
	a.fail(t, "alice@home", 12)
	c := clientAt(1)
	out, err := a.step1(t.Context(), c, "alice@home", temporary)
	ticket := pending(t, out, err, account.NextSetCredential, access.MethodPassword, access.MethodPasskey).Ticket
	out, err = a.svc.SetCredentialPassword(t.Context(), c, ticket, masked.NewSecret(chosenPassword), false)
	if err != nil || out.CredentialSet == nil {
		t.Fatalf("SetCredentialPassword = %+v, %v; want the credential set", out, err)
	}
	if out.SignedIn.User != nil || !out.SignedIn.Token.IsZero() {
		t.Error("the new password signs somebody in")
	}
	browsers, err := a.mem.BrowsersByUserID(t.Context(), a.alice.ID)
	if err != nil {
		t.Fatal(err)
	}
	set := eventsOf(a.events, account.EventPasswordSet)
	if len(browsers) != 1 || len(set) != 1 || set[0].BrowserID != browsers[0].ID || !set[0].NewBrowser {
		t.Errorf("the entry says browser %+v, want the new one of %+v", set, browsers)
	}
	for range 3 { // whoever goes on finds the window full
		if a.looked(t, "alice@home", chosenPassword) {
			t.Fatal("the fixture lets a new browser try")
		}
	}
	if _, err := a.login(t.Context(), c, "alice@home", chosenPassword); !errors.Is(err, account.ErrInvalidCredentials) {
		t.Errorf("without the cookie = %v, want ErrInvalidCredentials", err)
	}
	c.Device = out.CredentialSet.DeviceCookie
	if _, err := a.login(t.Context(), c, "alice@home", chosenPassword); err != nil {
		t.Errorf("the new password where it was set = %v, want a session", err)
	}
}

// TestAPersonHearsOfTheAttackThatGotIn: the right password after the wrong ones may be the
// attacker's, so it takes no news away. A tenth one that is right was no attack, and
// neither does a lock that was reported come back as one.
func TestAPersonHearsOfTheAttackThatGotIn(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		wrong, again int // wrong ones before the right one, and before one more
		right        int
		want         int
	}{
		"the_twelfth_is_right":           {wrong: 11, right: 1, want: 1},
		"and_the_owner_signs_in_as_well": {wrong: 11, right: 3, want: 1},
		"the_tenth_is_right":             {wrong: 9, right: 1, want: 0},
		"and_then_a_tenth_that_is_right": {wrong: 11, right: 1, again: 9, want: 1},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			a := newAttacked(t, pwOptions{})
			a.fail(t, "alice@home", tc.wrong)
			a.waited(t, "alice@home")
			signIn := func() {
				t.Helper()
				if _, err := a.login(t.Context(), clientAt(1), "alice@home", goodPassword); err != nil {
					t.Fatalf("the right password = %v", err)
				}
			}
			for range tc.right {
				signIn()
			}
			if tc.again > 0 {
				a.fail(t, "alice@home", tc.again)
				signIn()
			}
			a.pass(time.Hour)
			if err := account.SweepFailures(t.Context(), a.svc); err != nil {
				t.Fatal(err)
			}
			if evs := eventsOf(a.events, account.EventPasswordAttacked); len(evs) != tc.want {
				t.Errorf("the events are %+v, want %d", evs, tc.want)
			}
			if rec, found := failureOf(t, a.mem, a.svc, "alice@home", access.MethodPassword); found {
				t.Errorf("once told the record is %+v, want none", rec)
			}
			if page, err := a.svc.Activity(t.Context(), a.sessionPrincipal(t, a.alice, a.now()), account.ActivityFilter{}); err != nil || len(page.FailedTries) != 0 {
				t.Errorf("her page counts %+v, %v; want no wrong ones after a right one", page.FailedTries, err)
			}
		})
	}
	t.Run("a_lock_that_was_reported", func(t *testing.T) {
		t.Parallel()
		a := newAttacked(t, pwOptions{})
		storeFailure(t, a.mem, a.svc, account.FailureCount{Method: access.MethodPassword, Locked: true, LockedAt: a.now()}, "alice@home")
		a.fail(t, "alice@home", 11)
		a.pass(time.Hour)
		if err := account.SweepFailures(t.Context(), a.svc); err != nil {
			t.Fatal(err)
		}
		if evs := a.events.all(); len(evs) != 0 {
			t.Errorf("the events are %+v, want none for a lock from before", evs)
		}
	})
}
