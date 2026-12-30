package account_test

import (
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/ratelimit"
)

// manyTries lets a test make more tries on known browsers than their window
// admits.
func manyTries(c *ratelimit.Config) { c.Known = ratelimit.Rate{Limit: 1000, Window: time.Hour} }

// wrongOn makes n wrong password tries from c, one after the other.
func wrongOn(t *testing.T, p *pwFixture, c account.Client, n int) {
	t.Helper()
	for range n {
		if _, err := p.login(t.Context(), c, "alice@home", wrongPassword); !errors.Is(err, account.ErrInvalidCredentials) {
			t.Fatalf("a wrong password = %v, want ErrInvalidCredentials", err)
		}
	}
}

func isKnown(b *access.Browser) bool { return b != nil && b.Known(time.Now()) }

func TestTenFailedTriesInARowEndABrowser(t *testing.T) {
	t.Parallel()
	setup := func(t *testing.T) (*pwFixture, account.Client) {
		t.Helper()
		p := newPW(t, pwOptions{limiter: manyTries})
		u := passwordUser(t, p.mem, p.hasher, "alice@home", goodPassword)
		c := clientAt(1)
		c.Device = knownCookie(t, p.mem, u)
		return p, c
	}
	t.Run("the_tenth_may_be_right", func(t *testing.T) {
		t.Parallel()
		p, c := setup(t)
		was := browserOf(t, p.mem, c.Device)
		wrongOn(t, p, c, access.BrowserFailures-1)
		in, err := p.login(t.Context(), c, "alice@home", goodPassword)
		if err != nil {
			t.Fatalf("the right password at the tenth try = %v, want a sign-in", err)
		}
		requireSameBrowser(t, p.mem, was, c.Device, in.DeviceCookie)
	})
	t.Run("then_it_is_a_new_one", func(t *testing.T) {
		t.Parallel()
		p, c := setup(t)
		wrongOn(t, p, c, access.BrowserFailures)
		if b := browserOf(t, p.mem, c.Device); isKnown(b) {
			t.Fatalf("after ten wrong passwords the browser is %+v, want it known no more", b)
		}
		if _, found := record(t, p.mem, p.svc, "alice@home"); found {
			t.Error("the ten tries counted on the new browsers' record too")
		}
		wrongOn(t, p, c, 1)
		if rec, _ := record(t, p.mem, p.svc, "alice@home"); rec.Count != 1 {
			t.Errorf("the new browsers' record after the eleventh = %+v, want that one try", rec)
		}
		in, err := p.login(t.Context(), c, "alice@home", goodPassword)
		if err != nil {
			t.Fatalf("the right password after it = %v, want a sign-in as on a new browser", err)
		}
		requireOtherBrowser(t, p.mem, c.Device, in.DeviceCookie)
	})
	// An account's tries run one after the other, so tries made at once count
	// as they would in a row: none is compared once the tenth has failed.
	t.Run("at_once", func(t *testing.T) {
		t.Parallel()
		p, c := setup(t)
		var wg sync.WaitGroup
		for range 3 * access.BrowserFailures {
			wg.Go(func() {
				if _, err := p.login(t.Context(), c, "alice@home", wrongPassword); !errors.Is(err, account.ErrInvalidCredentials) {
					t.Errorf("a wrong password = %v, want ErrInvalidCredentials", err)
				}
			})
		}
		wg.Wait()
		if n := triesOn(t, p.mem, c.Device); n != access.BrowserFailures {
			t.Errorf("tries on the browser = %d, want %d and no more", n, access.BrowserFailures)
		}
	})
}

// A right password that only opens a second step proves half: it takes its own
// try back and leaves the ones before it, or wrong codes behind a known
// password would never add up.
func TestOnlyACompletedSignInEndsTheTries(t *testing.T) {
	t.Parallel()
	f := newSF(t, account.Rules{}, pwOptions{limiter: manyTries})
	u := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
	secret := sealTOTP(t, f.mem, f.sealer, u)
	now := time.Now()
	f.at.Store(&now)
	c := clientAt(1)
	c.Device = f.knownDevice("alice@home")
	was := browserOf(t, f.mem, c.Device)
	tries := func(what string, want int) {
		t.Helper()
		if got := triesOn(t, f.mem, c.Device); got != want {
			t.Errorf("%s: %d tries on the browser, want %d", what, got, want)
		}
	}
	wrongOn(t, f.pwFixture, c, 3)
	tries("three wrong passwords", 3)
	out, err := f.step1(t.Context(), c, "alice@home", goodPassword)
	ticket := pending(t, out, err, account.NextSecondFactor, access.MethodTOTP).Ticket
	tries("the right password", 3)
	if _, err := f.svc.SignInWithCode(t.Context(), c, ticket, wrongCodeAt(secret, f.now())); codeReason(err) != account.ReasonCodeInvalid {
		t.Fatalf("a wrong code = %v, want ReasonCodeInvalid", err)
	}
	tries("a wrong code", 4)
	in, err := completed(f.svc.SignInWithCode(t.Context(), c, ticket, codeAt(secret, f.now())))
	if err != nil {
		t.Fatalf("the right code = %v, want a sign-in", err)
	}
	requireSameBrowser(t, f.mem, was, c.Device, in.DeviceCookie)
}

func TestTheOldestBrowserMakesRoom(t *testing.T) {
	t.Parallel()
	p := newPW(t, pwOptions{})
	u := passwordUser(t, p.mem, p.hasher, "alice@home", goodPassword)
	bob := passwordUser(t, p.mem, p.hasher, "bob@home", goodPassword)
	theirs := knownCookie(t, p.mem, bob)
	cookies := make([]access.Secret, 50)
	for i := range cookies {
		cookies[i] = knownCookie(t, p.mem, u)
		b := browserOf(t, p.mem, cookies[i])
		b.LastUsed = b.LastUsed.Add(-time.Duration(1+(i+25)%50) * time.Hour) // the one at 24 was used first
		if err := accesstest.Direct(p.mem).UpdateBrowser(t.Context(), *b); err != nil {
			t.Fatalf("UpdateBrowser: %v", err)
		}
	}
	in, err := p.login(t.Context(), clientAt(1), "alice@home", goodPassword)
	if err != nil {
		t.Fatalf("a sign-in on a new browser = %v", err)
	}
	for i, c := range cookies {
		if gone := browserOf(t, p.mem, c) == nil; gone != (i == 24) {
			t.Errorf("browser %d gone: %t; want the one used first gone alone", i, gone)
		}
	}
	if browserOf(t, p.mem, in.DeviceCookie) == nil || browserOf(t, p.mem, theirs) == nil {
		t.Error("the new browser, or somebody else's, is missing")
	}
}

func TestTheSweepForgetsEndedBrowsers(t *testing.T) {
	t.Parallel()
	p := newPW(t, pwOptions{})
	u := passwordUser(t, p.mem, p.hasher, "alice@home", goodPassword)
	kept, failed, unused := knownCookie(t, p.mem, u), knownCookie(t, p.mem, u), knownCookie(t, p.mem, u)
	setTries(t, p.mem, kept, access.BrowserFailures-1)
	setTries(t, p.mem, failed, access.BrowserFailures)
	b := browserOf(t, p.mem, unused)
	b.LastUsed = time.Now().Add(-access.BrowserLifetime - time.Minute)
	if err := accesstest.Direct(p.mem).UpdateBrowser(t.Context(), *b); err != nil {
		t.Fatalf("UpdateBrowser: %v", err)
	}
	if n := account.SweepBrowsers(t.Context(), p.svc); n != 2 {
		t.Errorf("SweepBrowsers = %d, want 2", n)
	}
	if browserOf(t, p.mem, failed) != nil || browserOf(t, p.mem, unused) != nil || browserOf(t, p.mem, kept) == nil {
		t.Error("the sweep left an ended browser or took a known one")
	}
	entries := slices.DeleteFunc(logOf(t, p.mem), func(e account.LogEntry) bool { return e.Event.Kind != account.EventBrowserForgotten })
	if len(entries) != 1 || entries[0].Event.UserID != u.ID || entries[0].Detail != account.LogDetailBrowserFailures || len(entries[0].Event.SessionIDs) != 0 {
		t.Errorf("browser_forgotten entries = %+v, want one for the failed browser, ending no session", entries)
	}
}
