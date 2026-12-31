package account_test

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/ratelimit"
	"github.com/cplieger/go/core/masked"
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

// A sign-in whose answer never arrives leaves the browser its old cookie. The
// next one there is a new browser's, and no try counts as failed.
func TestALostAnswerIsNoFailedTry(t *testing.T) {
	t.Parallel()
	p := newPW(t, pwOptions{})
	u := passwordUser(t, p.mem, p.hasher, "alice@home", goodPassword)
	c := clientAt(1)
	c.Device = knownCookie(t, p.mem, u)
	lost, err := p.login(t.Context(), c, "alice@home", goodPassword)
	if err != nil {
		t.Fatalf("the sign-in whose answer is lost = %v", err)
	}
	in, err := p.login(t.Context(), c, "alice@home", goodPassword)
	if err != nil {
		t.Fatalf("the next sign-in with the old cookie = %v", err)
	}
	requireOtherBrowser(t, p.mem, lost.DeviceCookie, in.DeviceCookie)
	if got := triesOn(t, p.mem, lost.DeviceCookie); got != 0 {
		t.Errorf("tries on the browser = %d, want none", got)
	}
	if rec, found := record(t, p.mem, p.svc, "alice@home"); found {
		t.Errorf("the new browsers' record = %+v, want none", rec)
	}
}

// A computer that people share knows each of them, whoever signed in last.
func TestOneBrowserKnowsSeveralPeople(t *testing.T) {
	t.Parallel()
	p := newPW(t, pwOptions{limiter: manyTries})
	names := []string{"alice@home", "bob@home", "carol@home", "dave@home", "erin@home"}
	users := map[string]*access.User{}
	for _, name := range names {
		users[name] = passwordUser(t, p.mem, p.hasher, name, goodPassword)
	}
	browsers := func(name string) []access.Browser {
		t.Helper()
		list, err := accesstest.Direct(p.mem).BrowsersByUserID(t.Context(), users[name].ID)
		if err != nil {
			t.Fatalf("BrowsersByUserID: %v", err)
		}
		return list
	}
	c := clientAt(1)
	signIn := func(name string) {
		t.Helper()
		in, err := p.login(t.Context(), c, name, goodPassword)
		if err != nil {
			t.Fatalf("%s's sign-in = %v", name, err)
		}
		c.Device = in.DeviceCookie
	}
	for range 3 {
		for _, name := range names[:4] {
			signIn(name)
		}
	}
	for _, name := range names[:4] {
		if list := browsers(name); len(list) != 1 {
			t.Errorf("%s has %d browsers after three turns on one, want 1", name, len(list))
		}
	}
	if _, err := p.login(t.Context(), c, "alice@home", wrongPassword); !errors.Is(err, account.ErrInvalidCredentials) {
		t.Fatalf("alice's wrong password = %v, want ErrInvalidCredentials", err)
	}
	if list := browsers("alice@home"); list[0].Failures != 1 || browsers("bob@home")[0].Failures != 0 {
		t.Errorf("tries on alice's browser = %d, want her one, and none on bob's", list[0].Failures)
	}
	// Her tokens that ended take no place in the cookie, or bob would lose his.
	for range 3 {
		b := browsers("alice@home")[0]
		if err := accesstest.Direct(p.mem).DeleteBrowser(t.Context(), access.BrowserRef{ID: b.ID, UserID: b.UserID}); err != nil {
			t.Fatalf("DeleteBrowser: %v", err)
		}
		signIn("alice@home")
	}
	signIn("bob@home")
	if got := len(browsers("bob@home")); got != 1 {
		t.Errorf("bob has %d browsers after alice forgot hers three times, want 1", got)
	}
	// The cookie has room for four: the fifth takes the place of whoever was away longest.
	signIn("erin@home")
	for _, name := range []string{"dave@home", "carol@home"} {
		before := len(browsers(name))
		signIn(name)
		if gone := len(browsers(name)) > before; gone != (name == "carol@home") {
			t.Errorf("%s was a new browser: %t; want carol's token gone alone", name, gone)
		}
	}
}

func TestTheOldestBrowserMakesRoom(t *testing.T) {
	t.Parallel()
	p := newPW(t, pwOptions{})
	u := passwordUser(t, p.mem, p.hasher, "alice@home", goodPassword)
	bob := passwordUser(t, p.mem, p.hasher, "bob@home", goodPassword)
	theirs := knownCookie(t, p.mem, bob)
	cookies := make([]masked.Secret, 50)
	set := func(i int, first, last time.Duration) {
		b := browserOf(t, p.mem, cookies[i])
		b.FirstUsed, b.LastUsed = b.FirstUsed.Add(-first), b.LastUsed.Add(-last)
		if err := accesstest.Direct(p.mem).UpdateBrowser(t.Context(), *b); err != nil {
			t.Fatalf("UpdateBrowser: %v", err)
		}
	}
	for i := range cookies {
		cookies[i] = knownCookie(t, p.mem, u)
		used := time.Duration(1+(i+25)%50) * time.Hour // the one at 24 was used longest ago
		set(i, 1000*time.Hour, used)
	}
	set(10, 0, 0) // used again, as the others
	in, err := p.login(t.Context(), clientAt(1), "alice@home", goodPassword)
	if err != nil {
		t.Fatalf("a sign-in on a new browser = %v", err)
	}
	gone := func(but ...int) {
		t.Helper()
		for i, c := range cookies {
			if missing := browserOf(t, p.mem, c) == nil; missing != slices.Contains(but, i) {
				t.Errorf("browser %d gone: %t; want %v gone alone", i, missing, but)
			}
		}
	}
	gone(24)
	// The next one takes the place of that one, which had a single sign-in.
	if _, err := p.login(t.Context(), clientAt(2), "alice@home", goodPassword); err != nil {
		t.Fatalf("a sign-in on a second new browser = %v", err)
	}
	gone(24)
	if browserOf(t, p.mem, in.DeviceCookie) != nil || browserOf(t, p.mem, theirs) == nil {
		t.Error("the browser with a single sign-in stays, or somebody else's is missing")
	}
}

// A code that waited while other tries ended its browser is compared no more.
func TestACodeAfterTheTenthFailureIsNotCompared(t *testing.T) {
	t.Parallel()
	fs := newFaultStore()
	f := newSF(t, account.Rules{}, pwOptions{store: fs, limiter: manyTries, edit: noTick})
	secret := sealTOTP(t, f.mem, f.sealer, passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword))
	now := time.Now()
	f.at.Store(&now)
	c := clientAt(1)
	c.Device = f.knownDevice("alice@home")
	out, err := f.step1(t.Context(), c, "alice@home", goodPassword)
	ticket := pending(t, out, err, account.NextSecondFactor, access.MethodTOTP).Ticket
	fs.beforeUpdate = func(context.Context, int) {
		fs.beforeUpdate = nil
		setTries(t, f.mem, c.Device, access.BrowserFailures)
	}
	if in, err := f.svc.SignInWithCode(t.Context(), c, ticket, codeAt(secret, f.now())); codeReason(err) != account.ReasonCodeInvalid {
		t.Errorf("the right code on a browser that has ended = %+v, %v; want ReasonCodeInvalid", in, err)
	}
	if ss := sessionsOf(t, f.mem, browserOf(t, f.mem, c.Device).UserID); len(ss) != 0 {
		t.Errorf("sessions = %d, want none", len(ss))
	}
}

// A name that somebody else holds by the time a try is counted is compared as
// nobody's, also on the browser of whoever held it before.
func TestARenameUnderWayComparesWithNobody(t *testing.T) {
	t.Parallel()
	var hk armed
	p := newPW(t, pwOptions{edit: noTick, hooks: account.Hooks{Admitted: hk.hook}})
	alice, bob := passwordUser(t, p.mem, p.hasher, "alice@home", goodPassword), passwordUser(t, p.mem, p.hasher, "bob@home", goodPassword)
	c := clientAt(1)
	c.Device = knownCookie(t, p.mem, alice)
	hk.arm(func(context.Context) {
		hk.disarm()
		alice.Username, bob.Username = "alice2@home", "alice@home"
		for _, u := range []*access.User{alice, bob} {
			if err := p.mem.UpdateUser(t.Context(), u); err != nil {
				t.Errorf("UpdateUser: %v", err)
			}
		}
	})
	if in, err := p.login(t.Context(), c, "alice@home", goodPassword); !errors.Is(err, account.ErrInvalidCredentials) {
		t.Errorf("a sign-in whose name went to somebody else = %+v, %v; want ErrInvalidCredentials", in.User, err)
	}
	if got := triesOn(t, p.mem, c.Device); got != 0 {
		t.Errorf("tries on alice's browser = %d, want none", got)
	}
}

func TestTheSweepForgetsEndedBrowsers(t *testing.T) {
	t.Parallel()
	p := newPW(t, pwOptions{})
	u := passwordUser(t, p.mem, p.hasher, "alice@home", goodPassword)
	kept, failed, unused := knownCookie(t, p.mem, u), knownCookie(t, p.mem, u), knownCookie(t, p.mem, u)
	setTries(t, p.mem, kept, access.BrowserFailures-1)
	setTries(t, p.mem, failed, access.BrowserFailures)
	endedID := browserOf(t, p.mem, failed).ID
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
	if len(entries) != 1 || entries[0].Event.UserID != u.ID || entries[0].Detail != account.LogDetailBrowserFailures || len(entries[0].Event.SessionIDs) != 0 || entries[0].Event.BrowserID != endedID {
		t.Errorf("browser_forgotten entries = %+v, want one for the failed browser, ending no session", entries)
	}
}

// TestTheLogSaysWhichBrowser: a sign-in and a step-up name the browser they came
// from and whether the account knew it, and so does the end of one.
func TestTheLogSaysWhichBrowser(t *testing.T) {
	t.Parallel()
	p := newPW(t, pwOptions{limiter: manyTries})
	u := passwordUser(t, p.mem, p.hasher, "alice@home", goodPassword)
	c := clientAt(1)
	signIn := func() account.SignedIn {
		t.Helper()
		in, err := p.login(t.Context(), c, "alice@home", goodPassword)
		if err != nil {
			t.Fatalf("PasswordLogin = %v", err)
		}
		return in
	}
	first := signIn()
	c.Device = first.DeviceCookie
	again := signIn()
	c.Device = again.DeviceCookie
	c = clientAt(2) // another browser, on which nobody has signed in
	other := signIn()
	if _, err := p.stepUp(t.Context(), c, p.principal(t, other.Token), goodPassword); err != nil { // its cookie is lost
		t.Fatalf("StepUpPassword = %v", err)
	}
	if again.Session.BrowserID != first.Session.BrowserID || other.Session.BrowserID == first.Session.BrowserID {
		t.Fatalf("browsers of the sessions = %q, %q and %q, want one twice and another", first.Session.BrowserID, again.Session.BrowserID, other.Session.BrowserID)
	}
	if _, err := p.svc.ForgetBrowser(t.Context(), p.principal(t, again.Token), again.Session.BrowserID); err != nil {
		t.Fatalf("ForgetBrowser = %v", err)
	}
	type row struct {
		kind    account.EventKind
		browser string
		isNew   bool
	}
	var got []row
	for _, e := range logOf(t, p.mem) {
		if e.Event.UserID == u.ID && e.Event.Kind != account.EventSessionRevoked {
			got = append(got, row{e.Event.Kind, e.Event.BrowserID, e.Event.NewBrowser})
		}
	}
	if len(got) != 5 || got[3].kind != account.EventSteppedUp || got[3].browser == "" || got[3].browser == other.Session.BrowserID {
		t.Fatalf("entries = %+v, want three sign-ins, a step-up on a browser of its own, and one forgotten", got)
	}
	want := []row{
		{account.EventSignedIn, first.Session.BrowserID, true},
		{account.EventSignedIn, first.Session.BrowserID, false},
		{account.EventSignedIn, other.Session.BrowserID, true},
		{account.EventSteppedUp, got[3].browser, true},
		{account.EventBrowserForgotten, first.Session.BrowserID, false},
	}
	if !slices.Equal(got, want) {
		t.Errorf("entries = %+v, want %+v", got, want)
	}
}
