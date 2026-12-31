package ratelimit

import (
	"errors"
	"testing"
	"time"

	"github.com/cplieger/access"
)

// passwordTry is what a PasswordAttempt takes.
type passwordTry struct {
	name   string
	at     Attempt
	proved bool
}

// typedBy is a new browser's password try on name from ip, with a proof or without.
func typedBy(ip IP, name string, proved bool) passwordTry {
	return passwordTry{name: name, at: Attempt{IP: ip, Account: NameKey(name), MaskAccountLimit: true}, proved: proved}
}

func (p *passwordTry) on(l *Limiter) (*Reservation, error) {
	return l.PasswordAttempt(p.at, NameKey(p.name), p.proved)
}

func open(t *testing.T, l *Limiter, p passwordTry) *Reservation {
	t.Helper()
	r, err := p.on(l)
	if err != nil {
		t.Fatalf("PasswordAttempt: %v, want admitted", err)
	}
	return r
}

// asksProof requires p to be refused for want of a proof.
func asksProof(t *testing.T, l *Limiter, p passwordTry, when string) {
	t.Helper()
	if r, err := p.on(l); !errors.Is(err, access.ErrProofRequired) || r != nil {
		t.Errorf("%s the attempt = %v, %v; want ErrProofRequired", when, r, err)
	}
}

func suspects(t *testing.T, l *Limiter, ip IP, typed Account, want bool, when string) {
	t.Helper()
	if got := l.Suspect(ip, typed); got != want {
		t.Errorf("%s Suspect = %v, want %v", when, got, want)
	}
}

func TestThreeTriesOnANameAreFree(t *testing.T) {
	t.Parallel()
	l, clk := newTest(t, testConfig())
	name := NameKey("alice@home")
	for i := range 3 {
		suspects(t, l, nthIP(i), name, false, "before the third failure")
		open(t, l, typedBy(nthIP(i), "alice@home", false)).Fail()
		clk.advance(time.Minute)
	}
	suspects(t, l, nthIP(9), name, true, "after three failures from three addresses")
	asksProof(t, l, typedBy(nthIP(9), "Alice@Home", false), "after three failures")
	suspects(t, l, nthIP(9), NameKey("bob@home"), false, "on another name")
	suspects(t, l, nthIP(9), Account{}, false, "for the address alone")

	open(t, l, typedBy(nthIP(9), "alice@home", true)).Fail() // a fourth, an hour of its own
	clk.advance(57 * time.Minute)
	suspects(t, l, nthIP(9), name, true, "an hour after the first of four")
	clk.advance(time.Minute)
	suspects(t, l, nthIP(9), name, false, "an hour after the second of four")
}

// TestARightPasswordTellsNothing: the count of a name goes on, or whoever watches it learns
// that somebody has the name and signed in.
func TestARightPasswordTellsNothing(t *testing.T) {
	t.Parallel()
	l, _ := newTest(t, testConfig())
	for i := range 3 {
		open(t, l, typedBy(nthIP(i), "alice@home", false)).Fail()
	}
	for name, settle := range map[string]func(*Reservation){"success": (*Reservation).Succeed, "pending sign-in": (*Reservation).Cancel} {
		settle(open(t, l, passwordTry{"alice@home", Attempt{IP: nthIP(7), Account: UserKey(1), MaskAccountLimit: true}, true}))
		suspects(t, l, nthIP(9), NameKey("alice@home"), true, "after a right password's "+name)
	}
}

func TestATryThatSucceedsOrStopsIsNoFailure(t *testing.T) {
	t.Parallel()
	for name, settle := range map[string]func(*Reservation){"succeed": (*Reservation).Succeed, "cancel": (*Reservation).Cancel} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			l, _ := newTest(t, testConfig())
			ip := nthIP(1)
			for range 40 { // past what the name, the address and the app have free
				settle(open(t, l, typedBy(ip, "alice@home", false)))
			}
			suspects(t, l, ip, NameKey("alice@home"), false, "afterwards")
		})
	}
}

func newTry(ip IP, i int) *passwordTry {
	p := typedBy(ip, "name"+string(rune('a'+i)), false)
	return &p
}

// TestTriesUnderWayCount: many at one moment are not many free ones.
func TestTriesUnderWayCount(t *testing.T) {
	t.Parallel()
	l, _ := newTest(t, testConfig())
	ip, free := nthIP(1), 0
	for i := range 20 {
		if _, err := newTry(ip, i).on(l); err == nil {
			free++
		}
	}
	if free != 3 {
		t.Errorf("%d of 20 at one moment are free, want 3", free)
	}
}

func TestAnAddressHasThreeFailuresFree(t *testing.T) {
	t.Parallel()
	l, clk := newTest(t, testConfig())
	ip := nthIP(1)
	for range 3 {
		admit(t, l, Attempt{IP: ip}).Fail() // of any kind, such as a wrong code
	}
	suspects(t, l, ip, Account{}, true, "after three failures")
	suspects(t, l, nthIP(2), Account{}, false, "from another address")
	asksProof(t, l, typedBy(ip, "alice@home", false), "after three failures")
	admit(t, l, Attempt{IP: ip, Account: UserKey(1)}).Cancel() // no password of a new browser
	clk.advance(15 * time.Minute)
	suspects(t, l, ip, Account{}, false, "once the address's window has passed")
}

func TestTheWholeAppHasThirtyFree(t *testing.T) {
	t.Parallel()
	l, clk := newTest(t, testConfig())
	one := func(i int, proved bool) passwordTry { return typedBy(nthIP(i), "n"+string(rune('0'+i)), proved) }
	for i := range 30 {
		suspects(t, l, nthIP(99), Account{}, false, "before the thirtieth failure")
		open(t, l, one(i, false)).Fail()
	}
	open(t, l, one(40, true)).Succeed()
	suspects(t, l, nthIP(99), Account{}, true, "after thirty from everywhere and a right password")
	asksProof(t, l, one(50, false), "after thirty from everywhere")
	open(t, l, passwordTry{"alice@home", Attempt{IP: nthIP(98), Account: UserKey(1), Browser: "b", MaskAccountLimit: true}, false}).Fail()
	clk.advance(9 * time.Minute)
	for i := range 30 { // with a proof, so they count too
		open(t, l, one(40+i, true)).Fail()
	}
	clk.advance(time.Minute)
	suspects(t, l, nthIP(99), Account{}, true, "ten minutes after the first thirty of sixty")
	clk.advance(9*time.Minute - time.Second)
	suspects(t, l, nthIP(99), Account{}, true, "a second before the last thirty have aged")
	clk.advance(time.Second)
	suspects(t, l, nthIP(99), Account{}, false, "once they have")
}

// TestAKnownBrowserCountsOnNoName: neither do its failures ask others for a proof, nor
// theirs ask it for one.
func TestAKnownBrowserCountsOnNoName(t *testing.T) {
	t.Parallel()
	l, _ := newTest(t, testConfig())
	known := passwordTry{"alice@home", Attempt{IP: nthIP(1), Account: UserKey(1), Browser: "b", MaskAccountLimit: true}, false}
	for range 5 {
		open(t, l, known).Fail()
	}
	suspects(t, l, nthIP(1), NameKey("alice@home"), false, "after a known browser's failures")
	for i := range 3 {
		open(t, l, typedBy(nthIP(2+i), "alice@home", false)).Fail()
	}
	open(t, l, known).Fail()
}

// TestAFullAddressSaysSo, proof or none: its wait is the answer.
func TestAFullAddressSaysSo(t *testing.T) {
	t.Parallel()
	l, _ := newTest(t, testConfig())
	for range 10 {
		admit(t, l, Attempt{IP: nthIP(1)}).Fail()
	}
	for _, proved := range []bool{false, true} {
		p := typedBy(nthIP(1), "alice@home", proved)
		if _, err := p.on(l); !errors.Is(err, ErrRefused) {
			t.Errorf("proved %v: PasswordAttempt = %v, want the address's refusal", proved, err)
		}
	}
}

// TestTasksOfAnAddress: they have windows of their own, so nobody who fetches tasks keeps
// others at the address from a passkey, or the other way round.
func TestTasksOfAnAddress(t *testing.T) {
	t.Parallel()
	cfg := testConfig()
	cfg.Request = Rate{Limit: 2, Window: time.Minute}
	l, clk := newTest(t, cfg)
	wantRefused := func(ip, when string) {
		t.Helper()
		if ref, ok := errors.AsType[*RefusedError](l.Task(ipOf(ip))); !ok || ref.Dimension != "task" || ref.RetryAfter != time.Minute {
			t.Errorf("%s Task = %+v, want refused for a minute", when, ref)
		}
	}
	take := func(ip string) {
		t.Helper()
		if err := l.Task(ipOf(ip)); err != nil {
			t.Fatalf("Task(%s) = %v", ip, err)
		}
	}
	for range 2 {
		if err := l.Request(ipOf("192.0.2.1")); err != nil {
			t.Fatal(err)
		}
	}
	for range 60 {
		take("192.0.2.1")
	}
	wantRefused("192.0.2.1", "after 60 for one address")
	take("192.0.2.2")
	if err := l.Request(ipOf("192.0.2.2")); err != nil {
		t.Errorf("a request after tasks = %v", err)
	}

	for i := range 600 {
		take("2001:db8:1:" + hex16(i) + "::1")
	}
	wantRefused("2001:db8:1:ffff::1", "after 600 for one /48")
	take("2001:db8:2::1")
	clk.advance(time.Minute)
	take("192.0.2.1")
	take("2001:db8:1:ffff::1")
}

// TestAFailurePushesOutNoTryUnderWay: that one may give its place back, and the count would
// be one short.
func TestAFailurePushesOutNoTryUnderWay(t *testing.T) {
	t.Parallel()
	l, _ := newTest(t, testConfig())
	name := NameKey("alice@home")
	for i := range 2 {
		open(t, l, typedBy(nthIP(i), "alice@home", false)).Fail()
	}
	right := open(t, l, typedBy(nthIP(2), "alice@home", false))
	wrong := open(t, l, typedBy(nthIP(3), "alice@home", true))
	wrong.Fail()
	suspects(t, l, nthIP(9), name, true, "with a try under way")
	right.Succeed()
	suspects(t, l, nthIP(9), name, true, "after three failures and a right password between them")
}

// TestAProvedFailureKeepsItsNameInMind: a full table forgets the names used least, and one
// that has just failed is none of them.
func TestAProvedFailureKeepsItsNameInMind(t *testing.T) {
	t.Parallel()
	cfg := testConfig()
	cfg.MaxEntries = 2
	l, _ := newTest(t, cfg)
	for i := range 3 {
		open(t, l, typedBy(nthIP(i), "alice@home", false)).Fail()
	}
	open(t, l, typedBy(nthIP(4), "bob@home", false)).Fail()
	open(t, l, typedBy(nthIP(5), "alice@home", true)).Fail()
	open(t, l, typedBy(nthIP(6), "carol@home", false)).Fail()
	suspects(t, l, nthIP(9), NameKey("alice@home"), true, "after two more names in a table of two")
}

func hex16(i int) string {
	const digits = "0123456789abcdef"
	return string([]byte{digits[i>>12&15], digits[i>>8&15], digits[i>>4&15], digits[i&15]})
}
