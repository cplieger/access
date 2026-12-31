package account_test

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/ratelimit"
)

// addressWorld is a linkWorld with alice, whose address is not confirmed, signed in.
type addressWorld struct {
	*linkWorld
	p access.Principal
}

func newAddressWorld(t *testing.T, r account.Rules) *addressWorld {
	t.Helper()
	w := &addressWorld{linkWorld: newLinkWorld(t, r)}
	w.change(t, w.alice, func(u *access.User) { u.ConfirmedAt = time.Time{} })
	w.p = w.sessionPrincipal(t, w.alice, w.now())
	return w
}

// begin asks for digits to address and answers them.
func (w *addressWorld) begin(t *testing.T, address string) string {
	t.Helper()
	me, err := w.svc.BeginAddress(t.Context(), localClient, w.p, address)
	if err != nil {
		t.Fatalf("BeginAddress(%q) = %v", address, err)
	}
	w.post.mu.Lock()
	defer w.post.mu.Unlock()
	l := w.post.letters[len(w.post.letters)-1]
	if a := me.AddressWaiting; a == nil || a.Address != l.To || a.TriesLeft != 5 || a.Failed || !a.EndsAt.Equal(w.now().Add(10*time.Minute)) || !a.EndsAt.Equal(l.Until) {
		t.Fatalf("AddressWaiting = %+v for the letter %+v, want that address for 10 minutes with 5 tries (NIST SP 800-63B-4 sec. 4.2.1.2)", a, l)
	}
	if l.Kind != account.LetterAddressCode || len(l.Secret.Reveal()) != 6 {
		t.Fatalf("the letter = %+v with %d characters, want six digits", l, len(l.Secret.Reveal()))
	}
	return l.Secret.Reveal()
}

func (w *addressWorld) finish(t *testing.T, code string) error {
	t.Helper()
	_, err := w.svc.FinishAddress(t.Context(), localClient, w.p, code)
	return err
}

func wrongDigits(code string) string {
	if code == "000000" {
		return "000001"
	}
	return "000000"
}

func requireCode(t *testing.T, what string, err error, reason string) {
	t.Helper()
	var ce *account.CodeError
	if !errors.As(err, &ce) || ce.Reason != reason {
		t.Errorf("%s = %v, want %s", what, err, reason)
	}
}

// TestAnAddressByDigits: the digits sent to an address make it the person's name, or
// confirm the one they have, and work once.
func TestAnAddressByDigits(t *testing.T) {
	t.Parallel()
	for name, to := range map[string]string{"their_own": "alice@home", "another": "alice@work.example"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newAddressWorld(t, linkRules())
			code := w.begin(t, " "+to)
			if u := storedUser(t, w.mem, w.alice.ID); u.Username != "alice@home" || !u.ConfirmedAt.IsZero() {
				t.Fatalf("before the digits alice is %s, confirmed %v, want nothing changed", u.Username, u.ConfirmedAt)
			}
			me, err := w.svc.FinishAddress(t.Context(), localClient, w.p, code[:3]+" "+code[3:])
			if err != nil || me.User.Username != to || me.User.ConfirmedAt.IsZero() || me.AddressWaiting != nil {
				t.Fatalf("FinishAddress = %+v, %v; want %s, confirmed", me.User, err, to)
			}
			renamed := eventsOf(w.events, account.EventUserRenamed)
			if (len(renamed) == 1) != (to != "alice@home") {
				t.Errorf("user_renamed = %+v for %s", renamed, to)
			}
			if evs := eventsOf(w.events, account.EventAddressConfirmed); len(evs) != 1 || evs[0].UserID != w.alice.ID || evs[0].Actor.SessionID != w.p.SessionID {
				t.Errorf("address_confirmed = %+v, want one by alice's session", evs)
			}
			requireCode(t, "the digits a second time", w.finish(t, code), account.ReasonCodeExpired)
		})
	}
}

// TestDigitsEnd holds what ends the digits: five wrong tries, ten minutes, newer ones,
// another session and an address changed since.
func TestDigitsEnd(t *testing.T) {
	t.Parallel()
	t.Run("five_wrong_tries", func(t *testing.T) {
		t.Parallel()
		w := newAddressWorld(t, linkRules())
		code := w.begin(t, "alice@work.example")
		for left := 4; left >= 0; left-- {
			requireCode(t, "a wrong try", w.finish(t, wrongDigits(code)), account.ReasonCodeInvalid)
			me, err := w.svc.Me(t.Context(), localClient, w.p)
			switch {
			case err != nil:
				t.Fatal(err)
			case left == 0 && me.AddressWaiting != nil:
				t.Errorf("after the last try alice still waits: %+v", *me.AddressWaiting)
			case left > 0 && (me.AddressWaiting == nil || me.AddressWaiting.TriesLeft != left):
				t.Errorf("AddressWaiting = %+v, want %d tries left", me.AddressWaiting, left)
			}
		}
		requireCode(t, "the right digits after them", w.finish(t, code), account.ReasonCodeExpired)
	})
	t.Run("malformed_counts_nothing", func(t *testing.T) {
		t.Parallel()
		w := newAddressWorld(t, linkRules())
		code := w.begin(t, "alice@work.example")
		for _, bad := range []string{"", "12345", "1234567", "12345a", "１２３４５６"} {
			if err := w.finish(t, bad); !errors.Is(err, account.ErrCodeMalformed) {
				t.Errorf("%q = %v, want ErrCodeMalformed", bad, err)
			}
		}
		for range 4 {
			requireCode(t, "a wrong try", w.finish(t, wrongDigits(code)), account.ReasonCodeInvalid)
		}
		if err := w.finish(t, code); err != nil {
			t.Errorf("the right digits at the fifth try = %v", err)
		}
	})
	t.Run("ten_minutes", func(t *testing.T) {
		t.Parallel()
		w := newAddressWorld(t, linkRules())
		code := w.begin(t, "alice@work.example")
		w.pass(10 * time.Minute)
		w.p = w.sessionPrincipal(t, w.alice, w.now())
		requireCode(t, "after ten minutes the digits", w.finish(t, code), account.ReasonCodeExpired)
	})
	t.Run("newer_ones", func(t *testing.T) {
		t.Parallel()
		w := newAddressWorld(t, linkRules())
		first := w.begin(t, "alice@work.example")
		w.pass(time.Minute)
		second := w.begin(t, "alice@club.example")
		if first != second {
			requireCode(t, "the older digits", w.finish(t, first), account.ReasonCodeInvalid)
		}
		if err := w.finish(t, second); err != nil {
			t.Fatalf("the newer digits = %v", err)
		}
		if u := storedUser(t, w.mem, w.alice.ID); u.Username != "alice@club.example" {
			t.Errorf("alice is %s, want the newer address", u.Username)
		}
	})
	t.Run("another_session", func(t *testing.T) {
		t.Parallel()
		w := newAddressWorld(t, linkRules())
		code := w.begin(t, "alice@work.example")
		mine := w.p
		w.p = w.sessionPrincipal(t, w.alice, w.now())
		me, err := w.svc.Me(t.Context(), localClient, w.p)
		if err != nil || me.AddressWaiting != nil {
			t.Errorf("another session of hers sees %+v, %v; want nothing", me.AddressWaiting, err)
		}
		requireCode(t, "in another session the digits", w.finish(t, code), account.ReasonCodeExpired)
		w.p = mine
		if err := w.finish(t, code); err != nil {
			t.Errorf("in her own afterwards = %v", err)
		}
	})
	t.Run("an_address_changed_since", func(t *testing.T) {
		t.Parallel()
		w := newAddressWorld(t, linkRules())
		code := w.begin(t, "alice@work.example")
		w.change(t, w.alice, func(u *access.User) { u.Username = "alicia@home" })
		requireCode(t, "after an admin's change the digits", w.finish(t, code), account.ReasonCodeExpired)
		if u := storedUser(t, w.mem, w.alice.ID); u.Username != "alicia@home" {
			t.Errorf("alice is %s, want what the admin wrote", u.Username)
		}
	})
}

// TestAnAddressSomebodyHas is told after the digits alone: whoever has them has the
// mailbox, and nobody else learns who has an account.
func TestAnAddressSomebodyHas(t *testing.T) {
	t.Parallel()
	w := newAddressWorld(t, linkRules())
	code := w.begin(t, "root@home")
	if err := w.finish(t, code); !errors.Is(err, account.ErrUsernameTaken) {
		t.Errorf("root's address = %v, want ErrUsernameTaken", err)
	}
	if u := storedUser(t, w.mem, w.alice.ID); u.Username != "alice@home" || !u.ConfirmedAt.IsZero() {
		t.Errorf("alice is %s, confirmed %v; want nothing changed", u.Username, u.ConfirmedAt)
	}
	requireCode(t, "the same digits again", w.finish(t, code), account.ReasonCodeExpired)
}

// TestHowManyDigits: one mail a minute and ten a day, and AgainAt says when.
func TestHowManyDigits(t *testing.T) {
	t.Parallel()
	w := newAddressWorld(t, linkRules())
	start := w.now()
	for i := range 10 {
		me, err := w.svc.BeginAddress(t.Context(), localClient, w.p, "alice@work.example")
		if err != nil {
			t.Fatalf("mail %d = %v", i+1, err)
		}
		want := w.now().Add(time.Minute)
		if i == 9 {
			want = start.Add(24 * time.Hour)
		}
		if !me.AddressWaiting.AgainAt.Equal(want) {
			t.Errorf("after mail %d AgainAt = %v, want %v", i+1, me.AddressWaiting.AgainAt, want)
		}
		var re *ratelimit.RefusedError
		if _, err := w.svc.BeginAddress(t.Context(), localClient, w.p, "alice@work.example"); !errors.As(err, &re) || re.RetryAfter != want.Sub(w.now()) {
			t.Errorf("at once again = %v, want refused for %v", err, want.Sub(w.now()))
		}
		w.pass(time.Minute)
	}
	if n := len(w.post.letters); n != 10 {
		t.Errorf("%d mails went out, want 10", n)
	}
}

// TestDigitsThatNeverCame: a server that refuses the address is said in AddressWaiting,
// and one that has no room for a mail refuses the call.
func TestDigitsThatNeverCame(t *testing.T) {
	t.Parallel()
	w := newAddressWorld(t, linkRules())
	w.begin(t, "alice@work.example")
	w.post.letters[0].Done(errors.New("no such mailbox"))
	me, err := w.svc.Me(t.Context(), localClient, w.p)
	if err != nil || me.AddressWaiting == nil || !me.AddressWaiting.Failed {
		t.Errorf("AddressWaiting = %+v, %v; want it failed", me.AddressWaiting, err)
	}
	w.pass(time.Minute)
	w.post.refuse = errors.New("full")
	if _, err := w.svc.BeginAddress(t.Context(), localClient, w.p, "alice@work.example"); !errors.Is(err, account.ErrMailBusy) {
		t.Errorf("with no room = %v, want ErrMailBusy", err)
	}
	if me, err := w.svc.Me(t.Context(), localClient, w.p); err != nil || me.AddressWaiting == nil {
		t.Errorf("afterwards alice waits for %+v, %v; want the digits from before", me.AddressWaiting, err)
	}
}

// TestDigitsThatRanOut: they work for ten minutes, also while nothing has swept them away.
func TestDigitsThatRanOut(t *testing.T) {
	t.Parallel()
	w := newAddressWorld(t, linkRules())
	code := w.begin(t, "alice@work.example")
	w.pass(10 * time.Minute)
	requireCode(t, "digits of ten minutes ago", w.finish(t, code), account.ReasonCodeExpired)
}

// TestNewDigitsDuringAFault: digits that come back after a fault of the store take no place
// of newer ones.
func TestNewDigitsDuringAFault(t *testing.T) {
	t.Parallel()
	fs := newFaultStore()
	w := &addressWorld{linkWorld: newLinkWorldWith(t, linkRules(), pwOptions{options: options{store: fs}})}
	w.p = w.sessionPrincipal(t, w.alice, w.now())
	old := w.begin(t, "alice@work.example")
	w.pass(time.Minute)
	newer := ""
	fs.onUpdate(func(context.Context, int) {
		fs.onUpdate(nil)
		newer = w.begin(t, "alice@club.example")
	})
	fs.failCall("UpdateUser")
	if err := w.finish(t, old); err == nil {
		t.Fatal("with a failing store the address was changed")
	}
	if err := w.finish(t, newer); err != nil {
		t.Fatalf("the newer digits = %v, want their address", err)
	}
	if u := storedUser(t, w.mem, w.alice.ID); u.Username != "alice@club.example" {
		t.Errorf("alice is %s, want the address of the newer digits", u.Username)
	}
}

// TestAConfirmedAddressAgain needs no digits, and sends none.
func TestAConfirmedAddressAgain(t *testing.T) {
	t.Parallel()
	w := newAddressWorld(t, linkRules())
	w.confirm(t, w.alice)
	me, err := w.svc.BeginAddress(t.Context(), localClient, w.p, "alice@home")
	if err != nil || me.AddressWaiting != nil || len(w.notes(t)) != 0 {
		t.Errorf("BeginAddress = %+v, %v; want nothing sent and nothing waited for", me.AddressWaiting, err)
	}
}

// TestDigitsAfterAFault: the digits work again when it was the store that failed.
func TestDigitsAfterAFault(t *testing.T) {
	t.Parallel()
	fs := newFaultStore()
	w := &addressWorld{linkWorld: newLinkWorldWith(t, linkRules(), pwOptions{options: options{store: fs}})}
	w.p = w.sessionPrincipal(t, w.alice, w.now())
	code := w.begin(t, "alice@work.example")
	fs.failCall("UpdateUser")
	if err := w.finish(t, code); err == nil {
		t.Fatal("with a failing store the address was changed")
	}
	if err := w.finish(t, code); err != nil {
		t.Fatalf("the same digits after that = %v, want the address changed", err)
	}
	w.pass(time.Second)
	entries, err := w.mem.ListLog(t.Context(), account.LogRange{Limit: 50})
	if err != nil {
		t.Fatal(err)
	}
	if i := slices.IndexFunc(entries, func(e account.LogEntry) bool { return e.Event.Kind == account.EventUserRenamed }); i < 0 || entries[i].FormerName != "alice@home" {
		t.Errorf("the log's entries = %+v, want user_renamed with the address from before", entries)
	}
}

// TestAnAddressWithoutMail changes at once, and is not confirmed by that.
func TestAnAddressWithoutMail(t *testing.T) {
	t.Parallel()
	w := newAddressWorld(t, account.Rules{HTTPSOrigin: testHTTPSOrigin})
	w.confirm(t, w.alice)
	me, err := w.svc.BeginAddress(t.Context(), localClient, w.p, "alice@home")
	if err != nil || me.User.ConfirmedAt.IsZero() {
		t.Fatalf("her own address again = %+v, %v; want it as it is, confirmed", me.User, err)
	}
	me, err = w.svc.BeginAddress(t.Context(), localClient, w.p, "alice@work.example")
	if err != nil || me.User.Username != "alice@work.example" || !me.User.ConfirmedAt.IsZero() || me.AddressWaiting != nil {
		t.Fatalf("another one = %+v, %v; want it hers, not confirmed", me.User, err)
	}
	if _, err := w.svc.BeginAddress(t.Context(), localClient, w.p, "root@home"); !errors.Is(err, account.ErrUsernameTaken) {
		t.Errorf("somebody else's = %v, want ErrUsernameTaken", err)
	}
	if got := kinds(w.events.all()); !slices.Contains(got, account.EventUserRenamed) || slices.Contains(got, account.EventAddressConfirmed) {
		t.Errorf("the log has %v, want user_renamed and no address_confirmed", got)
	}
}

// TestWhoChangesTheirAddress: a recent sign-in, a sign-in of their own here, and an
// address, asked in both steps.
func TestWhoChangesTheirAddress(t *testing.T) {
	t.Parallel()
	w := newAddressWorld(t, linkRules())
	code := w.begin(t, "alice@work.example")
	both := func(what string, p access.Principal, want error) {
		t.Helper()
		_, begin := w.svc.BeginAddress(t.Context(), localClient, p, "alice@club.example")
		_, finish := w.svc.FinishAddress(t.Context(), localClient, p, code)
		if !errors.Is(begin, want) || !errors.Is(finish, want) {
			t.Errorf("%s: begin %v, finish %v; want %v", what, begin, finish, want)
		}
	}
	both("a sign-in from yesterday", w.sessionPrincipalAt(t, w.alice, w.now(), w.now().Add(-23*time.Hour)), access.ErrRecentAuthRequired)
	both("an API key", w.keyPrincipal(t, w.alice, access.RightView), account.ErrSessionRequired)
	if _, err := w.svc.BeginAddress(t.Context(), localClient, w.p, "alice"); err == nil {
		t.Error("a name that is no address was taken")
	}
	w.change(t, w.alice, func(u *access.User) {
		u.PasswordHash, u.OIDC = access.Hash{}, access.OIDCIdentity{Issuer: "https://idp.example", Subject: "alice"}
	})
	both("managed at the login service", w.p, account.ErrSSOOnly)
}
