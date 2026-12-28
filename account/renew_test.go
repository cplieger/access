package account_test

import (
	"errors"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/internal/failreason"
)

// browser is a signed-in person's browser: one cookie for all its tabs.
type browser struct {
	t      *testing.T
	f      *fixture
	cookie access.Secret
}

func newBrowser(t *testing.T) *browser {
	t.Helper()
	f := newFixture(t, options{})
	b, _ := f.browserOf(t, mustUser(t, f.mem, "alice@home", []string{"read"}))
	return b
}

// browserOf signs u in, on a device they trust, and answers what the sign-in
// was granted too.
func (f *fixture) browserOf(t *testing.T, u *access.User) (*browser, access.Principal) {
	t.Helper()
	now := time.Now()
	p, token := f.principalOf(t, &access.Session{
		ID: newSessionID(t), UserID: u.ID, AuthMethod: access.MethodPassword, CreatedAt: now, LastActivity: now, AuthTime: now, TrustedDevice: true,
	})
	return &browser{t: t, f: f, cookie: token}, p
}

// ask is a request with cookie, which has to be let in.
func (b *browser) ask(cookie access.Secret) access.Principal {
	b.t.Helper()
	p, err := b.f.authenticate(b.t.Context(), cookie)
	if err != nil {
		b.t.Fatalf("a request = %v, want it let in", err)
	}
	return p
}

// renew asks for another cookie with cookie, and reports whether one came.
func (b *browser) renew(cookie access.Secret) (access.Secret, bool) {
	b.t.Helper()
	is, err := b.f.svc.RenewSession(b.t.Context(), b.ask(cookie), cookie)
	if err != nil {
		b.t.Fatalf("RenewSession = %v", err)
	}
	return is.Token, !is.Token.IsZero()
}

// due is renew an hour on, which has to give one.
func (b *browser) due(cookie access.Secret) access.Secret {
	b.t.Helper()
	time.Sleep(time.Hour)
	next, came := b.renew(cookie)
	if !came {
		b.t.Fatal("no other cookie after an hour")
	}
	return next
}

// refused is a request with cookie, which has to be refused for reason.
func (b *browser) refused(what string, cookie access.Secret, reason string) {
	b.t.Helper()
	if _, err := b.f.authenticate(b.t.Context(), cookie); !errors.Is(err, access.ErrSessionNotFound) || failreason.Of(err) != reason {
		b.t.Errorf("%s = %v (%s), want it refused for %s", what, err, failreason.Of(err), reason)
	}
}

// revoked is the log's session_revoked entries.
func (b *browser) revoked() (out []account.LogEntry) {
	b.t.Helper()
	for _, e := range logOf(b.t, b.f.mem) {
		if e.Event.Kind == account.EventSessionRevoked {
			out = append(out, e)
		}
	}
	return out
}

// A cookie changes once an hour, and the person sees nothing of it: what they
// proved, their session's ID and what is open stay.
func TestASessionsCookieChangesOnceAnHour(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		b := newBrowser(t)
		before := b.ask(b.cookie)
		if _, came := b.renew(b.cookie); came {
			t.Error("a new sign-in got another cookie at once")
		}
		held := b.f.hold(t, before)
		fresh := b.due(b.cookie)
		after := b.ask(fresh)
		if after.SessionID != before.SessionID || !after.AuthTime.Equal(before.AuthTime) || !after.TrustedDevice || !after.SessionTokenHash().Equal(before.SessionTokenHash()) {
			t.Errorf("the session afterwards = %+v, want %+v", after, before)
		}
		if _, came := b.renew(fresh); came {
			t.Error("the new cookie was changed at once")
		}
		if err := b.f.svc.RenameSession(t.Context(), before, account.SessionLabel{ID: before.SessionID, Label: "desk"}); err != nil {
			t.Errorf("a request let in before the change writes = %v", err)
		}
		time.Sleep(2 * access.DefaultHoldRecheck)
		synctest.Wait()
		if err := held.Err(); err != nil {
			t.Errorf("an open stream ended with the change: %v", err)
		}
	})
}

// A lost answer signs nobody out, and one that comes late is the same cookie
// the browser got meanwhile, so it takes no good one away.
func TestACookieWhoseAnswerIsLostOrLate(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		b := newBrowser(t)
		late := b.due(b.cookie)
		if _, came := b.renew(b.cookie); came {
			t.Error("a second tab got a cookie at the same time")
		}
		if due := b.ask(b.cookie).RenewAfter; !due.Equal(time.Now().Add(time.Minute)) {
			t.Errorf("a page that has the old cookie asks again at %v, want in a minute", due)
		}
		time.Sleep(20 * time.Minute)
		again, came := b.renew(b.cookie)
		if !came || again.Reveal() != late.Reveal() {
			t.Fatalf("20 minutes later a cookie came: %t, and is the late one: %t; want both", came, again.Reveal() == late.Reveal())
		}
		b.ask(late)
		if due := b.ask(b.cookie).RenewAfter; !due.Equal(time.Now().Add(40 * time.Minute)) {
			t.Errorf("once the new one is used the next change is at %v, want an hour after the last", due)
		}
		time.Sleep(59 * time.Second)
		b.ask(b.cookie) // a request that was under way
	})
}

// Whoever comes with a cookie from before, after the new one is in use, ends
// the sign-in for both, whether that is the person or somebody with a copy,
// and both hear why.
func TestAnOldCookieEndsTheSession(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		b := newBrowser(t)
		held := b.f.hold(t, b.ask(b.cookie))
		fresh := b.due(b.cookie)
		b.ask(fresh)
		time.Sleep(61 * time.Second)
		b.refused("the old cookie", b.cookie, failreason.OldCookie)
		synctest.Wait()
		if held.Err() == nil {
			t.Error("a stream of the session is still open")
		}
		b.refused("the new cookie afterwards", fresh, failreason.OldCookie)
		b.refused("the old one again", b.cookie, failreason.OldCookie)
		if got := b.revoked(); len(got) != 1 || got[0].Detail != account.LogDetailOldCookie || got[0].Event.Actor != (account.EventActor{}) {
			t.Errorf("the log = %+v, want one session_revoked with old_cookie and nobody as its actor", got)
		}
	})
}

// Somebody copied the cookie, and the person was away for a night: however
// often the cookie changed since, the person's next request ends the session.
func TestACopyIsNoticedHoweverOftenItChanged(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		b := newBrowser(t)
		thief := b.cookie
		for range 9 {
			thief = b.due(thief)
			b.ask(thief)
		}
		b.refused("the person in the morning", b.cookie, failreason.OldCookie)
		b.refused("whoever had the copy", thief, failreason.OldCookie)
	})
}

// Nobody makes a cookie of their own from one they had.
func TestAMadeUpCookieEndsTheSession(t *testing.T) {
	t.Parallel()
	b := newBrowser(t)
	b.ask(b.cookie)
	b.refused("a cookie with something behind it", access.NewSecret(b.cookie.Reveal()+".next"), failreason.OldCookie)
	b.refused("a cookie of no session", access.NewSecret("0123.next"), failreason.SessionUnknown)
}

// A confirmation gives a cookie of its own: the one before does not share what
// it proved, also not for the minute a renewal leaves it.
func TestAConfirmationLeavesNoOldCookie(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := newPW(t, pwOptions{})
		u := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
		b, p := f.browserOf(t, u)
		renewed := b.due(b.cookie)
		stepped, err := f.svc.StepUpPassword(t.Context(), localClient, b.ask(renewed), access.NewSecret(goodPassword))
		if err != nil {
			t.Fatalf("StepUpPassword = %v", err)
		}
		b.refused("the cookie before the confirmation", renewed, failreason.SessionUnknown)
		b.refused("the one before that", b.cookie, failreason.SessionUnknown)
		b.ask(b.due(stepped.Token))
		if got := b.revoked(); len(got) != 0 {
			t.Errorf("the log = %+v, want nothing ended", got)
		}
		if _, err := f.authn.Recheck(t.Context(), p); !errors.Is(err, access.ErrUnauthenticated) {
			t.Errorf("what was let in before the confirmation = %v, want it to end", err)
		}
	})
}

// A confirmation that commits between an old cookie's check and the end of the
// session keeps the session: the old cookie is nobody's then.
func TestAConfirmationMeanwhileKeepsTheSession(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := newPW(t, pwOptions{})
		u := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
		b, _ := f.browserOf(t, u)
		fresh := b.due(b.cookie)
		p := b.ask(fresh)
		time.Sleep(2 * time.Minute)
		stepped, err := f.svc.StepUpPassword(t.Context(), localClient, p, access.NewSecret(goodPassword))
		if err != nil {
			t.Fatalf("StepUpPassword = %v", err)
		}
		if ended, err := account.EndOldCookie(t.Context(), f.svc, b.cookie.Reveal()); ended || err != nil {
			t.Errorf("the end the old cookie asked for = %t, %v; want nothing ended", ended, err)
		}
		b.ask(stepped.Token)
	})
}

// A hundred requests at once with a cookie that is due get one new cookie, and
// a hundred with one that is old end the session once.
func TestManyRequestsAtOnce(t *testing.T) {
	t.Parallel()
	b := newBrowser(t)
	aged := func(by time.Duration) {
		p := b.ask(b.cookie)
		old := storedSession(t, b.f.mem, p.User.ID, p.SessionID)
		old.CreatedAt = old.CreatedAt.Add(-by)
		if !old.RenewedAt.IsZero() {
			old.PreviousUntil = time.Now().Add(-time.Second)
		}
		if err := b.f.mem.RotateSession(t.Context(), account.Rotation{ID: old.ID, UserID: old.UserID, Next: old}); err != nil {
			t.Fatalf("RotateSession: %v", err)
		}
	}
	hundred := func(f func()) {
		var wg sync.WaitGroup
		for range 100 {
			wg.Go(f)
		}
		wg.Wait()
	}
	aged(2 * time.Hour)
	var (
		mu   sync.Mutex
		came []access.Secret
	)
	hundred(func() {
		if token, ok := b.renew(b.cookie); ok {
			mu.Lock()
			defer mu.Unlock()
			came = append(came, token)
		}
	})
	if len(came) != 1 {
		t.Fatalf("%d cookies came, want 1", len(came))
	}
	b.ask(came[0])
	aged(0)
	hundred(func() { b.refused("an old cookie", b.cookie, failreason.OldCookie) })
	if got := b.revoked(); len(got) != 1 {
		t.Errorf("the session ended %d times, want once", len(got))
	}
}

// The cookie has to be the one the request came with.
func TestRenewSessionWithAnothersCookie(t *testing.T) {
	t.Parallel()
	b := newBrowser(t)
	other, _ := b.f.browserOf(t, mustUser(t, b.f.mem, "bob@home", []string{"read"}))
	for name, cookie := range map[string]access.Secret{"another's": other.cookie, "none": {}} {
		if _, err := b.f.svc.RenewSession(t.Context(), b.ask(b.cookie), cookie); !errors.Is(err, account.ErrSessionRequired) {
			t.Errorf("RenewSession with %s cookie = %v, want ErrSessionRequired", name, err)
		}
	}
}
