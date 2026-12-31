package account_test

import (
	"context"
	"errors"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/internal/failreason"
	"github.com/cplieger/go/core/masked"
)

// renewing is a signed-in person's browser: one cookie for all its tabs.
type renewing struct {
	t      *testing.T
	f      *fixture
	cookie masked.Secret
}

func newBrowser(t *testing.T) *renewing {
	t.Helper()
	f := newFixture(t, options{})
	b, _ := f.browserOf(t, mustUser(t, f.mem, "alice@home", []string{"read"}))
	return b
}

// browserOf signs u in, on a device they trust, and answers what the sign-in
// was granted too.
func (f *fixture) browserOf(t *testing.T, u *access.User) (*renewing, access.Principal) {
	t.Helper()
	now := time.Now()
	p, token := f.principalOf(t, &access.Session{
		ID: newSessionID(t), UserID: u.ID, AuthMethod: access.MethodPassword, CreatedAt: now, LastActivity: now, AuthTime: now, TrustedDevice: true,
	})
	return &renewing{t: t, f: f, cookie: token}, p
}

// ask is a request with cookie, which has to be let in.
func (b *renewing) ask(cookie masked.Secret) access.Principal {
	b.t.Helper()
	p, err := b.f.authenticate(b.t.Context(), cookie)
	if err != nil {
		b.t.Fatalf("a request = %v, want it let in", err)
	}
	return p
}

// renew asks for another cookie with cookie, and reports whether one came.
func (b *renewing) renew(cookie masked.Secret) (masked.Secret, bool) {
	b.t.Helper()
	is, err := b.f.svc.RenewSession(b.t.Context(), b.ask(cookie), cookie)
	if err != nil {
		b.t.Fatalf("RenewSession = %v", err)
	}
	return is.Issued.Token, !is.Issued.Token.IsZero()
}

// due is renew an hour on, which has to give one.
func (b *renewing) due(cookie masked.Secret) masked.Secret {
	b.t.Helper()
	time.Sleep(time.Hour)
	next, came := b.renew(cookie)
	if !came {
		b.t.Fatal("no other cookie after an hour")
	}
	return next
}

// refused is a request with cookie, which has to be refused for reason.
func (b *renewing) refused(what string, cookie masked.Secret, reason string) {
	b.t.Helper()
	if _, err := b.f.authenticate(b.t.Context(), cookie); !errors.Is(err, access.ErrSessionNotFound) || failreason.Of(err) != reason {
		b.t.Errorf("%s = %v (%s), want it refused for %s", what, err, failreason.Of(err), reason)
	}
}

// revoked is the log's session_revoked entries.
func (b *renewing) revoked() (out []account.LogEntry) {
	b.t.Helper()
	for _, e := range logOf(b.t, b.f.mem) {
		if e.Event.Kind == account.EventSessionRevoked {
			out = append(out, e)
		}
	}
	return out
}

// A cookie changes once an hour, and the person sees nothing of it: what they
// proved and their session's ID stay. A stream ends with the cookie it came
// with, with no refusal, so the page connects again with its new one.
func TestASessionsCookieChangesOnceAnHour(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		b := newBrowser(t)
		before := b.ask(b.cookie)
		if _, came := b.renew(b.cookie); came {
			t.Error("a new sign-in got another cookie at once")
		}
		old := b.f.hold(t, before)
		fresh := b.due(b.cookie)
		time.Sleep(2 * time.Minute)
		if err := old.Err(); err != nil {
			t.Errorf("a stream ended before the new cookie was used: %v", context.Cause(old))
		}
		after := b.ask(fresh)
		current := b.f.hold(t, after)
		if after.SessionID != before.SessionID || !after.AuthTime.Equal(before.AuthTime) || !after.TrustedDevice || !after.SessionTokenHash().Equal(before.SessionTokenHash()) {
			t.Errorf("the session afterwards = %+v, want %+v", after, before)
		}
		if _, came := b.renew(fresh); came {
			t.Error("the new cookie was changed at once")
		}
		if err := b.f.svc.RenameSession(t.Context(), before, account.SessionLabel{ID: before.SessionID, Label: "desk"}); err != nil {
			t.Errorf("a request let in before the change writes = %v", err)
		}
		time.Sleep(59 * time.Second)
		synctest.Wait()
		if old.Err() != nil {
			t.Errorf("a stream of the cookie before ended within its minute: %v", context.Cause(old))
		}
		time.Sleep(2 * access.DefaultHoldRecheck)
		synctest.Wait()
		if cause := context.Cause(old); cause != access.ErrHoldEnded { //nolint:errorlint // the bare cause is the contract: nothing was refused
			t.Errorf("a stream of the cookie before = %v, want it ended with ErrHoldEnded alone", cause)
		}
		if err := current.Err(); err != nil {
			t.Errorf("a stream of the new cookie ended: %v", context.Cause(current))
		}
	})
}

// A request let in within the last moment of its cookie holds nothing after it,
// and is refused nothing either: the page asks again with its new cookie.
func TestAStreamBegunJustAfterItsCookieEnded(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		b := newBrowser(t)
		b.ask(b.due(b.cookie))
		p := b.ask(b.cookie)
		time.Sleep(61 * time.Second)
		_, _, _, err := b.f.authn.Hold(t.Context(), p, func(access.Principal) error { return nil })
		if err != access.ErrHoldEnded { //nolint:errorlint // the bare sentinel is the contract: nothing was refused
			t.Errorf("Hold = %v, want ErrHoldEnded alone", err)
		}
	})
}

// A lost answer signs nobody out, at night neither: the browser gets another
// cookie, and the one before has its minute all the same.
func TestACookieWhoseAnswerIsLost(t *testing.T) {
	t.Parallel()
	for _, away := range []time.Duration{20 * time.Minute, 10 * time.Hour} {
		t.Run(away.String(), func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				b := newBrowser(t)
				lost := b.due(b.cookie)
				if _, came := b.renew(b.cookie); came {
					t.Error("another cookie came while the first may be on its way")
				}
				time.Sleep(away)
				again, came := b.renew(b.cookie)
				if !came || again.Reveal() == lost.Reveal() {
					t.Fatalf("%v later a cookie came: %t, the lost one: %t; want another", away, came, again.Reveal() == lost.Reveal())
				}
				if _, came := b.renew(again); came {
					t.Error("the new one was changed at its first use")
				}
				time.Sleep(59 * time.Second)
				b.ask(b.cookie) // a request that was under way
				b.ask(again)
				b.refused("the lost one, if somebody has it", lost, failreason.OldCookie)
			})
		})
	}
}

// Somebody has a copy and asks first each hour, and goes on with the cookie
// before, so that the person comes second. They do not get the same one.
func TestACopyThatAsksFirstIsNoticed(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		b := newBrowser(t)
		thief := b.due(b.cookie)
		b.ask(b.cookie)
		time.Sleep(2 * time.Minute)
		person, came := b.renew(b.cookie)
		if !came {
			t.Fatal("the person got no cookie")
		}
		b.ask(person)
		b.refused("the one the thief got", thief, failreason.OldCookie)
		b.refused("the person's, so they hear of it", person, failreason.OldCookie)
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
	b.refused("a cookie with something behind it", masked.NewSecret(b.cookie.Reveal()+".next"), failreason.OldCookie)
	b.refused("a cookie of no session", masked.NewSecret("0123.next"), failreason.SessionUnknown)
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
		stepped, err := f.svc.StepUpPassword(t.Context(), localClient, b.ask(renewed), masked.NewSecret(goodPassword), "")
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
		stepped, err := f.svc.StepUpPassword(t.Context(), localClient, p, masked.NewSecret(goodPassword), "")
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
		came []masked.Secret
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
	hundred(func() {
		_, err := b.f.authenticate(t.Context(), b.cookie)
		// Whoever comes after the end finds no session any more.
		if why := failreason.Of(err); !errors.Is(err, access.ErrSessionNotFound) || why != failreason.OldCookie && why != failreason.SessionUnknown {
			t.Errorf("an old cookie = %v (%s), want it refused", err, why)
		}
	})
	if got := b.revoked(); len(got) != 1 {
		t.Errorf("the session ended %d times, want once", len(got))
	}
}

// The cookie has to be the one the request came with.
func TestRenewSessionWithAnothersCookie(t *testing.T) {
	t.Parallel()
	b := newBrowser(t)
	other, _ := b.f.browserOf(t, mustUser(t, b.f.mem, "bob@home", []string{"read"}))
	for name, cookie := range map[string]masked.Secret{"another's": other.cookie, "none": {}} {
		if _, err := b.f.svc.RenewSession(t.Context(), b.ask(b.cookie), cookie); !errors.Is(err, account.ErrSessionRequired) {
			t.Errorf("RenewSession with %s cookie = %v, want ErrSessionRequired", name, err)
		}
	}
}
