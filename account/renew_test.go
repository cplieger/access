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
	is, err := b.f.svc.RenewSession(b.t.Context(), b.ask(cookie))
	if err != nil {
		b.t.Fatalf("RenewSession = %v", err)
	}
	return is.Token, !is.Token.IsZero()
}

// refused is a request with cookie, which has to be refused for reason.
func (b *browser) refused(what string, cookie access.Secret, reason string) {
	b.t.Helper()
	if _, err := b.f.authenticate(b.t.Context(), cookie); !errors.Is(err, access.ErrSessionNotFound) || failreason.Of(err) != reason {
		b.t.Errorf("%s = %v (%s), want it refused for %s", what, err, failreason.Of(err), reason)
	}
}

// A cookie changes once an hour, and the person sees nothing of it: what they
// proved, their number and what is open stay.
func TestASessionsCookieChangesOnceAnHour(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		b := newBrowser(t)
		before := b.ask(b.cookie)
		if _, came := b.renew(b.cookie); came {
			t.Error("a new sign-in got another cookie at once")
		}
		held := b.f.hold(t, before)
		time.Sleep(time.Hour)
		fresh, came := b.renew(b.cookie)
		if !came {
			t.Fatal("no other cookie after an hour")
		}
		after := b.ask(fresh)
		if after.SessionID != before.SessionID || !after.AuthTime.Equal(before.AuthTime) || !after.TrustedDevice || !after.SessionProof().Equal(before.SessionProof()) {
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

// A lost answer signs nobody out, and two tabs that ask at once get one cookie.
func TestACookieWhoseAnswerIsLost(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		b := newBrowser(t)
		time.Sleep(time.Hour)
		lost, _ := b.renew(b.cookie)
		if _, came := b.renew(b.cookie); came {
			t.Error("a second tab got a cookie of its own")
		}
		time.Sleep(20 * time.Minute)
		second, came := b.renew(b.cookie)
		if !came {
			t.Fatal("no other cookie in place of the lost one")
		}
		b.refused("the cookie nobody got", lost, failreason.SessionUnknown)
		b.ask(b.cookie)
		b.ask(second)
		time.Sleep(59 * time.Second)
		b.ask(b.cookie) // a request that was under way
	})
}

// Whoever comes with the cookie from before, after the new one is in use, ends
// the sign-in for both, whether that is the person or somebody with a copy.
func TestAnOldCookieEndsTheSession(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		b := newBrowser(t)
		held := b.f.hold(t, b.ask(b.cookie))
		time.Sleep(time.Hour)
		fresh, _ := b.renew(b.cookie)
		b.ask(fresh)
		time.Sleep(61 * time.Second)
		b.refused("the old cookie", b.cookie, failreason.OldCookie)
		synctest.Wait()
		if held.Err() == nil {
			t.Error("a stream of the session is still open")
		}
		b.refused("the new cookie afterwards", fresh, failreason.SessionUnknown)
		var got []account.LogEntry
		for _, e := range logOf(t, b.f.mem) {
			if e.Event.Kind == account.EventSessionRevoked {
				got = append(got, e)
			}
		}
		if len(got) != 1 || got[0].Detail != account.LogDetailOldCookie || got[0].Event.Actor != (account.EventActor{}) {
			t.Errorf("the log = %+v, want one session_revoked with old_cookie and nobody as its actor", got)
		}
	})
}

// A cookie from two changes ago is one nobody knows.
func TestACookieFromTwoChangesAgo(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		b := newBrowser(t)
		time.Sleep(time.Hour)
		second, _ := b.renew(b.cookie)
		b.ask(second)
		time.Sleep(time.Hour)
		third, _ := b.renew(second)
		b.refused("the first cookie", b.cookie, failreason.SessionUnknown)
		b.ask(third)
	})
}

// A confirmation gives a cookie of its own: the one before does not share what
// it proved, also not for the minute a renewal leaves it.
func TestAConfirmationLeavesNoOldCookie(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := newPW(t, pwOptions{})
		u := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
		b, p := f.browserOf(t, u)
		time.Sleep(time.Hour)
		renewed, _ := b.renew(b.cookie)
		stepped, err := f.svc.StepUpPassword(t.Context(), localClient, b.ask(renewed), access.NewSecret(goodPassword))
		if err != nil {
			t.Fatalf("StepUpPassword = %v", err)
		}
		b.refused("the cookie before the confirmation", renewed, failreason.SessionUnknown)
		b.refused("the one before that", b.cookie, failreason.SessionUnknown)
		b.ask(stepped.Token)
		if _, err := f.authn.Recheck(t.Context(), p); !errors.Is(err, access.ErrUnauthenticated) {
			t.Errorf("what was let in before the confirmation = %v, want it to end", err)
		}
	})
}

// A hundred requests at once with a cookie that is due get one new cookie.
func TestManyRenewalsAtOnce(t *testing.T) {
	t.Parallel()
	b := newBrowser(t)
	p := b.ask(b.cookie)
	old := storedSession(t, b.f.mem, p.User.ID, p.SessionID)
	old.CreatedAt = old.CreatedAt.Add(-2 * time.Hour)
	if err := b.f.mem.RotateSession(t.Context(), account.Rotation{ID: old.ID, UserID: old.UserID, Next: old}); err != nil {
		t.Fatalf("RotateSession: %v", err)
	}
	var (
		wg   sync.WaitGroup
		mu   sync.Mutex
		came []access.Secret
	)
	for range 100 {
		wg.Go(func() {
			if token, ok := b.renew(b.cookie); ok {
				mu.Lock()
				defer mu.Unlock()
				came = append(came, token)
			}
		})
	}
	wg.Wait()
	if len(came) != 1 {
		t.Fatalf("%d cookies came, want 1", len(came))
	}
	b.ask(came[0])
}
