package account_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
)

// requirePendingEnded fails unless err is the refusal of a pending cookie that no
// longer belongs to the browser's session, with the cookie cleared on left.
func requirePendingEnded(t *testing.T, what string, left *http.Cookie, err error) {
	t.Helper()
	if !errors.Is(err, account.ErrNotFound) {
		t.Errorf("%s = %v, want ErrNotFound", what, err)
	}
	if left == nil || left.MaxAge >= 0 {
		t.Errorf("%s left the pending cookie %v, want it cleared", what, left)
	}
}

// pendingBrowser is one user agent's cookies for the app, as the responses
// it gets set or clear them (RFC 6265bis §5.6).
type pendingBrowser struct {
	jar *cookiejar.Jar
	app *url.URL
}

func newPendingBrowser(t *testing.T, cookies ...*http.Cookie) *pendingBrowser {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("cookiejar.New: %v", err)
	}
	b := &pendingBrowser{jar: jar, app: &url.URL{Scheme: "https", Host: rpID, Path: "/"}}
	jar.SetCookies(b.app, cookies)
	return b
}

// sessionCookieWritten is the response an app gives when it sets or clears
// the session cookie, calling EndPendingOIDC as its contract says; it
// fails unless that response clears the pending cookie, and b keeps what it
// sets.
func (b *pendingBrowser) sessionCookieWritten(t *testing.T, s *account.Service, what string) {
	t.Helper()
	rec := httptest.NewRecorder()
	s.EndPendingOIDC(rec)
	if c := pendingCookieOf(s, rec); c == nil || c.MaxAge >= 0 {
		t.Errorf("%s left the pending cookie %v, want it cleared", what, c)
	}
	b.jar.SetCookies(b.app, rec.Result().Cookies())
}

// pending is the pending cookie b sends, nil for none.
func (b *pendingBrowser) pending(s *account.Service) *http.Cookie {
	for _, c := range b.jar.Cookies(b.app) {
		if c.Name == pendingCookieName(s) {
			return c
		}
	}
	return nil
}

// TestEndPendingOIDCUnwired: an app without single sign-on has no pending
// cookie, so EndPendingOIDC adds no Set-Cookie to its responses.
func TestEndPendingOIDCUnwired(t *testing.T) {
	t.Parallel()
	f := newFixture(t, options{})
	rec := httptest.NewRecorder()
	f.svc.EndPendingOIDC(rec)
	if got := rec.Header().Values("Set-Cookie"); len(got) != 0 {
		t.Errorf("EndPendingOIDC without single sign-on set %q, want nothing", got)
	}
}

// TestEndPendingOIDCUnread: while the rules cannot be read, nobody knows that the
// app has no single sign-on, so a sign-out clears both cookies.
func TestEndPendingOIDCUnread(t *testing.T) {
	t.Parallel()
	var down atomic.Bool
	f := newFixture(t, options{edit: func(c *account.Config) {
		was := c.Rules
		c.Rules = func(ctx context.Context, tx account.Tx) (account.Rules, error) {
			if down.Load() {
				return account.Rules{}, errors.New("disk I/O error")
			}
			return was(ctx, tx)
		}
	}})
	down.Store(true)
	rec := httptest.NewRecorder()
	f.svc.EndPendingOIDC(rec)
	if got := rec.Header().Values("Set-Cookie"); len(got) != 2 {
		t.Errorf("EndPendingOIDC while the rules cannot be read set %q, want both cookies cleared", got)
	}
}

// TestPendingLinkSession: RFC 9700 §4.7 (a response bound to the user
// agent session that made the request) and OWASP Session Management Cheat
// Sheet, "Renew the Session ID After Any Privilege Level Change". A pending
// identity belongs to the browser session its callback ran in: a sign-out
// or a sign-in in that browser ends it, and only that session links it.
func TestPendingLinkSession(t *testing.T) {
	t.Parallel()
	t.Run("shared_browser", func(t *testing.T) {
		t.Parallel()
		f := newOIDCFixture(t, rigFor(t, "subject-a"), pwOptions{})
		alice := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
		bob := passwordUser(t, f.mem, f.hasher, "bob@home", bobPassword)
		prAlice, _ := f.signedInVia(t, alice, access.MethodPassword)
		confirmed := f.confirmedAs(t, notLinked(t, f.svc, presenting(localClient, prAlice), f.signInFlow(t)), prAlice)
		if err := f.svc.Logout(t.Context(), prAlice.SessionTokenHash()); err != nil {
			t.Fatalf("Logout: %v", err)
		}
		prBob, _ := f.signedInVia(t, bob, access.MethodPassword)
		if _, err := f.svc.PendingOIDC(presenting(localClient, prBob), pendingRequest(t.Context(), confirmed)); !errors.Is(err, account.ErrNotFound) {
			t.Errorf("bob's pending read of alice's identity = %v, want ErrNotFound", err)
		}
		left, err := linkFrom(t, f, prBob, confirmed)
		requirePendingEnded(t, "bob's link of alice's confirmed identity", left, err)
		requireUnlinked(t, f, bob)
		requireUnlinked(t, f, alice)
	})
	t.Run("another_session_of_the_user", func(t *testing.T) {
		t.Parallel()
		f := newOIDCFixture(t, rigFor(t, "subject-a"), pwOptions{})
		alice := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
		first, _ := f.signedInVia(t, alice, access.MethodPassword)
		second, _ := f.signedInVia(t, alice, access.MethodPassword)
		confirmed := f.confirmedAs(t, notLinked(t, f.svc, presenting(localClient, first), f.signInFlow(t)), first)
		left, err := linkFrom(t, f, second, confirmed)
		requirePendingEnded(t, "a link from another session of the user", left, err)
		requireUnlinked(t, f, alice)
	})
	t.Run("the_session_links", func(t *testing.T) {
		t.Parallel()
		f := newOIDCFixture(t, rigFor(t, "subject-a"), pwOptions{})
		alice := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
		pr, _ := f.signedInVia(t, alice, access.MethodPassword)
		confirmed := f.confirmedAs(t, notLinked(t, f.svc, presenting(localClient, pr), f.signInFlow(t)), pr)
		if left, err := linkFrom(t, f, pr, confirmed); err != nil || left == nil || left.MaxAge >= 0 {
			t.Fatalf("the link from the session the identity was pending in = %v, pending cookie %v; want linked and the cookie cleared", err, left)
		}
		if got := storedUser(t, f.mem, alice.ID).OIDC; got != f.rig.identity() {
			t.Errorf("alice's link = %+v, want %+v", got, f.rig.identity())
		}
	})
	t.Run("signed_in_after_the_callback", func(t *testing.T) {
		t.Parallel()
		f := newOIDCFixture(t, rigFor(t, "subject-o"), pwOptions{rules: provisioningOn()})
		mustOwner(t, f.mem, "root@home")
		alice := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
		pending := account.PendingCookie(t, f.svc, account.PendingState{Identity: f.rig.identity(), Offer: true, Fresh: true})
		pr, _ := f.signedInVia(t, alice, access.MethodPassword)
		in := presenting(localClient, pr)
		if _, err := f.svc.PendingOIDC(in, pendingRequest(t.Context(), pending)); !errors.Is(err, account.ErrNotFound) {
			t.Errorf("the pending read after a sign-in = %v, want ErrNotFound", err)
		}
		_, left, err := createPending(t, f.svc, in, pending, "carol@home")
		requirePendingEnded(t, "a creation after a sign-in", left, err)
		rec := httptest.NewRecorder()
		_, _, err = f.svc.LinkPendingOIDC(t.Context(), localClient, pr, rec, pendingRequest(t.Context(), pending), account.AttemptOf(f.svc, pending))
		requirePendingEnded(t, "a link after a sign-in", pendingCookieOf(f.svc, rec), err)
		requireUnlinked(t, f, alice)
		if _, found, err := f.mem.UserByUsername(t.Context(), "carol@home"); err != nil || found {
			t.Errorf("carol stored %t, %v; want no account", found, err)
		}
	})
	t.Run("signed_out_after_the_callback", func(t *testing.T) {
		t.Parallel()
		f := newOIDCFixture(t, rigFor(t, "subject-o"), pwOptions{rules: provisioningOn()})
		mustOwner(t, f.mem, "root@home")
		alice := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
		pr, _ := f.signedInVia(t, alice, access.MethodPassword)
		pending := account.PendingCookie(t, f.svc, account.PendingState{Identity: f.rig.identity(), Offer: true, Session: pr.SessionTokenHash()})
		if err := f.svc.Logout(t.Context(), pr.SessionTokenHash()); err != nil {
			t.Fatalf("Logout: %v", err)
		}
		if _, err := f.svc.PendingOIDC(localClient, pendingRequest(t.Context(), pending)); !errors.Is(err, account.ErrNotFound) {
			t.Errorf("the pending read after the sign-out = %v, want ErrNotFound", err)
		}
		_, left, err := createPending(t, f.svc, localClient, pending, "carol@home")
		requirePendingEnded(t, "a creation after the sign-out", left, err)
		if _, found, err := f.mem.UserByUsername(t.Context(), "carol@home"); err != nil || found {
			t.Errorf("carol stored %t, %v; want no account", found, err)
		}
	})
	t.Run("signed_in_and_out_after_a_signed_out_callback", func(t *testing.T) {
		t.Parallel()
		f := newOIDCFixture(t, rigFor(t, "subject-o"), pwOptions{rules: provisioningOn()})
		mustOwner(t, f.mem, "root@home")
		bob := passwordUser(t, f.mem, f.hasher, "bob@home", bobPassword)
		b := newPendingBrowser(t, account.PendingCookie(t, f.svc, account.PendingState{Identity: f.rig.identity(), Offer: true}))
		pr, _ := f.signedInVia(t, bob, access.MethodPassword)
		b.sessionCookieWritten(t, f.svc, "bob's sign-in")
		if _, err := f.svc.PendingOIDC(presenting(localClient, pr), pendingRequest(t.Context(), b.pending(f.svc))); !errors.Is(err, account.ErrNotFound) {
			t.Errorf("the pending read after bob's sign-in = %v, want ErrNotFound", err)
		}
		if err := f.svc.Logout(t.Context(), pr.SessionTokenHash()); err != nil {
			t.Fatalf("Logout: %v", err)
		}
		b.sessionCookieWritten(t, f.svc, "bob's sign-out")
		if _, err := f.svc.PendingOIDC(localClient, pendingRequest(t.Context(), b.pending(f.svc))); !errors.Is(err, account.ErrNotFound) {
			t.Errorf("the pending read after bob's sign-out = %v, want ErrNotFound", err)
		}
		if _, _, err := createPending(t, f.svc, localClient, b.pending(f.svc), "mallory@home"); !errors.Is(err, account.ErrNotFound) {
			t.Errorf("a creation after bob's sign-out = %v, want ErrNotFound", err)
		}
		if _, found, err := f.mem.UserByUsername(t.Context(), "mallory@home"); err != nil || found {
			t.Errorf("mallory stored %t, %v; want no account", found, err)
		}
		if _, found, err := f.mem.UserByOIDC(t.Context(), f.rig.identity()); err != nil || found {
			t.Errorf("an account linked to the pending identity: %t, %v; want none", found, err)
		}
	})
	t.Run("confirm_from_another_session", func(t *testing.T) {
		t.Parallel()
		f := newOIDCFixture(t, rigFor(t, "subject-a"), pwOptions{})
		alice := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
		bob := passwordUser(t, f.mem, f.hasher, "bob@home", bobPassword)
		prAlice, _ := f.signedInVia(t, alice, access.MethodPassword)
		prBob, _ := f.signedInVia(t, bob, access.MethodPassword)
		pending := notLinked(t, f.svc, presenting(localClient, prAlice), f.signInFlow(t))
		rec := httptest.NewRecorder()
		r := startRequest(t)
		r.AddCookie(pending)
		_, err := f.svc.OIDCStartConfirm(presenting(startClient, prBob), rec, r, account.AttemptIn(f.svc, r))
		requirePendingEnded(t, "a confirm started from bob's session", pendingCookieOf(f.svc, rec), err)
		cb := f.rig.confirmFlowAs(t, f.svc, pending, prAlice)
		_, renewed, err := finishPending(t, f.svc, presenting(localClient, prBob), cb)
		requirePendingEnded(t, "a confirm alice began whose callback carries bob's session", renewed, err)
	})
	t.Run("admin_link_after_a_sign_in", func(t *testing.T) {
		t.Parallel()
		f, root, alice := adminLinkFixture(t, pwOptions{}, nil)
		secret := issueFor(t, f, socket, alice, account.TemporaryPasswordOptions{}).Password.Reveal()
		pending := f.confirmed(t, notLinked(t, f.svc, localClient, f.signInFlow(t)))
		pr, _ := f.signedInVia(t, root, access.MethodPassword)
		hashes := len(f.counted.verified())
		if err := f.adminLink(t, presenting(localClient, pr), pending, "alice@home", secret); !errors.Is(err, account.ErrNotFound) {
			t.Errorf("an admin link after a sign-in in the browser = %v, want ErrNotFound", err)
		}
		if n := len(f.counted.verified()) - hashes; n != 0 {
			t.Errorf("the refusal computed %d hashes, want none", n)
		}
		requireUnlinked(t, f, alice)
		if _, held := tempRecord(t, f.mem, alice.ID); !held {
			t.Error("the refused admin link spent alice's temporary password")
		}
	})
}
