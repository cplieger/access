package account_test

import (
	"context"
	"errors"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
)

// TestPendingProofBothBounds: OpenID Connect Core 1.0 §2 (auth_time is
// when the person authenticated, so it never lies ahead) and
// RFC 6265bis §5.6 (a cookie's expiry ends it): a pending proof links only
// while its sign-in time lies in [now - RecentAuth, now], so a clock stepped
// back behind the confirm refuses it, and only while its cookie has not
// lapsed, both decided in the write's own Update, after a wait past the
// checks at the operation's head.
func TestPendingProofBothBounds(t *testing.T) {
	t.Parallel()
	id := access.OIDCIdentity{Issuer: oidcIssuer, Subject: "subject-b"}
	long := func() account.Rules { return account.Rules{RecentAuth: 30 * time.Minute} }
	// world is a clocked fixture over a faultStore under rules, with alice
	// holding a password.
	world := func(t *testing.T, rules func() account.Rules, edit func(*account.Config)) (*oidcFixture, *testClock, *faultStore, *access.User) {
		t.Helper()
		fs := newFaultStore()
		f, clock := clockedOIDC(t, pwOptions{store: fs, rules: rules, edit: edit})
		return f, clock, fs, passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
	}
	t.Run("link_clock_behind_confirm", func(t *testing.T) {
		t.Parallel()
		f, clock, _, alice := world(t, nil, nil)
		start := clock.now()
		sess := sessionAt(t, alice, start.Add(-3*time.Minute))
		p, _ := f.principalOf(t, &sess)
		cookie := linkCookie(t, f.svc, id, p)
		clock.set(start.Add(-2 * time.Minute))
		if v := pendingView(t, f.svc, presenting(localClient, p), cookie); v.Fresh {
			t.Error("PendingOIDC reads a proof signed in after now as fresh")
		}
		rec := httptest.NewRecorder()
		_, _, err := f.svc.LinkPendingOIDC(t.Context(), localClient, p, rec, pendingRequest(t.Context(), cookie), account.AttemptOf(f.svc, cookie))
		if !errors.Is(err, account.ErrConfirmRequired) {
			t.Errorf("LinkPendingOIDC with the clock behind the confirm = %v, want ErrConfirmRequired", err)
		}
		requireUnlinked(t, f, alice)
	})
	t.Run("admin_link_clock_behind_confirm", func(t *testing.T) {
		t.Parallel()
		f, clock, _, alice := world(t, keyRules, func(c *account.Config) {
			c.ManageUsersScope, c.CreateKeysScope, c.AdminScope = scopeUsers, scopeKeys, scopeAdmin
		})
		storeMode(t, f.mem, account.SSOOnly)
		mustOwner(t, f.mem, "root@home")
		secret := issueFor(t, f, socket, storedUser(t, f.mem, alice.ID), account.TemporaryPasswordOptions{}).Password
		start := clock.now()
		cookie := pendingOf(t, f.svc, id)
		clock.set(start.Add(-2 * time.Minute))
		_, err := f.svc.LinkPendingOIDCByAdmin(t.Context(), localClient, httptest.NewRecorder(), pendingRequest(t.Context(), cookie), account.AttemptOf(f.svc, cookie), "alice@home", secret)
		if !errors.Is(err, account.ErrConfirmRequired) {
			t.Errorf("LinkPendingOIDCByAdmin with the clock behind the confirm = %v, want ErrConfirmRequired", err)
		}
		requireUnlinked(t, f, alice)
	})
	// The cookie lapses 10 minutes after its callback; RecentAuth is 30, so
	// only the lapse refuses.
	t.Run("link_lapsed_while_waiting", func(t *testing.T) {
		t.Parallel()
		f, clock, fs, alice := world(t, long, nil)
		sess := sessionAt(t, alice, clock.now())
		p, _ := f.principalOf(t, &sess)
		cookie := linkCookie(t, f.svc, id, p)
		rec := httptest.NewRecorder()
		err := heldWrite(t, fs, func(ctx context.Context) error {
			_, _, err := f.svc.LinkPendingOIDC(ctx, localClient, p, rec, pendingRequest(ctx, cookie), account.AttemptOf(f.svc, cookie))
			return err
		}, func() { clock.add(11 * time.Minute) })
		if left := pendingCookieOf(f.svc, rec); !errors.Is(err, account.ErrNotFound) || left == nil || left.MaxAge >= 0 {
			t.Errorf("LinkPendingOIDC whose cookie lapsed while it waited = %v, pending cookie %v; want ErrNotFound with the cookie cleared", err, left)
		}
		requireUnlinked(t, f, alice)
	})
	t.Run("create_lapsed_while_waiting", func(t *testing.T) {
		t.Parallel()
		f, clock, fs, _ := world(t, provisioningOn(), nil)
		mustOwner(t, f.mem, "root@home")
		passwordUser(t, f.mem, f.hasher, accesstest.DefaultIdPEmail, goodPassword)
		cookie := notLinked(t, f.svc, localClient, f.signInFlow(t))
		rec := httptest.NewRecorder()
		err := heldWrite(t, fs, func(ctx context.Context) error {
			_, err := f.svc.CreatePendingOIDC(ctx, localClient, rec, pendingRequest(ctx, cookie), account.AttemptOf(f.svc, cookie), "picked@home")
			return err
		}, func() { clock.add(11 * time.Minute) })
		if left := pendingCookieOf(f.svc, rec); !errors.Is(err, account.ErrNotFound) || left == nil || left.MaxAge >= 0 {
			t.Errorf("CreatePendingOIDC whose cookie lapsed while it waited = %v, pending cookie %v; want ErrNotFound with the cookie cleared", err, left)
		}
		requireNoAccount(t, f)
	})
	t.Run("link_session_aged_while_waiting", func(t *testing.T) {
		t.Parallel()
		f, clock, fs, alice := world(t, long, nil)
		sess := sessionAt(t, alice, clock.now().Add(-25*time.Minute))
		p, _ := f.principalOf(t, &sess)
		cookie := linkCookie(t, f.svc, id, p)
		err := heldWrite(t, fs, func(ctx context.Context) error {
			_, _, err := f.svc.LinkPendingOIDC(ctx, localClient, p, httptest.NewRecorder(), pendingRequest(ctx, cookie), account.AttemptOf(f.svc, cookie))
			return err
		}, func() { clock.add(6 * time.Minute) })
		if !errors.Is(err, access.ErrRecentAuthRequired) {
			t.Errorf("LinkPendingOIDC whose session's sign-in left RecentAuth while it waited = %v, want access.ErrRecentAuthRequired", err)
		}
		requireUnlinked(t, f, alice)
	})
	t.Run("link_within_both_bounds", func(t *testing.T) {
		t.Parallel()
		f, clock, fs, alice := world(t, long, nil)
		sess := sessionAt(t, alice, clock.now())
		p, _ := f.principalOf(t, &sess)
		cookie := linkCookie(t, f.svc, id, p)
		err := heldWrite(t, fs, func(ctx context.Context) error {
			_, _, err := f.svc.LinkPendingOIDC(ctx, localClient, p, httptest.NewRecorder(), pendingRequest(ctx, cookie), account.AttemptOf(f.svc, cookie))
			return err
		}, func() { clock.add(9 * time.Minute) })
		if err != nil {
			t.Fatalf("LinkPendingOIDC within both bounds = %v, want the link", err)
		}
		if got := storedUser(t, f.mem, alice.ID).OIDC; got != id {
			t.Errorf("alice's link = %+v, want %+v", got, id)
		}
	})
}
