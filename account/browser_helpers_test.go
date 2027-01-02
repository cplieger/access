package account_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
	"github.com/cplieger/go/core/masked"
)

// storeBrowser is the cookie of a browser u has just completed a sign-in on.
func storeBrowser(ctx context.Context, s account.Store, u *access.User) (masked.Secret, error) {
	token := account.NewBrowserToken()
	now := time.Now().Truncate(time.Millisecond)
	return token, accesstest.Direct(s).CreateBrowser(ctx, access.Browser{
		ID: account.NewID(), UserID: u.ID, TokenHash: account.BrowserHash(token), FirstUsed: now, LastUsed: now, Generation: u.RecoveryGeneration,
	})
}

func knownCookie(t testing.TB, s account.Store, u *access.User) masked.Secret {
	t.Helper()
	token, err := storeBrowser(t.Context(), s, u)
	if err != nil {
		t.Fatalf("CreateBrowser: %v", err)
	}
	return token
}

// browserOf is the browser of the first person cookie names, nil once it is gone
// or has another token.
func browserOf(t testing.TB, s account.Store, cookie masked.Secret) *access.Browser {
	t.Helper()
	first, _, _ := strings.Cut(cookie.Reveal(), ".")
	b, found, err := accesstest.Direct(s).BrowserByHash(t.Context(), account.BrowserHash(masked.NewSecret(first)))
	if err != nil {
		t.Fatalf("BrowserByHash: %v", err)
	}
	if !found {
		return nil
	}
	return &b
}

// triesOn is how many tries in a row failed on the browser cookie names.
func triesOn(t testing.TB, s account.Store, cookie masked.Secret) int {
	t.Helper()
	b := browserOf(t, s, cookie)
	if b == nil {
		t.Fatal("the browser is gone")
	}
	return b.Failures
}

// setTries makes n tries in a row have failed on the browser cookie names.
func setTries(t testing.TB, s account.Store, cookie masked.Secret, n int) {
	t.Helper()
	b := browserOf(t, s, cookie)
	if b == nil {
		t.Fatal("the browser is gone")
	}
	b.Failures = n
	if err := accesstest.Direct(s).UpdateBrowser(t.Context(), *b); err != nil {
		t.Fatalf("UpdateBrowser: %v", err)
	}
}

// nextCookie gives the browser cookie names another token, as a sign-in in
// another tab does, and returns it.
func nextCookie(t testing.TB, s account.Store, cookie masked.Secret) masked.Secret {
	t.Helper()
	b, token := browserOf(t, s, cookie), account.NewBrowserToken()
	if b == nil {
		t.Fatal("the browser is gone")
	}
	b.TokenHash = account.BrowserHash(token)
	if err := accesstest.Direct(s).UpdateBrowser(t.Context(), *b); err != nil {
		t.Fatalf("UpdateBrowser: %v", err)
	}
	return token
}

// requireSameBrowser requires next to be the cookie was's browser got from a
// completed sign-in: the row is the same, its tries are over, and the cookie
// before works no more.
func requireSameBrowser(t testing.TB, s account.Store, was *access.Browser, before, next masked.Secret) {
	t.Helper()
	if next.IsZero() {
		t.Fatal("the sign-in gave no cookie")
	}
	b := browserOf(t, s, next)
	if b == nil || b.ID != was.ID || b.Failures != 0 || !b.FirstUsed.Equal(was.FirstUsed) {
		t.Errorf("the browser after the sign-in = %+v, want %s with no failed try", b, was.ID)
	}
	if browserOf(t, s, before) != nil {
		t.Error("the cookie from before the sign-in still works")
	}
}

// requireOtherBrowser requires next to name another browser than before, which
// it leaves as it was.
func requireOtherBrowser(t testing.TB, s account.Store, before, next masked.Secret) {
	t.Helper()
	if next.IsZero() {
		t.Fatal("the sign-in gave no cookie")
	}
	was, b := browserOf(t, s, before), browserOf(t, s, next)
	if was == nil || b == nil || b.ID == was.ID {
		t.Errorf("the browser after the sign-in = %+v beside %+v, want two", b, was)
	}
}
