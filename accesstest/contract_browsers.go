package accesstest

import (
	"errors"
	"fmt"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
)

// newBrowser is a browser of userID last signed in on at last, with a hash and
// an ID of its own.
func newBrowser(userID int64, last time.Time) access.Browser {
	id := fmt.Sprintf("%032x", fixtureSeq.Add(1))
	return access.Browser{
		FirstUsed: last, LastUsed: last, ID: id, UserID: userID,
		TokenHash: access.NewHash(access.HexSHA256("browser " + id)), UserAgent: "Firefox", LastIP: "192.0.2.1", Generation: 1,
	}
}

// browsers: rule 31.
func (c *contract) browsers(t *testing.T) {
	t.Run("one_hash", c.browserHash)
	t.Run("own_user", c.browserScoping)
	t.Run("unique", c.browserUnique)
	t.Run("ended", c.browserEnded)
}

func mustBrowser(t *testing.T, s DirectStore, b access.Browser) access.Browser {
	t.Helper()
	check(t, "CreateBrowser", s.CreateBrowser(t.Context(), b))
	return b
}

func browserIs(t *testing.T, s DirectStore, when string, hash access.Hash, want *access.Browser) {
	t.Helper()
	got, found, err := s.BrowserByHash(t.Context(), hash)
	switch {
	case err != nil:
		t.Fatalf("BrowserByHash: %v", err)
	case found != (want != nil):
		t.Errorf("rule 31: %s the hash finds a browser: %t", when, found)
	case want != nil && !sameBrowser(got, *want):
		t.Errorf("rule 31: %s the hash finds %+v, want %+v", when, got, *want)
	}
}

// sameBrowser compares every field, the times as instants.
func sameBrowser(a, b access.Browser) bool {
	same := a.TokenHash.Equal(b.TokenHash) && a.FirstUsed.Equal(b.FirstUsed) && a.LastUsed.Equal(b.LastUsed)
	a.TokenHash, a.FirstUsed, a.LastUsed = b.TokenHash, b.FirstUsed, b.LastUsed
	return same && reflect.DeepEqual(a, b)
}

// browserHash: an update writes every field, and a changed hash is the only one
// that finds the browser from then on.
func (c *contract) browserHash(t *testing.T) {
	s, ctx := c.store(t), t.Context()
	b := mustBrowser(t, s, newBrowser(mustUser(t, s, "holder").ID, epoch))
	was := b.TokenHash
	browserIs(t, s, "once stored", was, &b)
	b.Failures = 4
	check(t, "UpdateBrowser", s.UpdateBrowser(ctx, b))
	browserIs(t, s, "after a counted try", was, &b)
	b.TokenHash, b.Failures, b.FirstUsed, b.LastUsed = access.NewHash(access.HexSHA256("next")), 0, epoch.Add(time.Minute), epoch.Add(time.Hour)
	b.UserAgent, b.LastIP, b.Generation = "Safari", "192.0.2.9", 7
	check(t, "UpdateBrowser", s.UpdateBrowser(ctx, b))
	browserIs(t, s, "after a sign-in", b.TokenHash, &b)
	browserIs(t, s, "after a sign-in, by the one before,", was, nil)
	browserIs(t, s, "for a zero hash", access.Hash{}, nil)
}

// browserScoping: a browser is changed and removed by its own user's ref alone.
func (c *contract) browserScoping(t *testing.T) {
	s, ctx := c.store(t), t.Context()
	one, two := mustUser(t, s, "one"), mustUser(t, s, "two")
	a, b, other := mustBrowser(t, s, newBrowser(one.ID, epoch)), mustBrowser(t, s, newBrowser(one.ID, epoch)), mustBrowser(t, s, newBrowser(two.ID, epoch))
	for name, user := range map[string]int64{"another user's": two.ID, "nobody's": 0} {
		theirs := a
		theirs.UserID = user
		if err := s.UpdateBrowser(ctx, theirs); !errors.Is(err, account.ErrNotFound) {
			t.Errorf("rule 31: UpdateBrowser as %s = %v, want ErrNotFound", name, err)
		}
		if err := s.DeleteBrowser(ctx, access.BrowserRef{ID: a.ID, UserID: user}); !errors.Is(err, account.ErrNotFound) {
			t.Errorf("rule 31: DeleteBrowser as %s = %v, want ErrNotFound", name, err)
		}
		if _, found, err := s.BrowserByID(ctx, access.BrowserRef{ID: a.ID, UserID: user}); err != nil || found {
			t.Errorf("rule 31: BrowserByID as %s = %t, %v, want nothing", name, found, err)
		}
	}
	browserIs(t, s, "after refused changes", a.TokenHash, &a)
	if got, found, err := s.BrowserByID(ctx, access.BrowserRef{ID: a.ID, UserID: one.ID}); err != nil || !found || !got.TokenHash.Equal(a.TokenHash) {
		t.Errorf("rule 31: BrowserByID as its user = %+v, %t, %v", got, found, err)
	}
	ids := func(user int64) []string {
		t.Helper()
		list, err := s.BrowsersByUserID(ctx, user)
		check(t, "BrowsersByUserID", err)
		out := make([]string, 0, len(list))
		for i := range list {
			out = append(out, list[i].ID)
		}
		return slices.Sorted(slices.Values(out))
	}
	if got, want := ids(one.ID), slices.Sorted(slices.Values([]string{a.ID, b.ID})); !slices.Equal(got, want) {
		t.Errorf("rule 31: BrowsersByUserID = %v, want %v", got, want)
	}
	check(t, "DeleteBrowser", s.DeleteBrowser(ctx, access.BrowserRef{ID: a.ID, UserID: one.ID}))
	browserIs(t, s, "once deleted", a.TokenHash, nil)
	check(t, "DeleteUser", s.DeleteUser(ctx, one.ID))
	browserIs(t, s, "once its user is deleted", b.TokenHash, nil)
	browserIs(t, s, "another user's,", other.TokenHash, &other)
}

func (c *contract) browserUnique(t *testing.T) {
	s, ctx := c.store(t), t.Context()
	u := mustUser(t, s, "holder")
	a, b := mustBrowser(t, s, newBrowser(u.ID, epoch)), mustBrowser(t, s, newBrowser(u.ID, epoch))
	sameID, sameHash, taken := newBrowser(u.ID, epoch), newBrowser(u.ID, epoch), b
	sameID.ID, sameHash.TokenHash, taken.TokenHash = a.ID, a.TokenHash, a.TokenHash
	for name, err := range map[string]error{
		"CreateBrowser with an ID in use": s.CreateBrowser(ctx, sameID), "CreateBrowser with a hash in use": s.CreateBrowser(ctx, sameHash),
		"UpdateBrowser to a hash in use": s.UpdateBrowser(ctx, taken),
	} {
		if err == nil {
			t.Errorf("rule 31: %s was taken", name)
		}
	}
	browserIs(t, s, "after refused writes", a.TokenHash, &a)
	browserIs(t, s, "after refused writes", b.TokenHash, &b)
}

// browserEnded: EndedBrowsers finds what Known refuses, up to its limit.
func (c *contract) browserEnded(t *testing.T) {
	s, ctx := c.store(t), t.Context()
	u := mustUser(t, s, "holder")
	now := epoch.Add(access.BrowserLifetime)
	fresh, old, nearly, failed, last := newBrowser(u.ID, now), newBrowser(u.ID, epoch), newBrowser(u.ID, epoch.Add(time.Second)), newBrowser(u.ID, now), newBrowser(u.ID, now)
	failed.Failures, last.Failures = access.BrowserFailures, access.BrowserFailures-1
	for _, b := range []access.Browser{fresh, old, nearly, failed, last} {
		mustBrowser(t, s, b)
	}
	got, err := s.EndedBrowsers(ctx, now, 10)
	check(t, "EndedBrowsers", err)
	ids := make([]string, 0, len(got))
	for i := range got {
		ids = append(ids, got[i].ID)
	}
	if want := slices.Sorted(slices.Values([]string{old.ID, failed.ID})); !slices.Equal(slices.Sorted(slices.Values(ids)), want) {
		t.Errorf("rule 31: EndedBrowsers = %v, want %v", ids, want)
	}
	if one, err := s.EndedBrowsers(ctx, now, 1); err != nil || len(one) != 1 {
		t.Errorf("rule 31: EndedBrowsers with a limit of 1 = %d browsers, %v", len(one), err)
	}
}
