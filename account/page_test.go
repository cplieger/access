package account_test

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
	"github.com/cplieger/go/sealed/v2"
	"pgregory.net/rapid"
)

// fataler is what walkPages needs of a *testing.T or a *rapid.T.
type fataler interface {
	Helper()
	Fatalf(format string, args ...any)
}

// walkPages follows NextCursor from list's first page under limit and
// answers every item's id in order. It holds each page to httpwire's
// docs/wire.md "Pages": at most limit items; 0 <= offset <= total and
// offset + items <= total, offset counting the items read before;
// prev_cursor absent exactly at offset 0, next_cursor absent exactly where
// the page ends at total; and prev_cursor answering the limit items
// before the page, or the first page when fewer precede it.
func walkPages[T any, K comparable](tb fataler, limit int, list func(account.PageRequest) (account.Page[T], error), id func(*T) K) []K {
	tb.Helper()
	size := limit
	if size == 0 {
		size = 50
	}
	ids := func(items []T) []K {
		out := make([]K, len(items))
		for i := range items {
			out[i] = id(&items[i])
		}
		return out
	}
	var all, first []K
	req := account.PageRequest{Limit: limit}
	for n := 0; ; n++ {
		page, err := list(req)
		if err != nil {
			tb.Fatalf("page %d = %v", n, err)
		}
		got, offset, total := ids(page.Items), int(page.Offset), int(page.Total)
		switch {
		case len(got) > size:
			tb.Fatalf("page %d holds %d items, over the limit %d", n, len(got), size)
		case offset != len(all) || offset+len(got) > total:
			tb.Fatalf("page %d: offset %d, %d items, total %d; want offset %d and offset + items <= total", n, offset, len(got), total, len(all))
		case (page.PrevCursor == "") != (offset == 0):
			tb.Fatalf("page %d at offset %d names prev_cursor %t", n, offset, page.PrevCursor != "")
		case (page.NextCursor == "") != (offset+len(got) == total):
			tb.Fatalf("page %d ends at %d of %d and names next_cursor %t", n, offset+len(got), total, page.NextCursor != "")
		case n > total/size+1:
			tb.Fatalf("still paging after %d pages", n)
		}
		if n == 0 {
			first = got
		}
		if page.PrevCursor != "" {
			prev, err := list(account.PageRequest{Cursor: page.PrevCursor, Limit: limit})
			want, wantOffset := first, 0
			if offset >= size {
				want, wantOffset = all[offset-size:offset], offset-size
			}
			if err != nil || !slices.Equal(ids(prev.Items), want) || int(prev.Offset) != wantOffset {
				tb.Fatalf("page %d's prev_cursor = %v at %d, %v; want %v at %d", n, ids(prev.Items), prev.Offset, err, want, wantOffset)
			}
		}
		all = append(all, got...)
		if page.NextCursor == "" {
			return all
		}
		req.Cursor = page.NextCursor
	}
}

// adminAndUsers is a fixture holding an admin and n more users, the admin's
// principal, and every user's ID ascending.
func adminAndUsers(t *testing.T, o options, n int) (*fixture, access.Principal, []int64) {
	t.Helper()
	f := newFixture(t, o)
	admin := mustUser(t, f.mem, "root", access.RoleAdmin)
	ids := []int64{admin.ID}
	for i := range n {
		ids = append(ids, mustUser(t, f.mem, fmt.Sprintf("user%03d", i), access.RoleUser).ID)
	}
	return f, f.sessionPrincipal(t, admin, time.Now()), ids
}

func userID(u *account.ListedUser) int64 { return u.User.ID }

// TestPagesFollowTheWireRules walks Users over random list sizes and page
// limits: the pages together are every user once, by ID, and each page
// keeps httpwire's docs/wire.md "Pages" rules.
func TestPagesFollowTheWireRules(t *testing.T) {
	rapid.Check(t, func(rt *rapid.T) {
		n := rapid.IntRange(0, 90).Draw(rt, "users")
		limit := rapid.IntRange(0, 25).Draw(rt, "limit")
		f, p, want := adminAndUsers(t, options{}, n)
		got := walkPages(rt, limit, func(req account.PageRequest) (account.Page[account.ListedUser], error) {
			return f.svc.Users(t.Context(), p, account.UserFilter{}, req)
		}, userID)
		if !slices.Equal(got, want) {
			rt.Fatalf("pages together = %v, want every user once by ID %v", got, want)
		}
	})
}

// TestEveryListPages pages each list call two items at a time through
// three items in its documented order.
func TestEveryListPages(t *testing.T) {
	t.Parallel()
	f := newFixture(t, keyOptions(options{}, nil))
	root := mustOwner(t, f.mem, "root")
	alice := mustUser(t, f.mem, "alice", access.RoleUser)
	mustUser(t, f.mem, "bob", access.RoleUser)
	rootP := f.sessionPrincipal(t, root, time.Now())
	now := time.Now()
	aliceP := f.sessionPrincipal(t, alice, now)
	var keys []int64
	for _, label := range []string{"a", "b", "c"} {
		keys = append(keys, f.mint(t, account.OutOfBand("test"), alice.ID, account.NewKey{Label: label}).key.ID)
	}
	storeSession(t, f.mem, alice, now.Add(-time.Hour), now)
	storeSession(t, f.mem, alice, now.Add(-30*time.Minute), now)
	var passkeys []int64
	for range 3 {
		passkeys = append(passkeys, addPasskey(t, f.mem, alice, "example.com").ID)
	}
	for i, ttl := range []time.Duration{3 * time.Hour, time.Hour, 2 * time.Hour} {
		if _, err := f.svc.CreateInvite(t.Context(), rootP, account.NewUser{Username: fmt.Sprintf("invitee%d", i), Role: access.RoleUser}, ttl); err != nil {
			t.Fatalf("CreateInvite: %v", err)
		}
	}
	ctx := t.Context()
	check := func(t *testing.T, got, want []string) {
		t.Helper()
		if !slices.Equal(got, want) {
			t.Errorf("pages together = %v, want %v", got, want)
		}
	}
	t.Run("users", func(t *testing.T) {
		got := walkPages(t, 2, func(req account.PageRequest) (account.Page[account.ListedUser], error) {
			return f.svc.Users(ctx, rootP, account.UserFilter{}, req)
		}, func(u *account.ListedUser) string { return u.User.Username })
		check(t, got, []string{"root", "alice", "bob"})
	})
	t.Run("sessions_oldest_first", func(t *testing.T) {
		got := walkPages(t, 2, func(req account.PageRequest) (account.Page[access.Session], error) {
			return f.svc.Sessions(ctx, aliceP, req)
		}, func(s *access.Session) time.Time { return s.CreatedAt })
		if len(got) != 3 || !slices.IsSortedFunc(got, time.Time.Compare) {
			t.Errorf("sessions created at %v, want three oldest first", got)
		}
	})
	t.Run("api_keys_by_id", func(t *testing.T) {
		got := walkPages(t, 2, func(req account.PageRequest) (account.Page[access.Key], error) {
			return f.svc.APIKeys(ctx, aliceP, req)
		}, func(k *access.Key) int64 { return k.ID })
		if !slices.Equal(got, keys) {
			t.Errorf("keys %v, want %v", got, keys)
		}
	})
	t.Run("all_api_keys_by_id", func(t *testing.T) {
		got := walkPages(t, 2, func(req account.PageRequest) (account.Page[account.ListedKey], error) {
			return f.svc.AllAPIKeys(ctx, account.As(rootP), req)
		}, func(k *account.ListedKey) int64 { return k.Key.ID })
		if !slices.Equal(got, keys) {
			t.Errorf("keys %v, want %v", got, keys)
		}
	})
	t.Run("passkeys_by_id", func(t *testing.T) {
		got := walkPages(t, 2, func(req account.PageRequest) (account.Page[account.Passkey], error) {
			return f.svc.Passkeys(ctx, aliceP, req)
		}, func(pk *account.Passkey) int64 { return pk.Credential.ID })
		if !slices.Equal(got, passkeys) {
			t.Errorf("passkeys %v, want %v", got, passkeys)
		}
	})
	t.Run("tokens_by_expiry", func(t *testing.T) {
		got := walkPages(t, 2, func(req account.PageRequest) (account.Page[account.ListedToken], error) {
			return f.svc.Tokens(ctx, rootP, req)
		}, func(tk *account.ListedToken) string { return tk.Token.Username })
		check(t, got, []string{"invitee1", "invitee2", "invitee0"})
	})
	t.Run("security_log_newest_first", func(t *testing.T) {
		got := walkPages(t, 2, func(req account.PageRequest) (account.Page[account.LogEntry], error) {
			page, err := f.svc.SecurityLog(ctx, rootP, account.LogFilter{}, req)
			return page.Page, err
		}, func(e *account.LogEntry) uint64 { return e.Event.Seq })
		if len(got) < 3 || !slices.IsSortedFunc(got, func(a, b uint64) int { return int(b) - int(a) }) {
			t.Errorf("seqs %v, want at least three, newest first", got)
		}
	})
}

// access.HashKey is valid only in the process that made it, and a cursor
// opens across a restart over the same key file (docs/configuration.md,
// List pages): invites tied on expiry and creation page in the order of
// their stored hash, which every process reads alike.
func TestTiedTokensPageByTheirStoredHash(t *testing.T) {
	t.Parallel()
	f := newFixture(t, keyOptions(options{}, nil))
	root := mustOwner(t, f.mem, "root")
	rootP := f.sessionPrincipal(t, root, time.Now())
	at := time.Now().Truncate(time.Second)
	byHash := map[string]string{}
	for i := range 8 {
		sum := sha256.Sum256(fmt.Appendf(nil, "tied%d", i))
		hash, name := hex.EncodeToString(sum[:]), fmt.Sprintf("tied%d", i)
		byHash[hash] = name
		tok := access.OneTimeToken{CreatedAt: at, ExpiresAt: at.Add(time.Hour), Hash: access.NewHash(hash), Purpose: access.PurposeInvite, Role: access.RoleUser, Username: name}
		if err := f.mem.CreateOneTimeToken(t.Context(), tok); err != nil {
			t.Fatalf("CreateOneTimeToken: %v", err)
		}
	}
	var want []string
	for _, hash := range slices.Sorted(maps.Keys(byHash)) {
		want = append(want, byHash[hash])
	}
	got := walkPages(t, 3, func(req account.PageRequest) (account.Page[account.ListedToken], error) {
		return f.svc.Tokens(t.Context(), rootP, req)
	}, func(tk *account.ListedToken) string { return tk.Token.Username })
	if !slices.Equal(got, want) {
		t.Errorf("tied invites paged as %v, want by stored hash %v", got, want)
	}
}

// secondPage is the cursor of the page after Users' first under limit 1.
func secondPage(t *testing.T, f *fixture, p access.Principal, uf account.UserFilter) string {
	t.Helper()
	page, err := f.svc.Users(t.Context(), p, uf, account.PageRequest{Limit: 1})
	if err != nil || page.NextCursor == "" {
		t.Fatalf("Users = %+v, %v; want a next cursor", page, err)
	}
	return page.NextCursor
}

// TestCursorRefused: a cursor opens only for the list, owner, filters,
// ordering and store generation it was answered for, and for 24 hours
// (httpwire docs/wire.md "Pages"); every other use answers
// ErrCursorInvalid, so the client reads the list again from its first
// page.
func TestCursorRefused(t *testing.T) {
	t.Parallel()
	refused := func(t *testing.T, err error) {
		t.Helper()
		if !errors.Is(err, account.ErrCursorInvalid) {
			t.Errorf("err = %v, want ErrCursorInvalid", err)
		}
	}
	t.Run("changed_filter", func(t *testing.T) {
		t.Parallel()
		f, p, _ := adminAndUsers(t, options{}, 3)
		cursor := secondPage(t, f, p, account.UserFilter{})
		_, err := f.svc.Users(t.Context(), p, account.UserFilter{AttributedToKey: 1}, account.PageRequest{Cursor: cursor, Limit: 1})
		refused(t, err)
	})
	t.Run("another_user_of_the_same_role", func(t *testing.T) {
		t.Parallel()
		f, p, _ := adminAndUsers(t, options{}, 3)
		other := f.sessionPrincipal(t, mustUser(t, f.mem, "second", access.RoleAdmin), time.Now())
		_, err := f.svc.Users(t.Context(), other, account.UserFilter{}, account.PageRequest{Cursor: secondPage(t, f, p, account.UserFilter{}), Limit: 1})
		refused(t, err)
	})
	t.Run("another_session_of_the_owner", func(t *testing.T) {
		t.Parallel()
		f, p, _ := adminAndUsers(t, options{}, 3)
		again := f.sessionPrincipal(t, p.User, time.Now())
		if _, err := f.svc.Users(t.Context(), again, account.UserFilter{}, account.PageRequest{Cursor: secondPage(t, f, p, account.UserFilter{}), Limit: 1}); err != nil {
			t.Errorf("the owner's other session = %v, want the page", err)
		}
	})
	t.Run("another_list", func(t *testing.T) {
		t.Parallel()
		f, p, _ := adminAndUsers(t, keyOptions(options{}, nil), 3)
		_, err := f.svc.Tokens(t.Context(), p, account.PageRequest{Cursor: secondPage(t, f, p, account.UserFilter{}), Limit: 1})
		refused(t, err)
	})
	t.Run("another_ordering", func(t *testing.T) {
		t.Parallel()
		f, p, _ := adminAndUsers(t, options{}, 0)
		appendEvents(t, f.mem, account.Event{Kind: account.EventUserCreated}, account.Event{Kind: account.EventUserCreated}, account.Event{Kind: account.EventUserCreated})
		first, err := f.svc.SecurityLog(t.Context(), p, account.LogFilter{}, account.PageRequest{Limit: 1})
		if err != nil || first.NextCursor == "" {
			t.Fatalf("SecurityLog = %v; want a next cursor", err)
		}
		_, err = f.svc.SecurityLog(t.Context(), p, account.LogFilter{OldestFirst: true}, account.PageRequest{Cursor: first.NextCursor, Limit: 1})
		refused(t, err)
	})
	t.Run("restore", func(t *testing.T) {
		t.Parallel()
		f, p, _ := adminAndUsers(t, options{}, 3)
		cursor := secondPage(t, f, p, account.UserFilter{})
		backup := accesstest.NewMemStore()
		backup.Restore(f.mem)
		f.mem.Restore(backup)
		_, err := f.svc.Users(t.Context(), p, account.UserFilter{}, account.PageRequest{Cursor: cursor, Limit: 1})
		refused(t, err)
	})
	t.Run("tampered", func(t *testing.T) {
		t.Parallel()
		f, p, _ := adminAndUsers(t, options{}, 3)
		cursor := []byte(secondPage(t, f, p, account.UserFilter{}))
		cursor[len(cursor)/2] ^= 1
		_, err := f.svc.Users(t.Context(), p, account.UserFilter{}, account.PageRequest{Cursor: string(cursor), Limit: 1})
		refused(t, err)
	})
	t.Run("expired", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f, p, _ := adminAndUsers(t, options{}, 3)
			cursor := secondPage(t, f, p, account.UserFilter{})
			time.Sleep(24*time.Hour - time.Second)
			if _, err := f.svc.Users(t.Context(), p, account.UserFilter{}, account.PageRequest{Cursor: cursor, Limit: 1}); err != nil {
				t.Errorf("a cursor one second short of 24 hours = %v, want the page", err)
			}
			time.Sleep(time.Second)
			_, err := f.svc.Users(t.Context(), p, account.UserFilter{}, account.PageRequest{Cursor: cursor, Limit: 1})
			refused(t, err)
		})
	})
	t.Run("longer_than_any_cursor", func(t *testing.T) {
		t.Parallel()
		fs := newFaultStore()
		f, p, _ := adminAndUsers(t, options{store: fs}, 3)
		if n := sealed.ExpiringLen(1 + 1024); n != 1416 {
			t.Fatalf("ExpiringLen(1 + 1,024) = %d, want the 1,416 bytes httpwire names", n)
		}
		for _, n := range []int{1416, 1417} {
			fs.resetRecord()
			_, err := f.svc.Users(t.Context(), p, account.UserFilter{}, account.PageRequest{Cursor: strings.Repeat("A", n)})
			refused(t, err)
			read := slices.ContainsFunc(fs.recorded(), func(c storeCall) bool { return c.name == "Update" })
			if read != (n == 1416) {
				t.Errorf("a %d-byte cursor read the store %t, want %t: only one longer than any cursor is refused unread", n, read, n == 1416)
			}
		}
	})
}

// TestKindsAreASet: the security log's kinds filter is a set, so a cursor
// opens with its kinds reordered or repeated, and not for another set.
func TestKindsAreASet(t *testing.T) {
	t.Parallel()
	f := newFixture(t, options{})
	admin := mustUser(t, f.mem, "root", access.RoleAdmin)
	p := f.sessionPrincipal(t, admin, time.Now())
	appendEvents(t, f.mem,
		account.Event{Kind: account.EventUserCreated}, account.Event{Kind: account.EventKeyMinted},
		account.Event{Kind: account.EventUserCreated}, account.Event{Kind: account.EventSignedIn},
	)
	kinds := []account.EventKind{account.EventUserCreated, account.EventKeyMinted}
	first, err := f.svc.SecurityLog(t.Context(), p, account.LogFilter{Kinds: kinds}, account.PageRequest{Limit: 1})
	if err != nil || first.NextCursor == "" {
		t.Fatalf("SecurityLog = %v, %v; want a next cursor", first.Page, err)
	}
	next := account.PageRequest{Cursor: first.NextCursor, Limit: 1}
	for name, set := range map[string][]account.EventKind{
		"reordered": {account.EventKeyMinted, account.EventUserCreated},
		"repeated":  {account.EventUserCreated, account.EventKeyMinted, account.EventUserCreated},
	} {
		page, err := f.svc.SecurityLog(t.Context(), p, account.LogFilter{Kinds: set}, next)
		if err != nil || page.Offset != 1 || page.Total != 3 {
			t.Errorf("%s: SecurityLog = offset %d of %d, %v; want the second of three", name, page.Offset, page.Total, err)
		}
	}
	if _, err := f.svc.SecurityLog(t.Context(), p, account.LogFilter{Kinds: kinds[:1]}, next); !errors.Is(err, account.ErrCursorInvalid) {
		t.Errorf("another set = %v, want ErrCursorInvalid", err)
	}
}

// TestLimitBounds: a zero limit is 50 items, 200 is the largest, and a
// limit outside 0 to 200 is ErrPageLimit, as httpwire's Limit bounds it.
func TestLimitBounds(t *testing.T) {
	t.Parallel()
	f, p, _ := adminAndUsers(t, options{}, 210)
	for _, tc := range []struct {
		want  error
		name  string
		limit int
		items int
	}{
		{name: "zero_is_fifty", limit: 0, items: 50},
		{name: "one", limit: 1, items: 1},
		{name: "largest", limit: 200, items: 200},
		{name: "above_largest", limit: 201, want: account.ErrPageLimit},
		{name: "negative", limit: -1, want: account.ErrPageLimit},
	} {
		t.Run(tc.name, func(t *testing.T) {
			page, err := f.svc.Users(t.Context(), p, account.UserFilter{}, account.PageRequest{Limit: tc.limit})
			if !errors.Is(err, tc.want) || (tc.want == nil && (err != nil || len(page.Items) != tc.items)) {
				t.Errorf("Users(Limit %d) = %d items, %v; want %d, %v", tc.limit, len(page.Items), err, tc.items, tc.want)
			}
		})
	}
}
