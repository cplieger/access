package accessdb_test

import (
	"fmt"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
)

// BenchmarkRequest is what each signed-in request reads, over 2,000 sessions.
func BenchmarkRequest(b *testing.B) {
	s := newStoreB(b)
	d := accesstest.Direct(s)
	u := &access.User{Username: "alice", Rights: []string{"read"}, Enabled: true}
	if err := d.CreateUser(b.Context(), u); err != nil {
		b.Fatal(err)
	}
	if err := s.Update(b.Context(), func(tx account.Tx) error {
		for i := range 2000 {
			if err := tx.CreateSession(b.Context(), &access.Session{TokenHash: access.NewHash(fmt.Sprint(i)), ID: fmt.Sprint(i), UserID: u.ID, CreatedAt: at, LastActivity: at}); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		b.Fatal(err)
	}
	a := account.AuthStore(s)
	b.Run("read", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if _, found, err := a.SessionByHash(b.Context(), access.NewHash("1234")); err != nil || !found {
				b.Fatal(found, err)
			}
			if _, found, err := a.UserByID(b.Context(), u.ID); err != nil || !found {
				b.Fatal(found, err)
			}
		}
	})
	b.Run("activity", func(b *testing.B) {
		b.ReportAllocs()
		now := at
		for b.Loop() {
			now = now.Add(time.Minute)
			if err := a.UpdateSessionActivity(b.Context(), access.NewHash("1234"), access.SessionActivity{At: now, IP: "192.0.2.1"}); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("sweep", func(b *testing.B) {
		for b.Loop() {
			if _, err := s.CleanupExpiredSessions(b.Context(), at, access.SessionTimeouts{Idle: time.Hour, TrustedIdle: time.Hour}, 100); err != nil {
				b.Fatal(err)
			}
		}
	})
}

// BenchmarkBrowser is what a password sign-in from a known browser reads and
// writes more, over 50 browsers for each of 1,000 people.
func BenchmarkBrowser(b *testing.B) {
	s := newStoreB(b)
	var last access.Browser
	if err := s.Update(b.Context(), func(tx account.Tx) error {
		for i := range 1000 {
			u := &access.User{Username: fmt.Sprintf("u%d", i), Rights: []string{"read"}, Enabled: true}
			if err := tx.CreateUser(b.Context(), u); err != nil {
				return err
			}
			for j := range 50 {
				id := fmt.Sprintf("%d-%d", i, j)
				last = access.Browser{ID: id, UserID: u.ID, TokenHash: access.NewHash(access.HexSHA256(id)), UserAgent: "Firefox", LastIP: "192.0.2.1", FirstUsed: at, LastUsed: at}
				if err := tx.CreateBrowser(b.Context(), last); err != nil {
					return err
				}
			}
		}
		return nil
	}); err != nil {
		b.Fatal(err)
	}
	b.Run("by_token", func(b *testing.B) {
		for b.Loop() {
			if err := s.View(b.Context(), func(tx account.Tx) error {
				_, found, err := tx.BrowserByHash(b.Context(), last.TokenHash)
				if err == nil && !found {
					err = account.ErrNotFound
				}
				return err
			}); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("count_a_try", func(b *testing.B) {
		for b.Loop() {
			last.Failures = (last.Failures + 1) % 10
			if err := s.Update(b.Context(), func(tx account.Tx) error { return tx.UpdateBrowser(b.Context(), last) }); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("sweep", func(b *testing.B) {
		for b.Loop() {
			if err := s.View(b.Context(), func(tx account.Tx) error {
				_, err := tx.EndedBrowsers(b.Context(), at, 100)
				return err
			}); err != nil {
				b.Fatal(err)
			}
		}
	})
}
