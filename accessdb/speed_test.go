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
