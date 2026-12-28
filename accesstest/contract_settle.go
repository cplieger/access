package accesstest

import (
	"testing"
	"time"

	"github.com/cplieger/access"
)

// settle: rule 29.
func (c *contract) settle(t *testing.T) {
	t.Run("once", c.settleOnce)
	t.Run("nothing_to_settle", c.settleNothing)
	t.Run("concurrent", c.settleConcurrent)
}

// renewedSession stores a session of a new user whose cookie changed once.
func renewedSession(t *testing.T, s DirectStore) *access.Session {
	t.Helper()
	sess := newSession(mustUser(t, s, fresh("renewed")).ID, epoch)
	sess.RenewedAt, sess.Renewal = epoch.Add(time.Hour), access.NewHash(fresh("renewal"))
	mustSession(t, s, sess)
	return sess
}

func (c *contract) settleOnce(t *testing.T) {
	s := c.store(t)
	sess := renewedSession(t, s)
	until := epoch.Add(time.Hour + time.Minute)
	for _, at := range []time.Time{{}, until, until.Add(time.Hour)} {
		if err := s.SettleSession(t.Context(), sess.TokenHash, sess.Renewal, at); err != nil {
			t.Fatalf("SettleSession: %v", err)
		}
		want := until
		if at.IsZero() {
			want = time.Time{}
		}
		if got := readSession(t, s, sess.TokenHash); !got.PreviousUntil.Equal(want) {
			t.Errorf("rule 29: PreviousUntil after SettleSession(%v) = %v, want %v", at, got.PreviousUntil, want)
		}
	}
}

func (c *contract) settleNothing(t *testing.T) {
	s := c.store(t)
	sess := renewedSession(t, s)
	plain := newSession(sess.UserID, epoch)
	mustSession(t, s, plain)
	for name, tc := range map[string]struct{ hash, renewal access.Hash }{
		"another renewal":         {sess.TokenHash, access.NewHash(fresh("renewal"))},
		"no renewal":              {sess.TokenHash, access.Hash{}},
		"a cookie never changed":  {plain.TokenHash, access.Hash{}},
		"a hash no session has":   {access.NewHash(fresh("none")), sess.Renewal},
		"a zero hash":             {access.Hash{}, sess.Renewal},
		"another session's token": {plain.TokenHash, sess.Renewal},
	} {
		if err := s.SettleSession(t.Context(), tc.hash, tc.renewal, epoch.Add(2*time.Hour)); err != nil {
			t.Errorf("rule 29: SettleSession with %s = %v, want nil", name, err)
		}
		for _, h := range []access.Hash{sess.TokenHash, plain.TokenHash} {
			if got := readSession(t, s, h); !got.PreviousUntil.IsZero() {
				t.Fatalf("rule 29: SettleSession with %s set PreviousUntil to %v", name, got.PreviousUntil)
			}
		}
	}
}

func (c *contract) settleConcurrent(t *testing.T) {
	s := c.store(t)
	for round := range rounds {
		sess := renewedSession(t, s)
		at := []time.Time{epoch.Add(2 * time.Hour), epoch.Add(3 * time.Hour)}
		settle := func(i int) func() {
			return func() {
				if err := s.SettleSession(t.Context(), sess.TokenHash, sess.Renewal, at[i]); err != nil {
					t.Errorf("round %d: SettleSession: %v", round, err)
				}
			}
		}
		race(settle(0), settle(1))
		first := readSession(t, s, sess.TokenHash).PreviousUntil
		if !first.Equal(at[0]) && !first.Equal(at[1]) {
			t.Fatalf("rule 29: round %d: PreviousUntil = %v, want one of the two", round, first)
		}
		settle(0)()
		settle(1)()
		if again := readSession(t, s, sess.TokenHash).PreviousUntil; !again.Equal(first) {
			t.Fatalf("rule 29: round %d: PreviousUntil moved from %v to %v", round, first, again)
		}
	}
}
