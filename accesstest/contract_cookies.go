package accesstest

import (
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
)

// sessionCookies: rule 29.
func (c *contract) sessionCookies(t *testing.T) {
	t.Run("found_by_either", c.cookieLookups)
	t.Run("found_by_id", c.sessionByID)
	t.Run("renewed_twice", c.cookieRenewedTwice)
	t.Run("hash_in_use", c.cookieHashInUse)
	t.Run("settled_once", c.cookieSettledOnce)
	t.Run("settle_refuses", c.cookieSettleRefuses)
}

// renewed stores a session of a new user whose cookie changed once and returns
// it with the hash before.
func renewed(t *testing.T, s DirectStore) (sess access.Session, before access.Hash) {
	t.Helper()
	first := newSession(mustUser(t, s, fresh("renewed")).ID, epoch)
	mustSession(t, s, first)
	return renew(t, s, first), first.TokenHash
}

// renew changes the cookie of the stored sess for its age.
func renew(t *testing.T, s DirectStore, sess *access.Session) access.Session {
	t.Helper()
	next := *sess
	next.TokenHash, next.PreviousHash, next.PreviousUntil = access.NewHash(fresh("cookie")), sess.TokenHash, time.Time{}
	next.RenewedAt, next.RenewedFrom = epoch.Add(time.Hour), sess.Proof()
	if err := s.RotateSession(t.Context(), account.Rotation{ID: sess.ID, UserID: sess.UserID, ExpectHash: sess.TokenHash, Next: next}); err != nil {
		t.Fatalf("RotateSession: %v", err)
	}
	return next
}

func (c *contract) cookieLookups(t *testing.T) {
	s, ctx := c.store(t), t.Context()
	sess, before := renewed(t, s)
	if err := s.UpdateSessionLabel(ctx, refOf(&sess), "desk"); err != nil {
		t.Fatalf("UpdateSessionLabel: %v", err)
	}
	for name, h := range hashesOf(&sess, before) {
		if got, found := sessionFound(t, s, h); !found || got.ID != sess.ID || got.Label != "desk" || !got.TokenHash.Equal(sess.TokenHash) {
			t.Errorf("rule 29: SessionByHash of its %s = %+v, %t; want the one current record", name, got, found)
		}
	}
	if err := s.DeleteSession(ctx, refOf(&sess)); err != nil {
		t.Fatalf("DeleteSession: %v", err)
	}
	for name, h := range hashesOf(&sess, before) {
		if _, found := sessionFound(t, s, h); found {
			t.Errorf("rule 29: a deleted session is found by its %s", name)
		}
	}
}

// hashesOf names the two hashes sess is found under.
func hashesOf(sess *access.Session, before access.Hash) map[string]access.Hash {
	return map[string]access.Hash{"TokenHash": sess.TokenHash, "PreviousHash": before}
}

func (c *contract) sessionByID(t *testing.T) {
	s := c.store(t)
	sess, _ := renewed(t, s)
	other := mustUser(t, s, fresh("other")).ID
	for name, tc := range map[string]struct {
		ref  access.SessionRef
		want bool
	}{
		"its own":      {refOf(&sess), true},
		"another user": {access.SessionRef{ID: sess.ID, UserID: other}, false},
		"no user":      {access.SessionRef{ID: sess.ID}, false},
		"no id":        {access.SessionRef{UserID: sess.UserID}, false},
		"zero":         {access.SessionRef{}, false},
	} {
		got, found, err := s.SessionByID(t.Context(), tc.ref)
		if err != nil || found != tc.want || found && !got.TokenHash.Equal(sess.TokenHash) {
			t.Errorf("rule 29: SessionByID of %s = %+v, %t, %v; want found %t", name, got, found, err, tc.want)
		}
	}
}

func (c *contract) cookieRenewedTwice(t *testing.T) {
	s := c.store(t)
	second, first := renewed(t, s)
	third := renew(t, s, &second)
	stepped := third
	stepped.TokenHash, stepped.PreviousHash = access.NewHash(fresh("cookie")), access.Hash{}
	hashes := []access.Hash{first, second.TokenHash, third.TokenHash, stepped.TokenHash}
	check := func(after string, want []bool) {
		for i, h := range hashes {
			if _, found := sessionFound(t, s, h); found != want[i] {
				t.Errorf("rule 29: after %s, cookie %d is found: %t, want %t", after, i+1, found, want[i])
			}
		}
	}
	check("a second renewal", []bool{false, true, true, false})
	if err := s.RotateSession(t.Context(), account.Rotation{ID: third.ID, UserID: third.UserID, Next: stepped}); err != nil {
		t.Fatalf("RotateSession: %v", err)
	}
	check("a rotation that keeps none", []bool{false, false, false, true})
}

func (c *contract) cookieHashInUse(t *testing.T) {
	s, ctx := c.store(t), t.Context()
	sess, before := renewed(t, s)
	next := newSession(sess.UserID, epoch)
	mustSession(t, s, next)
	for name, h := range hashesOf(&sess, before) {
		made := newSession(sess.UserID, epoch)
		made.TokenHash = h
		if err := s.CreateSession(ctx, made); err == nil {
			t.Errorf("rule 29: a session was created under another's %s", name)
		}
		moved := *next
		moved.TokenHash = h
		if err := s.RotateSession(ctx, account.Rotation{ID: next.ID, UserID: next.UserID, Next: moved}); err == nil {
			t.Errorf("rule 29: a session was rotated onto another's %s", name)
		}
	}
}

func (c *contract) cookieSettledOnce(t *testing.T) {
	s := c.store(t)
	sess, _ := renewed(t, s)
	until := epoch.Add(time.Hour + time.Minute)
	for _, at := range []time.Time{until, until.Add(time.Hour)} {
		if err := s.SettleSession(t.Context(), refOf(&sess), sess.TokenHash, at); err != nil {
			t.Fatalf("SettleSession: %v", err)
		}
		if got := readSession(t, s, sess.TokenHash); !got.PreviousUntil.Equal(until) {
			t.Errorf("rule 29: PreviousUntil after SettleSession(%v) = %v, want %v", at, got.PreviousUntil, until)
		}
	}
}

func (c *contract) cookieSettleRefuses(t *testing.T) {
	s := c.store(t)
	sess, before := renewed(t, s)
	other := mustUser(t, s, fresh("other")).ID
	plain := newSession(other, epoch)
	mustSession(t, s, plain)
	for name, tc := range map[string]struct {
		ref access.SessionRef
		h   access.Hash
	}{
		"the hash before":   {refOf(&sess), before},
		"a zero hash":       {refOf(&sess), access.Hash{}},
		"another user":      {access.SessionRef{ID: sess.ID, UserID: other}, sess.TokenHash},
		"a zero ref":        {access.SessionRef{}, sess.TokenHash},
		"no cookie before":  {refOf(plain), plain.TokenHash},
		"nobody's sessions": {access.SessionRef{ID: fresh("none"), UserID: other}, sess.TokenHash},
	} {
		if err := s.SettleSession(t.Context(), tc.ref, tc.h, epoch.Add(2*time.Hour)); err != nil {
			t.Errorf("rule 29: SettleSession with %s = %v, want nil", name, err)
		}
	}
	for _, h := range []access.Hash{sess.TokenHash, plain.TokenHash} {
		if got := readSession(t, s, h); !got.PreviousUntil.IsZero() {
			t.Errorf("rule 29: one of them set PreviousUntil to %v", got.PreviousUntil)
		}
	}
}
