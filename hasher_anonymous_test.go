package access

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"
)

// reserveAnonymousN takes n anonymous permits from h, failing the test if
// one is refused.
func reserveAnonymousN(t *testing.T, h *Hasher, n int) []*HashPermit {
	t.Helper()
	permits := make([]*HashPermit, 0, n)
	for i := range n {
		p, err := h.ReserveAnonymous(t.Context())
		if err != nil {
			releaseAll(permits)
			t.Fatalf("anonymous permit %d of %d: %v", i+1, n, err)
		}
		permits = append(permits, p)
	}
	return permits
}

// TestReserveAnonymous pins the hash budget's two classes: work no proof
// backs never waits and always leaves one verification's share to the rest
// (OWASP Authentication Cheat Sheet, "Login Throttling": a flood must not
// lock real users out), so an anonymous flood cannot hold the derivations a
// proven caller needs.
func TestReserveAnonymous(t *testing.T) {
	t.Parallel()
	t.Run("anonymous permits leave one share free", func(t *testing.T) {
		t.Parallel()
		h := mustHasher(t, HasherConfig{Wait: busyWait})
		anon := reserveAnonymousN(t, h, 3)
		defer releaseAll(anon)
		if _, err := h.ReserveAnonymous(t.Context()); !errors.Is(err, ErrHashBusy) {
			t.Errorf("fourth anonymous permit on four shares: err = %v, want ErrHashBusy", err)
		}
		releaseAll(reserveN(t, h, 1))
	})
	t.Run("an anonymous permit never waits", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			h := mustHasher(t, HasherConfig{Wait: time.Hour})
			held := reserveN(t, h, 4)
			defer releaseAll(held)
			start := time.Now()
			_, err := h.ReserveAnonymous(t.Context())
			if !errors.Is(err, ErrHashBusy) {
				t.Errorf("anonymous permit on a full budget: err = %v, want ErrHashBusy", err)
			}
			if waited := time.Since(start); waited != 0 {
				t.Errorf("the anonymous refusal waited %v, want none", waited)
			}
		})
	})
	t.Run("an anonymous permit never passes a waiting Reserve", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			small := DefaultArgon2Params()
			large := small
			large.Memory *= 2
			budget := mustBudget(t, 4*HashCost(small))
			hs := mustHasher(t, HasherConfig{Params: small, Budget: budget, Wait: time.Hour})
			hl := mustHasher(t, HasherConfig{Params: large, Budget: budget, Wait: time.Hour})
			held := reserveN(t, hs, 3)
			waiting := make(chan *HashPermit, 1)
			go func() {
				p, err := hl.Reserve(t.Context())
				if err != nil {
					t.Errorf("the waiting Reserve: %v", err)
				}
				waiting <- p
			}()
			synctest.Wait()
			if _, err := hs.ReserveAnonymous(t.Context()); !errors.Is(err, ErrHashBusy) {
				t.Errorf("anonymous permit behind a waiting Reserve: err = %v, want ErrHashBusy", err)
			}
			releaseAll(held)
			releaseAll([]*HashPermit{<-waiting})
		})
	})
	t.Run("verify, hash and release return the anonymous share", func(t *testing.T) {
		t.Parallel()
		h := mustHasher(t, HasherConfig{Wait: busyWait})
		stored, err := h.Hash(t.Context(), "correct horse")
		if err != nil {
			t.Fatalf("Hash: %v", err)
		}
		anon := reserveAnonymousN(t, h, 3)
		if ok, _, err := anon[0].Verify("correct horse", stored); !ok || err != nil {
			t.Errorf("Verify under an anonymous permit = (%v, %v), want (true, nil)", ok, err)
		}
		hash, err := anon[1].Hash("battery staple")
		if err != nil {
			t.Fatalf("Hash under an anonymous permit: %v", err)
		}
		if ok, _, err := h.Verify(t.Context(), "battery staple", hash); !ok || err != nil {
			t.Errorf("Verify of the permit's hash = (%v, %v), want (true, nil)", ok, err)
		}
		anon[2].Release()
		releaseAll(reserveAnonymousN(t, h, 3))
	})
	t.Run("hashers sharing a budget share its anonymous room", func(t *testing.T) {
		t.Parallel()
		budget := mustBudget(t, 4*defaultCost)
		h1 := mustHasher(t, HasherConfig{Budget: budget, Wait: busyWait})
		h2 := mustHasher(t, HasherConfig{Budget: budget, Wait: busyWait})
		anon := append(reserveAnonymousN(t, h1, 2), reserveAnonymousN(t, h2, 1)...)
		defer releaseAll(anon)
		for name, h := range map[string]*Hasher{"first": h1, "second": h2} {
			if _, err := h.ReserveAnonymous(t.Context()); !errors.Is(err, ErrHashBusy) {
				t.Errorf("fourth anonymous permit through the %s hasher: err = %v, want ErrHashBusy", name, err)
			}
		}
	})
	t.Run("a used permit hashes nothing", func(t *testing.T) {
		t.Parallel()
		h := mustHasher(t, HasherConfig{Wait: busyWait})
		p := reserveAnonymousN(t, h, 1)[0]
		p.Release()
		if hash, err := p.Hash("correct horse"); err == nil || !hash.IsZero() {
			t.Errorf("Hash on a released permit = (%v, %v), want the zero Hash and an error", hash.IsZero(), err)
		}
		releaseAll(reserveAnonymousN(t, h, 3))
	})
	t.Run("an ended context is busy", func(t *testing.T) {
		t.Parallel()
		h := mustHasher(t, HasherConfig{Wait: busyWait})
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if _, err := h.ReserveAnonymous(ctx); !errors.Is(err, ErrHashBusy) {
			t.Errorf("anonymous permit on an ended context: err = %v, want ErrHashBusy", err)
		}
		releaseAll(reserveAnonymousN(t, h, 3))
	})
}
