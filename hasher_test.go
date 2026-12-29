package access

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"
)

type deriveCounter struct {
	calls     []Argon2Params
	mu        sync.Mutex
	inflight  int
	inflightK int64
	peak      int
	peakK     int64
}

func (c *deriveCounter) install(h *Hasher) {
	next := h.derive
	h.derive = func(pw, salt []byte, iterations, memory uint32, threads uint8, keyLen uint32) []byte {
		kib := HashCost(Argon2Params{Memory: memory, Parallelism: threads}) / 1024
		c.mu.Lock()
		c.calls = append(c.calls, Argon2Params{
			Memory: memory, Iterations: iterations, Parallelism: threads,
			SaltLength: uint32(len(salt)), KeyLength: keyLen,
		})
		c.inflight++
		c.inflightK += kib
		c.peak = max(c.peak, c.inflight)
		c.peakK = max(c.peakK, c.inflightK)
		c.mu.Unlock()
		defer func() {
			c.mu.Lock()
			c.inflight--
			c.inflightK -= kib
			c.mu.Unlock()
		}()
		return next(pw, salt, iterations, memory, threads, keyLen)
	}
}

func (c *deriveCounter) snapshot() (calls []Argon2Params, peak int, peakKiB int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]Argon2Params(nil), c.calls...), c.peak, c.peakK
}

func mustHasher(t testing.TB, cfg HasherConfig) *Hasher {
	t.Helper()
	h, err := NewHasher(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func mustBudget(t testing.TB, bytes int64) *HashBudget {
	t.Helper()
	b, err := NewHashBudget(bytes)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func mustHash(t testing.TB, h *Hasher, password string) Hash {
	t.Helper()
	hash, err := h.Hash(t.Context(), password)
	if err != nil {
		t.Fatal(err)
	}
	return hash
}

func reserveN(t *testing.T, h *Hasher, n int) []*HashPermit {
	t.Helper()
	permits := make([]*HashPermit, 0, n)
	for i := range n {
		p, err := h.Reserve(t.Context())
		if err != nil {
			t.Fatalf("Reserve %d of %d: %v", i+1, n, err)
		}
		permits = append(permits, p)
	}
	return permits
}

func releaseAll(permits []*HashPermit) {
	for _, p := range permits {
		p.Release()
	}
}

var defaultCost = HashCost(DefaultArgon2Params())

// busyWait is the Wait of a hasher a test both fills and refuses. A shorter
// one can run out before Acquire is called under -race on a loaded host,
// and Acquire refuses a done context even with capacity free:
// https://github.com/golang/sync/blob/v0.24.0/semaphore/semaphore.go#L48-L56
const busyWait = 250 * time.Millisecond

func TestHashCost(t *testing.T) {
	t.Parallel()
	if got, want := defaultCost, int64(19456*1024); got != want {
		t.Errorf("HashCost(default) = %d, want %d", got, want)
	}
	if got, want := HashCost(Argon2Params{Memory: 8, Parallelism: 4}), int64(32*1024); got != want {
		t.Errorf("HashCost(m=8, p=4) = %d, want %d (8 KiB per lane)", got, want)
	}
}

func TestHasherRoundTrip(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		params Argon2Params
	}{
		{"default params", DefaultArgon2Params()},
		{"lowest memory", Argon2Params{Memory: 7168, Iterations: 6, Parallelism: 1, SaltLength: 16, KeyLength: 32}},
		{"two lanes and long salt and key", Argon2Params{Memory: 19456, Iterations: 2, Parallelism: 2, SaltLength: 64, KeyLength: 64}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := mustHasher(t, HasherConfig{Params: tc.params})
			hash := mustHash(t, h, "correct horse battery staple")
			ok, needsRehash, err := h.Verify(t.Context(), "correct horse battery staple", hash)
			if err != nil || !ok || needsRehash {
				t.Errorf("Verify(right password) = (%v, %v, %v), want (true, false, nil)", ok, needsRehash, err)
			}
			ok, _, err = h.Verify(t.Context(), "correct horse battery stapler", hash)
			if err != nil || ok {
				t.Errorf("Verify(wrong password) = (%v, _, %v), want (false, _, nil)", ok, err)
			}
		})
	}
}

func TestHasherNFC(t *testing.T) {
	t.Parallel()
	const (
		decomposed  = "caf\u0065\u0301 au lait"
		precomposed = "caf\u00e9 au lait"
	)
	h := mustHasher(t, HasherConfig{})
	for _, tc := range []struct{ name, hashed, verified string }{
		{"decomposed at Hash, precomposed at Verify", decomposed, precomposed},
		{"precomposed at Hash, decomposed at Verify", precomposed, decomposed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ok, _, err := h.Verify(t.Context(), tc.verified, mustHash(t, h, tc.hashed))
			if err != nil || !ok {
				t.Errorf("Verify = (%v, %v), want (true, nil)", ok, err)
			}
		})
	}
}

func TestHasherNeedsRehash(t *testing.T) {
	t.Parallel()
	base := DefaultArgon2Params()
	h := mustHasher(t, HasherConfig{})
	hash := mustHash(t, h, "pw")
	if h.NeedsRehash(hash) {
		t.Error("NeedsRehash(own hash) = true, want false")
	}
	for _, tc := range []struct {
		name   string
		change func(*Argon2Params)
	}{
		{"memory", func(p *Argon2Params) { p.Memory = 38912 }},
		{"iterations", func(p *Argon2Params) { p.Iterations = 3 }},
		{"parallelism", func(p *Argon2Params) { p.Parallelism = 2 }},
		{"salt length", func(p *Argon2Params) { p.SaltLength = 32 }},
		{"key length", func(p *Argon2Params) { p.KeyLength = 64 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			params := base
			tc.change(&params)
			other := mustHasher(t, HasherConfig{Params: params, Previous: []Argon2Params{base}})
			if !other.NeedsRehash(hash) {
				t.Errorf("NeedsRehash under a different %s = false, want true", tc.name)
			}
			ok, needsRehash, err := other.Verify(t.Context(), "pw", hash)
			if err != nil || !ok || !needsRehash {
				t.Errorf("Verify under a different %s = (%v, %v, %v), want (true, true, nil)", tc.name, ok, needsRehash, err)
			}
		})
	}
	t.Run("unparseable", func(t *testing.T) {
		t.Parallel()
		for _, s := range []string{"", "not-a-hash", "$argon2id$v=19$m=1024,t=1,p=1$c2FsdHNhbHRzYWx0c2FsdA$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGFzaGhhc2g"} {
			if !h.NeedsRehash(NewHash(s)) {
				t.Errorf("NeedsRehash(%q) = false, want true", s)
			}
		}
	})
}

func TestNewHasher(t *testing.T) {
	t.Parallel()
	t.Run("default budget holds four derivations", func(t *testing.T) {
		t.Parallel()
		h := mustHasher(t, HasherConfig{Wait: busyWait})
		permits := reserveN(t, h, 4)
		defer releaseAll(permits)
		if _, err := h.Reserve(t.Context()); !errors.Is(err, ErrHashBusy) {
			t.Errorf("fifth Reserve on the default budget: err = %v, want ErrHashBusy", err)
		}
	})
	t.Run("budget one byte below the cost", func(t *testing.T) {
		t.Parallel()
		_, err := NewHasher(HasherConfig{Budget: mustBudget(t, defaultCost-1)})
		if !errors.Is(err, ErrHashBudgetTooSmall) {
			t.Errorf("err = %v, want ErrHashBudgetTooSmall", err)
		}
	})
	t.Run("budget of one verification is too small", func(t *testing.T) {
		t.Parallel()
		for _, bytes := range []int64{defaultCost, 2*defaultCost - 1} {
			if _, err := NewHasher(HasherConfig{Budget: mustBudget(t, bytes)}); !errors.Is(err, ErrHashBudgetTooSmall) {
				t.Errorf("budget of %d bytes: err = %v, want ErrHashBudgetTooSmall", bytes, err)
			}
		}
	})
	t.Run("a larger hasher refuses a shared budget it would leave without room", func(t *testing.T) {
		t.Parallel()
		budget := mustBudget(t, 4*defaultCost)
		h := mustHasher(t, HasherConfig{Budget: budget, Wait: busyWait})
		large := DefaultArgon2Params()
		large.Memory *= 3
		if _, err := NewHasher(HasherConfig{Params: large, Budget: budget}); !errors.Is(err, ErrHashBudgetTooSmall) {
			t.Errorf("a hasher of three shares on a four-share budget: err = %v, want ErrHashBudgetTooSmall", err)
		}
		releaseAll(reserveAnonymousN(t, h, 3))
	})
	t.Run("budget of exactly two verifications runs one anonymous and one other", func(t *testing.T) {
		t.Parallel()
		h := mustHasher(t, HasherConfig{Budget: mustBudget(t, 2*defaultCost), Wait: busyWait})
		anon := reserveAnonymousN(t, h, 1)
		if _, err := h.ReserveAnonymous(t.Context()); !errors.Is(err, ErrHashBusy) {
			t.Errorf("second anonymous permit: err = %v, want ErrHashBusy", err)
		}
		permits := reserveN(t, h, 1)
		if _, err := h.Reserve(t.Context()); !errors.Is(err, ErrHashBusy) {
			t.Errorf("third permit: err = %v, want ErrHashBusy", err)
		}
		releaseAll(permits)
		releaseAll(anon)
		releaseAll(reserveN(t, h, 2))
		hash, err := h.Hash(t.Context(), "correct horse")
		if err != nil {
			t.Fatalf("Hash: %v", err)
		}
		if ok, needsRehash, err := h.Verify(t.Context(), "correct horse", hash); !ok || needsRehash || err != nil {
			t.Errorf("Verify of its own hash = (%v, %v, %v), want (true, false, nil)", ok, needsRehash, err)
		}
	})
	t.Run("76 MiB budget admits the default hasher four at a time", func(t *testing.T) {
		t.Parallel()
		h := mustHasher(t, HasherConfig{Budget: mustBudget(t, 76<<20), Wait: busyWait})
		permits := reserveN(t, h, 4)
		defer releaseAll(permits)
		if _, err := h.Reserve(t.Context()); !errors.Is(err, ErrHashBusy) {
			t.Errorf("fifth Reserve: err = %v, want ErrHashBusy", err)
		}
	})
	t.Run("m=65536 p=4 fits a 256 MiB budget", func(t *testing.T) {
		t.Parallel()
		params := Argon2Params{Memory: 65536, Iterations: 1, Parallelism: 4, SaltLength: 16, KeyLength: 32}
		h := mustHasher(t, HasherConfig{Params: params, Budget: mustBudget(t, 256<<20), Wait: busyWait})
		permits := reserveN(t, h, 4)
		defer releaseAll(permits)
		if _, err := h.Reserve(t.Context()); !errors.Is(err, ErrHashBusy) {
			t.Errorf("fifth Reserve: err = %v, want ErrHashBusy", err)
		}
	})
	t.Run("zero and negative budgets", func(t *testing.T) {
		t.Parallel()
		for _, n := range []int64{0, -1} {
			if b, err := NewHashBudget(n); err == nil || b != nil {
				t.Errorf("NewHashBudget(%d) = (%v, %v), want (nil, error)", n, b, err)
			}
		}
	})
	t.Run("negative wait", func(t *testing.T) {
		t.Parallel()
		if _, err := NewHasher(HasherConfig{Wait: -time.Nanosecond}); err == nil {
			t.Error("NewHasher(Wait: -1ns) succeeded, want an error")
		}
	})
	t.Run("invalid params", func(t *testing.T) {
		t.Parallel()
		if _, err := NewHasher(HasherConfig{Params: Argon2Params{Memory: 1024, Iterations: 38, Parallelism: 1, SaltLength: 16, KeyLength: 32}}); err == nil {
			t.Error("NewHasher(m=1024) succeeded, want an error")
		}
	})
	t.Run("previous sets", func(t *testing.T) {
		t.Parallel()
		older := Argon2Params{Memory: 12288, Iterations: 3, Parallelism: 1, SaltLength: 16, KeyLength: 32}
		oldest := Argon2Params{Memory: 9216, Iterations: 4, Parallelism: 1, SaltLength: 16, KeyLength: 32}
		for _, tc := range []struct {
			name     string
			previous []Argon2Params
		}{
			{"an invalid set", []Argon2Params{{Memory: 1024, Iterations: 1, Parallelism: 1, SaltLength: 16, KeyLength: 32}}},
			{"the current set", []Argon2Params{DefaultArgon2Params()}},
			{"a repeated set", []Argon2Params{older, older}},
			{"three sets", []Argon2Params{older, oldest, {Memory: 7168, Iterations: 5, Parallelism: 1, SaltLength: 16, KeyLength: 32}}},
		} {
			if _, err := NewHasher(HasherConfig{Previous: tc.previous}); err == nil {
				t.Errorf("NewHasher(Previous: %s) succeeded, want an error", tc.name)
			}
		}
		if _, err := NewHasher(HasherConfig{Previous: []Argon2Params{older, oldest}}); err != nil {
			t.Errorf("NewHasher(two valid previous sets) = %v, want a hasher", err)
		}
	})
	t.Run("budget one byte below a costlier previous set", func(t *testing.T) {
		t.Parallel()
		costly := DefaultArgon2Params()
		costly.Memory *= 2
		_, err := NewHasher(HasherConfig{Previous: []Argon2Params{costly}, Budget: mustBudget(t, HashCost(costly)-1)})
		if !errors.Is(err, ErrHashBudgetTooSmall) {
			t.Errorf("err = %v, want ErrHashBudgetTooSmall", err)
		}
	})
	t.Run("a verification holds the largest share, a hash the current one", func(t *testing.T) {
		t.Parallel()
		costly := DefaultArgon2Params()
		costly.Memory *= 2
		h := mustHasher(t, HasherConfig{Previous: []Argon2Params{costly}, Budget: mustBudget(t, 2*HashCost(costly)+defaultCost), Wait: busyWait})
		permits := reserveN(t, h, 2)
		defer releaseAll(permits)
		if _, err := h.Reserve(t.Context()); !errors.Is(err, ErrHashBusy) {
			t.Errorf("third Reserve: err = %v, want ErrHashBusy", err)
		}
		if _, err := h.Hash(t.Context(), "pw"); err != nil {
			t.Errorf("Hash beside a held verification = %v, want the current set's share free", err)
		}
	})
	t.Run("default budget holds four of the largest share", func(t *testing.T) {
		t.Parallel()
		costly := DefaultArgon2Params()
		costly.Memory *= 2
		h := mustHasher(t, HasherConfig{Previous: []Argon2Params{costly}, Wait: busyWait})
		permits := reserveN(t, h, 4)
		defer releaseAll(permits)
		if _, err := h.Reserve(t.Context()); !errors.Is(err, ErrHashBusy) {
			t.Errorf("fifth Reserve on the default budget: err = %v, want ErrHashBusy", err)
		}
	})
}

func TestHasherCancelledContext(t *testing.T) {
	t.Parallel()
	h := mustHasher(t, HasherConfig{})
	var c deriveCounter
	c.install(h)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := h.Hash(ctx, "pw"); !errors.Is(err, ErrHashBusy) || !errors.Is(err, context.Canceled) {
		t.Errorf("Hash(cancelled) err = %v, want ErrHashBusy wrapping context.Canceled", err)
	}
	if _, _, err := h.Verify(ctx, "pw", Hash{}); !errors.Is(err, ErrHashBusy) || !errors.Is(err, context.Canceled) {
		t.Errorf("Verify(cancelled) err = %v, want ErrHashBusy wrapping context.Canceled", err)
	}
	if calls, _, _ := c.snapshot(); len(calls) != 0 {
		t.Errorf("a cancelled context derived %d times, want 0", len(calls))
	}
}

func TestHasherBurstNeverExceedsCapacity(t *testing.T) {
	t.Parallel()
	budget := mustBudget(t, 4*defaultCost)
	h := mustHasher(t, HasherConfig{Budget: budget})
	var c deriveCounter
	c.install(h)

	hashes := make([]Hash, 64)
	errs := make([]error, 64)
	var wg sync.WaitGroup
	for i := range 64 {
		wg.Go(func() { hashes[i], errs[i] = h.Hash(t.Context(), "burst password") })
	}
	wg.Wait()

	_, peak, _ := c.snapshot()
	if limit := int(budget.Capacity() / defaultCost); peak > limit {
		t.Errorf("peak derivations in flight = %d, want at most %d", peak, limit)
	}
	var hashed, busy int
	for i, err := range errs {
		switch {
		case errors.Is(err, ErrHashBusy):
			busy++
		case err != nil:
			t.Errorf("Hash %d: unexpected error %v", i, err)
		default:
			if ok, _, verr := h.Verify(t.Context(), "burst password", hashes[i]); verr != nil || !ok {
				t.Errorf("Hash %d does not verify: (%v, %v)", i, ok, verr)
			}
			hashed++
		}
	}
	if hashed+busy != 64 {
		t.Errorf("hashed %d + busy %d = %d, want 64", hashed, busy, hashed+busy)
	}
}

func TestSharedBudgetAcrossHashers(t *testing.T) {
	t.Parallel()
	costly := Argon2Params{Memory: 38912, Iterations: 2, Parallelism: 1, SaltLength: 16, KeyLength: 32}
	budget := mustBudget(t, 4*defaultCost)
	var c deriveCounter
	h1 := mustHasher(t, HasherConfig{Budget: budget, Wait: time.Minute})
	h2 := mustHasher(t, HasherConfig{Params: costly, Budget: budget, Wait: time.Minute})
	c.install(h1)
	c.install(h2)

	var wg sync.WaitGroup
	for i := range 16 {
		h := h1
		if i%2 == 1 {
			h = h2
		}
		wg.Go(func() {
			if _, err := h.Hash(t.Context(), "shared"); err != nil {
				t.Errorf("Hash: %v", err)
			}
		})
	}
	wg.Wait()
	calls, _, peakKiB := c.snapshot()
	if len(calls) != 16 {
		t.Errorf("derivations = %d, want 16", len(calls))
	}
	if peakKiB*1024 > budget.Capacity() {
		t.Errorf("peak KiB in flight across both hashers = %d, want at most %d", peakKiB, budget.Capacity()/1024)
	}
}

func TestReservePermitLifecycle(t *testing.T) {
	t.Parallel()
	h := mustHasher(t, HasherConfig{Budget: mustBudget(t, 2*defaultCost), Wait: busyWait})
	hash := mustHash(t, h, "pw")

	t.Run("a second Release frees nothing", func(t *testing.T) {
		held := reserveN(t, h, 2)
		held[0].Release()
		held[0].Release()
		third := reserveN(t, h, 1)
		if _, err := h.Reserve(t.Context()); !errors.Is(err, ErrHashBusy) {
			t.Errorf("Reserve after a double Release: err = %v, want ErrHashBusy", err)
		}
		releaseAll(held[1:])
		releaseAll(third)
	})
	t.Run("Verify completes after the Reserve context is cancelled", func(t *testing.T) {
		var c deriveCounter
		c.install(h)
		ctx, cancel := context.WithCancel(t.Context())
		p, err := h.Reserve(ctx)
		if err != nil {
			t.Fatal(err)
		}
		cancel()
		if ok, _, err := p.Verify("pw", hash); err != nil || !ok {
			t.Errorf("permit Verify after cancel = (%v, %v), want (true, nil)", ok, err)
		}
		p.Release()
		if ok, _, err := p.Verify("pw", hash); err == nil || ok {
			t.Errorf("Verify of a used permit = (%v, %v), want (false, error)", ok, err)
		}
		if calls, _, _ := c.snapshot(); len(calls) != 1 {
			t.Errorf("derivations = %d, want 1 (the used permit derives nothing)", len(calls))
		}
		releaseAll(reserveN(t, h, 2))
	})
}

// TestPermitUnlistedStoredHash: a stored hash made with parameters the
// hasher does not run, cheaper or costlier, derives once at the hasher's
// parameters under the share Reserve took and is refused, even for the right
// password, whatever the rest of the budget holds. At its own parameters its
// time would tell it apart (RFC 9106 §3.1: a derivation's work follows m, t
// and p; app security standard 1.7).
func TestPermitUnlistedStoredHash(t *testing.T) {
	t.Parallel()
	costly := DefaultArgon2Params()
	costly.Memory *= 2
	cheaper := Argon2Params{Memory: 12288, Iterations: 3, Parallelism: 1, SaltLength: 16, KeyLength: 32}
	slower := DefaultArgon2Params()
	slower.Iterations = 3
	overCapacity := phcParams{
		params: Argon2Params{Memory: 131072, Iterations: 1, Parallelism: 1, SaltLength: 16, KeyLength: 32},
		salt:   make([]byte, 16),
		key:    make([]byte, 32),
	}
	for _, tc := range []struct {
		stored Hash
		name   string
	}{
		{name: "less_memory", stored: mustHash(t, mustHasher(t, HasherConfig{Params: cheaper}), "pw")},
		{name: "same_memory_more_iterations", stored: mustHash(t, mustHasher(t, HasherConfig{Params: slower}), "pw")},
		{name: "twice_the_memory", stored: mustHash(t, mustHasher(t, HasherConfig{Params: costly}), "pw")},
		{name: "above_the_whole_budget", stored: NewHash(overCapacity.format())},
	} {
		for _, held := range []int{0, 3} {
			t.Run(fmt.Sprintf("%s_%d_of_4_shares_held", tc.name, held), func(t *testing.T) {
				t.Parallel()
				h := mustHasher(t, HasherConfig{Budget: mustBudget(t, 4*defaultCost), Wait: busyWait})
				var c deriveCounter
				c.install(h)
				rest := reserveN(t, h, held)
				ok, needsRehash, err := h.Verify(t.Context(), "pw", tc.stored)
				if ok || needsRehash || !errors.Is(err, ErrHashInvalid) {
					t.Errorf("Verify = (%v, %v, %v), want (false, false, ErrHashInvalid)", ok, needsRehash, err)
				}
				if calls, _, _ := c.snapshot(); len(calls) != 1 || calls[0] != DefaultArgon2Params() {
					t.Errorf("derivations = %+v, want exactly one at the hasher's parameters", calls)
				}
				releaseAll(rest)
				releaseAll(reserveN(t, h, 4))
			})
		}
	}
}

// TestPermitHoldsItsShare: while a permit's Verify derives, the budget holds
// exactly HashCost of the hasher's parameters, for every kind of stored hash.
func TestPermitHoldsItsShare(t *testing.T) {
	t.Parallel()
	base := DefaultArgon2Params()
	cheaper := Argon2Params{Memory: 12288, Iterations: 3, Parallelism: 1, SaltLength: 16, KeyLength: 32}
	slower := base
	slower.Iterations = 3
	costly := base
	costly.Memory *= 2
	for _, tc := range []struct {
		stored Hash
		name   string
	}{
		{name: "zero", stored: Hash{}},
		{name: "malformed", stored: NewHash("not-a-hash")},
		{name: "own parameters", stored: mustHash(t, mustHasher(t, HasherConfig{}), "pw")},
		{name: "less memory", stored: mustHash(t, mustHasher(t, HasherConfig{Params: cheaper}), "pw")},
		{name: "same memory, more iterations", stored: mustHash(t, mustHasher(t, HasherConfig{Params: slower}), "pw")},
		{name: "more memory", stored: mustHash(t, mustHasher(t, HasherConfig{Params: costly}), "pw")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := mustHasher(t, HasherConfig{Budget: mustBudget(t, 4*defaultCost), Wait: busyWait})
			b := h.budget
			var free, more bool
			next := h.derive
			h.derive = func(pw, salt []byte, iterations, memory uint32, threads uint8, keyLen uint32) []byte {
				if free = b.sem.TryAcquire(b.capacity - defaultCost); free {
					more = b.sem.TryAcquire(1)
					b.sem.Release(b.capacity - defaultCost)
				}
				if more {
					b.sem.Release(1)
				}
				return next(pw, salt, iterations, memory, threads, keyLen)
			}
			_, _, _ = h.Verify(t.Context(), "pw", tc.stored)
			if !free || more {
				t.Errorf("while deriving, the rest of the budget was free = %v and more was free = %v, want true and false: the permit holds exactly HashCost(params)", free, more)
			}
			releaseAll(reserveN(t, h, 4))
		})
	}
}

// TestVerifyScheduleAcrossProfiles: a Hasher with Previous sets derives at
// Params, then at each of them in order, on every Verify, whatever the
// stored hash holds, and verifies only a hash of a set it runs. An account
// whose hash predates a change of parameters, an unknown name and a refused
// attempt then do the same work (RFC 9106 §3.1: a derivation's work follows
// m, t and p; app security standard 1.7; OWASP Password Storage Cheat Sheet,
// "Upgrading the Work Factor").
func TestVerifyScheduleAcrossProfiles(t *testing.T) {
	t.Parallel()
	older := Argon2Params{Memory: 12288, Iterations: 3, Parallelism: 1, SaltLength: 16, KeyLength: 32}
	costlier := Argon2Params{Memory: 47104, Iterations: 1, Parallelism: 1, SaltLength: 32, KeyLength: 64}
	unlisted := Argon2Params{Memory: 9216, Iterations: 4, Parallelism: 1, SaltLength: 16, KeyLength: 32}
	schedule := []Argon2Params{DefaultArgon2Params(), older, costlier}
	budget := mustBudget(t, 8*HashCost(costlier)) // all eight run at once, and none may wait
	at := func(p Argon2Params) Hash {
		return mustHash(t, mustHasher(t, HasherConfig{Params: p}), "right password")
	}
	current, old, costly := at(schedule[0]), at(older), at(costlier)
	for _, tc := range []struct {
		err             error
		stored          Hash
		name, password  string
		ok, needsRehash bool
	}{
		{name: "current_right", stored: current, password: "right password", ok: true},
		{name: "current_wrong", stored: current, password: "wrong password"},
		{name: "older_right", stored: old, password: "right password", ok: true, needsRehash: true},
		{name: "older_wrong", stored: old, password: "wrong password", needsRehash: true},
		{name: "costlier_right", stored: costly, password: "right password", ok: true, needsRehash: true},
		{name: "zero", stored: Hash{}, password: "right password"},
		{name: "malformed", stored: NewHash("not-a-hash"), password: "right password"},
		{name: "unlisted_right", stored: at(unlisted), password: "right password", err: ErrHashInvalid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := mustHasher(t, HasherConfig{Previous: schedule[1:], Budget: budget})
			var c deriveCounter
			c.install(h)
			ok, needsRehash, err := h.Verify(t.Context(), tc.password, tc.stored)
			if ok != tc.ok || needsRehash != tc.needsRehash || !errors.Is(err, tc.err) {
				t.Errorf("Verify = (%v, %v, %v), want (%v, %v, %v)", ok, needsRehash, err, tc.ok, tc.needsRehash, tc.err)
			}
			if calls, _, _ := c.snapshot(); !slices.Equal(calls, schedule) {
				t.Errorf("derivations = %+v, want %+v", calls, schedule)
			}
		})
	}
}

func TestVerifyEqualWork(t *testing.T) {
	t.Parallel()
	h := mustHasher(t, HasherConfig{})
	stored := mustHash(t, h, "right password")
	for _, tc := range []struct {
		stored Hash
		name   string
	}{
		{name: "wrong password for a real hash", stored: stored},
		{name: "empty", stored: Hash{}},
		{name: "malformed", stored: NewHash("not-a-hash")},
		{name: "non-canonical", stored: NewHash("$argon2id$v=19$m=019456,t=2,p=1$c2FsdHNhbHRzYWx0c2FsdA$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGFzaGhhc2g")},
		{name: "out of bounds", stored: NewHash("$argon2id$v=19$m=1024,t=1,p=1$c2FsdHNhbHRzYWx0c2FsdA$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGFzaGhhc2g")},
		{name: "zero iterations", stored: NewHash("$argon2id$v=19$m=19456,t=0,p=1$c2FsdHNhbHRzYWx0c2FsdA$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGFzaGhhc2g")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			hc := mustHasher(t, HasherConfig{Budget: h.budget})
			var c deriveCounter
			c.install(hc)
			ok, needsRehash, err := hc.Verify(t.Context(), "wrong password", tc.stored)
			if ok || needsRehash || err != nil {
				t.Errorf("Verify = (%v, %v, %v), want (false, false, nil)", ok, needsRehash, err)
			}
			calls, _, _ := c.snapshot()
			if len(calls) != 1 || calls[0] != DefaultArgon2Params() {
				t.Errorf("derivations = %+v, want exactly one at the hasher's parameters", calls)
			}
		})
	}
}
