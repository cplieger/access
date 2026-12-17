package access

import (
	"cmp"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"fmt"
	"slices"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/argon2"
	"golang.org/x/text/unicode/norm"
)

// Argon2Params describes the Argon2id parameters for password hashing.
type Argon2Params struct {
	// Memory in KiB. Default: 19456 (19 MiB, OWASP recommendation #2).
	Memory uint32
	// Iterations (time cost). Default: 2.
	Iterations uint32
	// Parallelism (threads). Default: 1.
	Parallelism uint8
	// SaltLength in bytes. Default: 16.
	SaltLength uint32
	// KeyLength in bytes. Default: 32.
	KeyLength uint32
}

// Bounds every Argon2Params and every stored hash must meet, beside the
// memory floor.
const (
	argonMaxMemory     = 4 << 20 // 4 GiB
	argonMaxIterations = 100
	argonMaxThreads    = 16
	argonMinLength     = 16 // salt and key
	argonMaxLength     = 64 // salt and key
	// maxPrevious bounds HasherConfig.Previous, since each set adds one
	// derivation to every verification.
	maxPrevious = 2
)

// argonFloor is OWASP's table of minimum Argon2id configurations, all at p=1,
// which it rates as equal defense
// (https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html#argon2id):
// row i is the least memory, in KiB, at i+1 iterations. More iterations than
// the last row's need its memory. Every row is at least 8 KiB for each of up
// to argonMaxThreads lanes, so a valid Memory is at least 8 × Parallelism and
// [HashCost] charges exactly Memory.
var argonFloor = [...]uint32{47104, 19456, 12288, 9216, 7168}

// DefaultArgon2Params returns the OWASP-recommended Argon2id parameters.
func DefaultArgon2Params() Argon2Params {
	return Argon2Params{
		Memory:      argonMemory,
		Iterations:  argonIterations,
		Parallelism: argonParallelism,
		SaltLength:  argonSaltLen,
		KeyLength:   argonKeyLen,
	}
}

// Validate refuses parameters outside the bounds: memory at least OWASP's
// minimum for min(Iterations, 5) iterations (argonFloor) and at most 4 GiB,
// iterations 1 to 100, parallelism 1 to 16, salt and key 16 to 64 bytes.
func (p Argon2Params) Validate() error {
	switch {
	case p.Iterations < 1 || p.Iterations > argonMaxIterations:
		return fmt.Errorf("access: argon2 iterations %d is outside 1 to 100", p.Iterations)
	case p.Memory > argonMaxMemory:
		return fmt.Errorf("access: argon2 memory %d KiB is above 4 GiB", p.Memory)
	case p.Parallelism < 1 || p.Parallelism > argonMaxThreads:
		return fmt.Errorf("access: argon2 parallelism %d is outside 1 to 16", p.Parallelism)
	case p.SaltLength < argonMinLength || p.SaltLength > argonMaxLength:
		return fmt.Errorf("access: argon2 salt length %d is outside 16 to 64 bytes", p.SaltLength)
	case p.KeyLength < argonMinLength || p.KeyLength > argonMaxLength:
		return fmt.Errorf("access: argon2 key length %d is outside 16 to 64 bytes", p.KeyLength)
	}
	t := min(p.Iterations, uint32(len(argonFloor)))
	if floor := argonFloor[t-1]; p.Memory < floor {
		return fmt.Errorf("access: argon2 memory %d KiB is below %d KiB, OWASP's minimum at t=%d", p.Memory, floor, t)
	}
	return nil
}

var (
	// ErrHashBudgetTooSmall reports a budget that cannot hold two
	// verifications' shares of the largest Hasher on it: one kept for work a
	// proof backs, which anonymous work never takes, and one for any other.
	ErrHashBudgetTooSmall = errors.New("access: hash budget smaller than two verifications")
	// ErrHashInvalid reports a stored hash made with parameters the hasher
	// does not run, neither its Params nor one of its Previous sets, so it
	// never verifies.
	ErrHashInvalid = errors.New("access: stored hash made with parameters the hasher does not run")

	errPermitUsed = errors.New("access: hash permit already used")
)

// Hasher hashes and verifies passwords with Argon2id under a [HashBudget].
// Build one with [NewHasher]; the zero value is not usable.
type Hasher struct {
	budget *HashBudget
	// derive is argon2.IDKey; tests swap it to count derivations.
	derive func(password, salt []byte, time, memory uint32, threads uint8, keyLen uint32) []byte
	// schedule is Params, then each Previous set: what every verification
	// derives, in order.
	schedule []Argon2Params
	params   Argon2Params
	wait     time.Duration
	cost     int64 // HashCost(params), a Hash's share
	share    int64 // the largest HashCost in schedule, a verification's share
}

// defaultHashBudgetWait is HasherConfig.Wait's default.
const defaultHashBudgetWait = 2 * time.Second

// HasherConfig configures a [Hasher]. Every zero value is the default: the
// zero Params is [DefaultArgon2Params], a nil Budget is a private budget of
// four verifications' shares, and a zero Wait is 2 s.
type HasherConfig struct {
	// Budget bounds this Hasher's derivations. Passing the same budget to
	// every Hasher makes one bound cover them all; a nil Budget gets a
	// private one.
	Budget *HashBudget
	// Previous lists up to two earlier parameter sets whose stored hashes
	// still verify, and a successful sign-in rehashes at Params. Every
	// verification derives at Params and at each of them, so each set
	// listed slows every one. A hash of a set the hasher does not run never
	// verifies.
	Previous []Argon2Params
	// Params are the Argon2id parameters.
	Params Argon2Params
	// Wait is how long Hash, Verify and Reserve wait for the budget before
	// [ErrHashBusy]. The caller's context also bounds each wait.
	Wait time.Duration
}

// NewHasher builds a Hasher. It refuses non-zero Params or a Previous set
// that fail [Argon2Params.Validate], more than two Previous sets, a set
// listed twice or equal to Params, a negative Wait, and a Budget smaller
// than two verifications' shares of its largest Hasher, this one included,
// with [ErrHashBudgetTooSmall].
func NewHasher(cfg HasherConfig) (*Hasher, error) {
	if cfg.Params == (Argon2Params{}) {
		cfg.Params = DefaultArgon2Params()
	}
	if err := cfg.Params.Validate(); err != nil {
		return nil, err
	}
	schedule, share, err := scheduleOf(cfg.Params, cfg.Previous)
	if err != nil {
		return nil, err
	}
	if cfg.Wait < 0 {
		return nil, fmt.Errorf("access: hash budget wait must not be negative, got %s", cfg.Wait)
	}
	cfg.Wait = cmp.Or(cfg.Wait, defaultHashBudgetWait)
	if cfg.Budget == nil {
		cfg.Budget, _ = NewHashBudget(4 * share) // share is positive once Validate passed
	}
	if err := cfg.Budget.protect(share); err != nil {
		return nil, err
	}
	return &Hasher{
		budget: cfg.Budget, derive: argon2.IDKey, schedule: schedule, params: cfg.Params,
		wait: cfg.Wait, cost: HashCost(cfg.Params), share: share,
	}, nil
}

// scheduleOf is params, already valid, then each previous set, with the
// largest [HashCost] among them. A verification's derivations run one after
// another, so the largest is the most block memory it holds at once.
func scheduleOf(params Argon2Params, previous []Argon2Params) (schedule []Argon2Params, share int64, err error) {
	if len(previous) > maxPrevious {
		return nil, 0, fmt.Errorf("access: %d previous argon2 parameter sets is more than %d", len(previous), maxPrevious)
	}
	schedule = append([]Argon2Params{params}, previous...)
	for i, p := range schedule {
		if err := p.Validate(); err != nil {
			return nil, 0, fmt.Errorf("access: previous argon2 parameter set %d: %w", i, err)
		}
		if slices.Contains(schedule[:i], p) {
			return nil, 0, fmt.Errorf("access: previous argon2 parameter set %d repeats Params or an earlier set", i)
		}
		share = max(share, HashCost(p))
	}
	return schedule, share, nil
}

// Hash returns the PHC string of password, NFC-normalised, as a [Hash], or
// [ErrHashBusy] when the budget cannot admit it within the wait or ctx. It
// takes [HashCost] of Params alone, since a derivation runs no other set.
func (h *Hasher) Hash(ctx context.Context, password string) (Hash, error) {
	if err := h.budget.acquire(ctx, h.cost, h.wait); err != nil {
		return Hash{}, err
	}
	defer h.budget.release(h.cost)
	return h.phc(password), nil
}

// HashAnonymous is Hash for work no proof backs. It never waits: it takes
// Params' cost only under the rule [Hasher.ReserveAnonymous] keeps, and
// otherwise, or once ctx has ended, returns [ErrHashBusy] at once.
func (h *Hasher) HashAnonymous(ctx context.Context, password string) (Hash, error) {
	if err := ctx.Err(); err != nil {
		return Hash{}, fmt.Errorf("%w: %w", ErrHashBusy, err)
	}
	if !h.budget.tryAnonymous(h.cost) {
		return Hash{}, ErrHashBusy
	}
	defer h.budget.releaseAnonymous(h.cost)
	return h.phc(password), nil
}

// phc derives password, NFC-normalised, at Params with a fresh salt.
func (h *Hasher) phc(password string) Hash {
	salt := make([]byte, h.params.SaltLength)
	rand.Read(salt) // never returns an error (Go 1.24+); it crashes instead
	p := phcParams{
		salt:   salt,
		key:    h.derive([]byte(norm.NFC.String(password)), salt, h.params.Iterations, h.params.Memory, h.params.Parallelism, h.params.KeyLength),
		params: h.params,
	}
	return NewHash(p.format())
}

// Verify is [Hasher.Reserve] followed by [HashPermit.Verify], and returns
// the error of either; ctx bounds only the reservation.
func (h *Hasher) Verify(ctx context.Context, password string, encoded Hash) (ok, needsRehash bool, err error) {
	permit, err := h.Reserve(ctx)
	if err != nil {
		return false, false, err
	}
	defer permit.Release()
	return permit.Verify(password, encoded)
}

// NeedsRehash reports whether encoded is unparseable, out of bounds, or made
// with parameters other than Params.
func (h *Hasher) NeedsRehash(encoded Hash) bool {
	p, err := parsePHC(encoded.Reveal())
	return err != nil || p.params != h.params
}

// Reserve takes one verification's share of the budget, the largest
// [HashCost] of Params and the Previous sets, waiting as Hash does, or
// returns [ErrHashBusy]. Callers defer [HashPermit.Release]; it does nothing
// after [HashPermit.Verify].
func (h *Hasher) Reserve(ctx context.Context) (*HashPermit, error) {
	if err := h.budget.acquire(ctx, h.share, h.wait); err != nil {
		return nil, err
	}
	return &HashPermit{h: h, used: new(atomic.Bool)}, nil
}

// ReserveAnonymous is Reserve for a compare no proof backs: a sign-in from
// a browser not admitted within its account's Trusted window. It never
// waits. It takes the share only while the anonymous work on the budget,
// this permit included, leaves the reserve free (one verification's share
// of its largest Hasher), and no Reserve or Hash is waiting; otherwise, or
// once ctx has ended, it returns [ErrHashBusy] at once.
func (h *Hasher) ReserveAnonymous(ctx context.Context) (*HashPermit, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrHashBusy, err)
	}
	if !h.budget.tryAnonymous(h.share) {
		return nil, ErrHashBusy
	}
	return &HashPermit{h: h, used: new(atomic.Bool), anonymous: true}, nil
}

// HashPermit is one verification's share of a [HashBudget], the largest
// HashCost of its hasher's sets, from [Hasher.Reserve] or
// [Hasher.ReserveAnonymous]. It is used once, by Verify or Release.
// The zero value is not usable. Its used flag is held by pointer, so a
// copied permit shares it and the share is returned once.
type HashPermit struct {
	h         *Hasher
	used      *atomic.Bool
	anonymous bool
}

// release returns the permit's share to its budget.
func (p *HashPermit) release() {
	if p.anonymous {
		p.h.budget.releaseAnonymous(p.h.share)
		return
	}
	p.h.budget.release(p.h.share)
}

// Verify derives at Params, then at each Previous set, under the permit's
// share, then releases it. The stored hash's salt and key fill its own set's
// slot and zero bytes every other, so every stored hash costs the same work.
// A zero, malformed or out-of-bounds hash reports (false, false, nil), one of
// a set the hasher does not run [ErrHashInvalid]; needsRehash reports a hash
// of a Previous set. Verify runs to completion whatever happens to the
// context passed to Reserve; on a used permit it derives nothing and returns
// an error.
func (p *HashPermit) Verify(password string, encoded Hash) (ok, needsRehash bool, err error) {
	if p.used.Swap(true) {
		return false, false, errPermitUsed
	}
	h := p.h
	defer p.release()
	stored, parseErr := parsePHC(encoded.Reveal())
	text := []byte(norm.NFC.String(password))
	listed := false
	for _, q := range h.schedule {
		salt, key := make([]byte, q.SaltLength), make([]byte, q.KeyLength)
		own := parseErr == nil && stored.params == q
		if own {
			salt, key, listed = stored.salt, stored.key, true
		}
		match := subtle.ConstantTimeCompare(key, h.derive(text, salt, q.Iterations, q.Memory, q.Parallelism, q.KeyLength)) == 1
		ok = ok || (own && match)
	}
	switch {
	case parseErr != nil:
		return false, false, nil
	case !listed:
		return false, false, ErrHashInvalid
	}
	return ok, stored.params != h.params, nil
}

// Release returns an unused permit's share; after Verify or Release it does
// nothing.
func (p *HashPermit) Release() {
	if !p.used.Swap(true) {
		p.release()
	}
}
