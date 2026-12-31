package account_test

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/ratelimit"
	"github.com/cplieger/go/core/masked"
)

const wrongPassword = "wrong-horse-battery-8" // gitleaks:allow (test fixture password)

// fastParams is OWASP's cheapest row, so a test of hundreds of counted
// attempts derives at the floor's cost.
var fastParams = access.Argon2Params{Memory: 7168, Iterations: 5, Parallelism: 1, SaltLength: 16, KeyLength: 32}

// olderParams is fastParams with one more iteration, of the same HashCost:
// the profile an earlier release wrote, which a fixture with
// pwOptions.previous lists in HasherConfig.Previous.
var olderParams = access.Argon2Params{Memory: 7168, Iterations: 6, Parallelism: 1, SaltLength: 16, KeyLength: 32}

// pwFixture is a fixture whose Hasher runs at fastParams behind a counting
// wrapper, with a limiter no test run fills unless it asks to.
type pwFixture struct {
	*fixture
	// hasher shares Config.Hasher's params and budget at a minute's wait: it
	// seeds hashes uncounted and holds the budget, and never fails on a
	// short test wait.
	hasher  *access.Hasher
	limiter *ratelimit.Limiter
	counted *countingHasher
}

type pwOptions struct {
	options
	budget  *access.HashBudget      // nil: fixtureShares derivations
	limiter func(*ratelimit.Config) // edits the permissive config
	wait    time.Duration           // the hasher's budget wait; 0: a minute, so a loaded host never busies failN
	// previous lists olderParams in the hasher's Previous, so a hash made
	// with them verifies and is rehashed.
	previous bool
}

// fixtureShares is the shares newPW's default budget holds: eight
// anonymous ones, since an anonymous permit never waits, and the reserve.
const fixtureShares = 9

func newPW(t testing.TB, o pwOptions) *pwFixture {
	t.Helper()
	budget := o.budget
	if budget == nil {
		var err error
		if budget, err = access.NewHashBudget(fixtureShares * access.HashCost(fastParams)); err != nil {
			t.Fatalf("NewHashBudget: %v", err)
		}
	}
	wait := o.wait
	if wait == 0 {
		wait = time.Minute
	}
	var previous []access.Argon2Params
	if o.previous {
		previous = []access.Argon2Params{olderParams}
	}
	h, err := access.NewHasher(access.HasherConfig{Params: fastParams, Previous: previous, Budget: budget, Wait: wait})
	if err != nil {
		t.Fatalf("NewHasher: %v", err)
	}
	seed, err := access.NewHasher(access.HasherConfig{Params: fastParams, Budget: budget, Wait: time.Minute})
	if err != nil {
		t.Fatalf("NewHasher: %v", err)
	}
	lc := permissiveLimits()
	if o.limiter != nil {
		o.limiter(&lc)
	}
	l, err := ratelimit.New(t.Context(), lc)
	if err != nil {
		t.Fatalf("ratelimit.New: %v", err)
	}
	t.Cleanup(func() { _ = l.Shutdown(context.Background()) })
	p := &pwFixture{hasher: seed, limiter: l, counted: &countingHasher{}}
	opts := o.options
	wrap := opts.hooks.WrapHasher
	opts.hooks.WrapHasher = func(inner account.Hashing) account.Hashing {
		if wrap != nil {
			inner = wrap(inner)
		}
		p.counted.inner = inner
		return p.counted
	}
	edit := opts.edit
	opts.edit = func(c *account.Config) {
		c.Hasher, c.Limiter = h, l
		if edit != nil {
			edit(c)
		}
	}
	p.fixture = newFixture(t, opts)
	return p
}

// permissiveLimits admits every attempt a test makes.
func permissiveLimits() ratelimit.Config {
	lc := ratelimit.DefaultConfig()
	wide := ratelimit.Rate{Limit: 1 << 30, Window: time.Hour}
	lc.IP, lc.Account, lc.Known, lc.Request, lc.Lookup = wide, wide, wide, wide, wide
	return lc
}

// ipLimit is a limiter edit admitting n attempts per IP.
func ipLimit(n int) func(*ratelimit.Config) {
	return func(c *ratelimit.Config) { c.IP = ratelimit.Rate{Limit: n, Window: time.Hour} }
}

// countingHasher records what the Service asks of its Hasher: the hash each
// permit's Verify compared, each Hash or HashAnonymous that derived, and the
// permits reserved, anonymous ones also in anonymous.
type countingHasher struct {
	inner     account.Hashing
	compared  []access.Hash
	mu        sync.Mutex
	reserved  atomic.Int64
	anonymous atomic.Int64
	hashed    atomic.Int64
}

func (h *countingHasher) Hash(ctx context.Context, password string) (access.Hash, error) {
	out, err := h.inner.Hash(ctx, password)
	if err == nil {
		h.hashed.Add(1)
	}
	return out, err
}

func (h *countingHasher) HashAnonymous(ctx context.Context, password string) (access.Hash, error) {
	out, err := h.inner.HashAnonymous(ctx, password)
	if err == nil {
		h.hashed.Add(1)
	}
	return out, err
}

func (h *countingHasher) Reserve(ctx context.Context) (account.HashPermit, error) {
	p, err := h.inner.Reserve(ctx)
	if err != nil {
		return nil, err
	}
	h.reserved.Add(1)
	return &countingPermit{HashPermit: p, h: h}, nil
}

func (h *countingHasher) ReserveAnonymous(ctx context.Context) (account.HashPermit, error) {
	p, err := h.inner.ReserveAnonymous(ctx)
	if err != nil {
		return nil, err
	}
	h.reserved.Add(1)
	h.anonymous.Add(1)
	return &countingPermit{HashPermit: p, h: h}, nil
}

// verified returns the hashes compared so far.
func (h *countingHasher) verified() []access.Hash {
	h.mu.Lock()
	defer h.mu.Unlock()
	return slices.Clone(h.compared)
}

// zeroCompared counts the compared hashes that were the zero Hash.
func (h *countingHasher) zeroCompared() int {
	n := 0
	for _, v := range h.verified() {
		if v.IsZero() {
			n++
		}
	}
	return n
}

type countingPermit struct {
	account.HashPermit
	h *countingHasher
}

func (p *countingPermit) Verify(password string, encoded access.Hash) (ok, needsRehash bool, err error) {
	p.h.mu.Lock()
	p.h.compared = append(p.h.compared, encoded)
	p.h.mu.Unlock()
	return p.HashPermit.Verify(password, encoded)
}

// passwordUser stores an enabled a plain user named name whose password is pw,
// hashed by h; a nil h stores no password.
func passwordUser(t testing.TB, s account.Store, h *access.Hasher, name, pw string) *access.User {
	t.Helper()
	u := &access.User{Username: name, Rights: userRights, Enabled: true, WebAuthnHandle: access.GenerateWebAuthnHandle(), CreatedAt: time.Now()}
	if h != nil {
		u.PasswordHash = seedHash(t, h, pw)
	}
	if err := accesstest.Direct(s).CreateUser(t.Context(), u); err != nil {
		t.Fatalf("CreateUser(%s): %v", name, err)
	}
	return u
}

var seeded struct {
	texts map[string][]string
	mu    sync.Mutex
}

// seedHash is text hashed at h's parameters, often a seed another fixture
// made, so it may share that seed's salt and take no budget share:
// derivations are most of a fixture's set-up under -race.
func seedHash(t testing.TB, h *access.Hasher, text string) access.Hash {
	t.Helper()
	seeded.mu.Lock()
	for _, s := range seeded.texts[text] {
		if hash := access.NewHash(s); !h.NeedsRehash(hash) {
			seeded.mu.Unlock()
			return hash
		}
	}
	seeded.mu.Unlock()
	hash, err := h.Hash(t.Context(), text)
	if err != nil {
		t.Fatalf("Hash: %v", err)
	}
	seeded.mu.Lock()
	defer seeded.mu.Unlock()
	if seeded.texts == nil {
		seeded.texts = map[string][]string{}
	}
	seeded.texts[text] = append(seeded.texts[text], hash.Reveal())
	return hash
}

// passwordHasher is the Hash half of access.Hasher and the model's hasher.
type passwordHasher interface {
	Hash(ctx context.Context, password string) (access.Hash, error)
}

// givePassword stores pw, hashed by h, as u's password, as an account
// created with no sign-in method gets one on the admin channel.
func givePassword(t testing.TB, s account.Store, h passwordHasher, u *access.User, pw string) {
	t.Helper()
	hash, err := h.Hash(t.Context(), pw)
	if err != nil {
		t.Fatalf("Hash: %v", err)
	}
	u.PasswordHash = hash
	if err := accesstest.Direct(s).UpdateUser(t.Context(), u); err != nil {
		t.Fatalf("UpdateUser(%s): %v", u.Username, err)
	}
}

// clientAt is an untrusted secure client from the i-th /64 of 2001:db8::/32.
func clientAt(i int) account.Client {
	ip := netip.MustParseAddr(fmt.Sprintf("2001:db8:%x:%x::1", i>>16, i&0xffff))
	return account.Client{Peer: ip, Direct: true, Host: rpID, Origin: originOf("https://" + rpID), UserAgent: "test-agent", Secure: true}
}

func (p *pwFixture) login(ctx context.Context, c account.Client, name, pw string) (account.SignedIn, error) {
	return completed(p.step1(ctx, c, name, pw))
}

// step1 is a password sign-in's whole answer.
func (p *pwFixture) step1(ctx context.Context, c account.Client, name, pw string) (account.LoginResult, error) {
	return p.svc.PasswordLogin(ctx, c, account.Credentials{Username: name, Password: masked.NewSecret(pw)})
}

// errPendingAnswer is completed's refusal of a pending answer.
var errPendingAnswer = errors.New("test: the sign-in answered a pending sign-in")

// completed is a password sign-in's SignedIn, and errPendingAnswer for a
// pending one, so a test that meets no second factor reads one shape.
func completed(out account.LoginResult, err error) (account.SignedIn, error) {
	if err == nil && out.Pending != nil {
		return account.SignedIn{}, errPendingAnswer
	}
	return out.SignedIn, err
}

// failN makes n wrong-password attempts for name from c, one after the other, since
// guests admits no more, and requires each to be ErrInvalidCredentials. The wait each one
// asks for (waitAfter) is over at once.
func (p *pwFixture) failN(t testing.TB, c account.Client, name string, n int) {
	t.Helper()
	for range n {
		if _, err := p.login(t.Context(), c, name, wrongPassword); !errors.Is(err, account.ErrInvalidCredentials) {
			t.Fatalf("wrong password for %s = %v, want ErrInvalidCredentials", name, err)
		}
		p.waited(t, name)
	}
}

// waited ends the wait on name, as twelve hours would.
func (p *pwFixture) waited(t testing.TB, name string) {
	t.Helper()
	if rec, found := failureOf(t, p.mem, p.svc, name, access.MethodPassword); found {
		rec.LastAt = time.Time{}
		storeFailure(t, p.mem, p.svc, rec, name)
	}
}

// record reads name's password record, as svc names it.
func record(t testing.TB, s account.Store, svc *account.Service, name string) (account.FailureCount, bool) {
	t.Helper()
	rec, found, err := accesstest.Direct(s).AuthFailure(t.Context(), account.FailureRef{
		Name: account.FailureName(svc, name), Method: access.MethodPassword,
	})
	if err != nil {
		t.Fatalf("AuthFailure(%s): %v", name, err)
	}
	return rec, found
}

// deviceCookie signs name in with pw from c and returns the device cookie
// the sign-in issued.
func (p *pwFixture) deviceCookie(t testing.TB, c account.Client, name, pw string) masked.Secret {
	t.Helper()
	in, err := p.login(t.Context(), c, name, pw)
	if err != nil {
		t.Fatalf("PasswordLogin(%s): %v", name, err)
	}
	if in.DeviceCookie.IsZero() {
		t.Fatal("a successful sign-in returned no device cookie")
	}
	return in.DeviceCookie
}

// eventsOf returns the recorded events of kind.
func eventsOf(l *eventLog, kind account.EventKind) []account.Event {
	var out []account.Event
	for _, ev := range l.all() {
		if ev.Kind == kind {
			out = append(out, ev)
		}
	}
	return out
}

// armed is a test hook that runs f only while it is armed.
type armed struct {
	f atomic.Pointer[func(ctx context.Context)]
}

func (a *armed) arm(f func(ctx context.Context)) { a.f.Store(&f) }
func (a *armed) disarm()                         { a.f.Store(nil) }
func (a *armed) hook(ctx context.Context) {
	if f := a.f.Load(); f != nil {
		(*f)(ctx)
	}
}
