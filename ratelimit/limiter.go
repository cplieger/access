// Package ratelimit bounds, per sliding window and key, failed sign-in
// attempts per IP key and account, requests on anonymous routes per IP key,
// and breach lookups per proven account, for the Config.MaxEntries keys each
// dimension used most recently; its windows live in memory and reset on
// restart. An attempt from a browser the account knows (access.Browser) is not
// in the account's window: its caller counts it on that browser, as OWASP's
// device-cookie protocol has it
// (https://owasp.org/www-community/Slow_Down_Online_Guessing_Attacks_with_Device_Cookies),
// so guessing at an account from elsewhere leaves that browser working.
package ratelimit

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"sync"
	"time"

	"github.com/cplieger/go/core/slogx"
)

// Rate is a limit of Limit entries per sliding Window.
type Rate struct {
	Limit  int
	Window time.Duration
}

// Config configures a Limiter. Start from DefaultConfig.
type Config struct {
	// Logger receives the eviction and unknown-address warnings; nil uses
	// slog.Default().
	Logger *slog.Logger
	// IP bounds failed attempts per IP key.
	IP Rate
	// Account bounds failures from new browsers per account.
	Account Rate
	// Known bounds the password sign-ins from each known browser, successes
	// included (Limiter.Known).
	Known Rate
	// Request bounds the requests on anonymous routes per IP key.
	Request Rate
	// Lookup bounds the outbound breach lookups of the password sets of an
	// account a session, a sign-in ticket or an invite proved, keyed on its
	// user ID or the name the invite reserves; each counts and is never
	// refunded.
	Lookup Rate
	// IPv6Prefix is the IPv6 prefix length one IP key covers, 48 to 128.
	IPv6Prefix int
	// MaxEntries bounds the keys each dimension tracks, and so its memory.
	// A key's limit is exact while it is among its dimension's MaxEntries
	// most recently used keys. A new key past that is never refused for
	// capacity: it evicts the least recently used key whatever its count,
	// and that key starts over. This limiter bounds no spray across more
	// keys; docs/configuration.md names what does on each route.
	MaxEntries int
	// Prune is how often windows whose failures have all expired are
	// dropped, and how often each dimension that evicted keys at their
	// limit logs one warning with their count.
	Prune time.Duration
}

// DefaultConfig returns the default rates and bounds: 10 per 15m per IP,
// 20 per hour per account, 10 sign-ins a minute per known
// browser, 60 requests per minute per IP, 20
// breach lookups per hour per proven account, an IPv6 /64 (RFC 6177),
// 10000 keys per dimension and a 5m prune.
// The account rate sits below account.FailureCap, so within one retained
// window new browsers add at most 20 an hour toward that lock.
func DefaultConfig() Config {
	return Config{
		IP:         Rate{Limit: 10, Window: 15 * time.Minute},
		Account:    Rate{Limit: 20, Window: time.Hour},
		Known:      Rate{Limit: 10, Window: time.Minute},
		Request:    Rate{Limit: 60, Window: time.Minute},
		Lookup:     Rate{Limit: 20, Window: time.Hour},
		IPv6Prefix: 64,
		MaxEntries: 10000,
		Prune:      5 * time.Minute,
	}
}

var (
	// ErrRefused is matched by every *RefusedError.
	ErrRefused = errors.New("ratelimit: too many attempts")
	// ErrConfigInvalid is matched by every *ConfigError.
	ErrConfigInvalid = errors.New("ratelimit: invalid config")
)

// RefusedError is a refused Attempt, Request, Task or Lookup. Dimension is "ip",
// "account", "request", "task" or "lookup", whichever waits longest, and
// RetryAfter is exactly how long until that key's oldest live entry ages
// out. Another package may refuse with a dimension of its own and the same
// RetryAfter rule, as account does for a full table of in-flight entries.
type RefusedError struct {
	Dimension  string
	RetryAfter time.Duration
}

func (e *RefusedError) Error() string {
	return fmt.Sprintf("ratelimit: too many attempts (%s), retry after %s", e.Dimension, e.RetryAfter)
}

// Is reports whether target is ErrRefused.
func (*RefusedError) Is(target error) bool { return target == ErrRefused }

// ConfigError names the Config field New refused, such as "IP.Limit".
type ConfigError struct{ Field string }

func (e *ConfigError) Error() string { return "ratelimit: invalid config: " + e.Field }

// Is reports whether target is ErrConfigInvalid.
func (*ConfigError) Is(target error) bool { return target == ErrConfigInvalid }

func (c *Config) validate() error {
	rates := []struct {
		name string
		rate Rate
	}{{"IP", c.IP}, {"Account", c.Account}, {"Known", c.Known}, {"Request", c.Request}, {"Lookup", c.Lookup}}
	for _, r := range rates {
		if r.rate.Limit <= 0 {
			return &ConfigError{Field: r.name + ".Limit"}
		}
		if r.rate.Window <= 0 {
			return &ConfigError{Field: r.name + ".Window"}
		}
	}
	switch {
	case c.IPv6Prefix < 48 || c.IPv6Prefix > 128:
		return &ConfigError{Field: "IPv6Prefix"}
	case c.MaxEntries <= 0:
		return &ConfigError{Field: "MaxEntries"}
	case c.Prune <= 0:
		return &ConfigError{Field: "Prune"}
	}
	return nil
}

// Limiter admits attempts and requests. Build one with New; it is safe for
// concurrent use.
type Limiter struct {
	logger  *slog.Logger
	now     func() time.Time
	cancel  context.CancelFunc
	done    chan struct{}
	ip      *dimension[netip.Addr]
	account *dimension[Account]
	known   *dimension[string]
	request *dimension[netip.Addr]
	lookup  *dimension[Account]
	typed   *dimension[Account]
	app     *dimension[struct{}]
	task    *dimension[netip.Addr]
	site    *dimension[netip.Addr]
	// unknownWarn limits the WARN that the shared unknown IP key was used.
	unknownWarn *slogx.Limited
	prune       time.Duration
	ipv6Prefix  int
	maxEntries  int
	lastID      uint64
	mu          sync.Mutex // guards ip, account, known, lookup, typed, app, lastID and each Reservation's settled
	// requestMu guards request, task and site alone, so a flood of Request calls
	// never queues sign-in admission behind its evictions.
	requestMu sync.Mutex
}

// New returns a Limiter whose prune goroutine runs until ctx ends or
// Shutdown. It refuses non-positive limits and windows, an IPv6Prefix
// outside 48 to 128 and a non-positive MaxEntries or Prune, each with
// *ConfigError naming the field.
func New(ctx context.Context, cfg Config) (*Limiter, error) {
	return newLimiter(ctx, &cfg, time.Now)
}

func newLimiter(ctx context.Context, cfg *Config, now func() time.Time) (*Limiter, error) {
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(ctx)
	l := &Limiter{
		logger:     cfg.Logger,
		now:        now,
		cancel:     cancel,
		done:       make(chan struct{}),
		prune:      cfg.Prune,
		ipv6Prefix: cfg.IPv6Prefix,
		maxEntries: cfg.MaxEntries,
	}
	l.unknownWarn = slogx.NewLimited(time.Minute, 1)
	l.unknownWarn.Now = now
	l.ip = newDimension[netip.Addr]("ip", cfg.IP, cfg.MaxEntries)
	l.account = newDimension[Account]("account", cfg.Account, cfg.MaxEntries)
	l.known = newDimension[string]("known", cfg.Known, cfg.MaxEntries)
	l.request = newDimension[netip.Addr]("request", cfg.Request, cfg.MaxEntries)
	l.lookup = newDimension[Account]("lookup", cfg.Lookup, cfg.MaxEntries)
	l.typed = newDimension[Account]("typed_name", typedRate, cfg.MaxEntries)
	l.app = newDimension[struct{}]("app", appRate, 1)
	l.task = newDimension[netip.Addr]("task", taskRate, cfg.MaxEntries)
	l.site = newDimension[netip.Addr]("site", siteRate, cfg.MaxEntries)
	go l.pruneLoop(ctx)
	return l, nil
}

func (l *Limiter) log() *slog.Logger {
	if l.logger != nil {
		return l.logger
	}
	return slog.Default()
}

// Attempt is one authentication attempt to admit.
type Attempt struct {
	IP IP
	// Browser is the access.Browser.ID the caller found for the request, one of
	// Account's user, whose failures it counts itself; empty for a new browser.
	Browser string
	// Account is zero for an IP-only attempt (setup and token consumption).
	Account Account
	// OmitIP leaves the IP dimension out: IP is neither checked nor charged. An attempt
	// that counts as its Browser's leaves it out by itself.
	// It is for a caller already holding a full session for Account (a
	// step-up, a current-password check), and needs an Account. A zero IP
	// without OmitIP is still the shared "unknown" key.
	OmitIP bool
	// MaskAccountLimit admits an attempt whose account window for new
	// browsers is full as a masked Reservation that charges the IP dimension
	// alone, so the answer never tells that others failed on the account.
	// It needs an Account and the IP dimension.
	MaskAccountLimit bool
	// Binding is the first step's Reservation.Binding for a later step of
	// its sign-in, so the step counts as Browser's only when that step did,
	// and as a new browser's after a new browser's.
	Binding Binding
}

var (
	errNoDimension    = errors.New("ratelimit: an Attempt with OmitIP needs an Account")
	errMaskDimensions = errors.New("ratelimit: an Attempt with MaskAccountLimit needs an Account and the IP dimension")
)

// Attempt reserves one failure slot in every applicable dimension under the
// lock and refuses with *RefusedError when any is full: the IP dimension
// unless OmitIP, then the account's. An attempt from a Browser its Binding admits
// has neither, so whoever shares its address or tries its account never stops it. The
// account's admits a MaskAccountLimit attempt masked when full. An Attempt missing a
// dimension its flags need fails with another error. A reservation is a recorded
// failure until Succeed or Cancel, so an abandoned one never leaks a free attempt.
func (l *Limiter) Attempt(a Attempt) (*Reservation, error) {
	r, _, err := l.attempt(&a, Account{}, false)
	return r, err
}

// attempt is Attempt counted on typed too, unless it is zero. owes is an attempt that has
// to be proved first; nothing of it is counted.
func (l *Limiter) attempt(a *Attempt, typed Account, proved bool) (r *Reservation, owes bool, err error) {
	switch {
	case a.OmitIP && a.Account.isZero():
		return nil, false, errNoDimension
	case a.MaskAccountLimit && (a.OmitIP || a.Account.isZero()):
		return nil, false, errMaskDimensions
	}
	r = &Reservation{l: l, ip: a.IP.bucket(l.ipv6Prefix), account: a.Account, typed: typed, ipOmitted: a.OmitIP, binding: Binding{state: boundNew}}
	if a.Browser != "" && a.Account.user && a.Binding.admits(a.Account, a.Browser) {
		r.binding, r.ipOmitted, r.typed = Binding{state: boundKnown, userID: a.Account.id, browser: a.Browser}, true, Account{}
	}
	if !r.ipOmitted {
		l.warnUnknown(a.IP)
	}
	if owes, err = l.reserve(r, a.MaskAccountLimit, proved); owes || err != nil {
		return nil, owes, err
	}
	return r, false, nil
}

// reserve checks every dimension that applies to r under l.mu and, when
// none refuses, adds r's entry to each. With mask, a full account
// window refuses nothing: r becomes masked and keeps no account, so it
// charges the IP alone and a refusal never carries the account's wait. owes is attempt's.
func (l *Limiter) reserve(r *Reservation, mask, proved bool) (owes bool, err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	ref := RefusedError{}
	refuse := func(dim string, wait time.Duration) {
		if wait > ref.RetryAfter {
			ref = RefusedError{Dimension: dim, RetryAfter: wait}
		}
	}
	if !r.ipOmitted {
		refuse(l.ip.name, l.ip.check(r.ip, now))
	}
	if r.inAccount() {
		if wait := l.account.check(r.account, now); wait > 0 && mask {
			r.masked, r.account = true, Account{}
		} else {
			refuse(l.account.name, wait)
		}
	}
	switch {
	case ref.RetryAfter > 0:
		return false, &ref
	case !r.typed.isZero() && !proved && l.suspect(r.ip, r.typed, now):
		return true, nil
	}
	l.lastID++
	r.id = l.lastID
	e := entry{at: now, id: r.id, pending: true}
	if !r.ipOmitted {
		l.ip.add(r.ip, e)
	}
	if r.inAccount() {
		l.account.add(r.account, e)
	}
	if r.proved = proved; !r.typed.isZero() && !proved {
		l.typed.add(r.typed, e)
		l.app.add(struct{}{}, e)
	}
	return false, nil
}

// Known counts one password sign-in from the known browser whose
// access.Browser.ID is browser, and reports whether its window had room. Past a
// full one the caller takes the request as a new browser's. No other browser
// shares the window, so a stolen cookie fills nobody else's.
func (l *Limiter) Known(browser string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now() // read under the lock, as reserve does, so a window's entries stay in time order
	if l.known.check(browser, now) > 0 {
		return false
	}
	l.known.add(browser, entry{at: now})
	return true
}

// CheckIP refuses with *RefusedError when ip's failure window is full, and
// reserves nothing: a sign-in calls it before it reads the store, so a client the IP
// dimension refuses costs no store read but for a device cookie it sends. The Attempt
// that follows checks the window again.
func (l *Limiter) CheckIP(ip IP) error {
	l.warnUnknown(ip)
	l.mu.Lock()
	defer l.mu.Unlock()
	if wait := l.ip.check(ip.bucket(l.ipv6Prefix), l.now()); wait > 0 {
		return &RefusedError{Dimension: l.ip.name, RetryAfter: wait}
	}
	return nil
}

// Request counts one call on an anonymous route, refusing with
// *RefusedError when ip's request window is full. A refused call is not
// counted.
func (l *Limiter) Request(ip IP) error {
	l.warnUnknown(ip)
	key := ip.bucket(l.ipv6Prefix)
	l.requestMu.Lock()
	defer l.requestMu.Unlock()
	now := l.now()
	if wait := l.request.check(key, now); wait > 0 {
		return &RefusedError{Dimension: l.request.name, RetryAfter: wait}
	}
	l.request.add(key, entry{at: now})
	return nil
}

// Lookup counts one outbound breach lookup for acct, the UserKey of the
// account a session or a sign-in ticket proved or the NameKey an invite
// reserves, refusing with *RefusedError when acct's lookup window is full.
// A refused lookup is not counted, and a counted one is never refunded.
func (l *Limiter) Lookup(acct Account) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	if wait := l.lookup.check(acct, now); wait > 0 {
		return &RefusedError{Dimension: l.lookup.name, RetryAfter: wait}
	}
	l.lookup.add(acct, entry{at: now})
	return nil
}

// warnUnknown logs, at most once a minute, when ip is the shared unknown
// key: a resolver that answers no address puts every client in that key.
// Callers call it before taking a lock, so a slow log handler never stalls
// admission.
func (l *Limiter) warnUnknown(ip IP) {
	if ip.addr.IsValid() {
		return
	}
	l.unknownWarn.Log(context.Background(), l.log(), slog.LevelWarn, "address", "access.rate_limit.address_unknown", "detail", "every request without a client address counts on one key; if a proxy forwards your clients, make the app's client resolver trust it")
}

// Shutdown stops the prune goroutine and blocks until it has exited or ctx
// ends, returning nil in the first case and ctx.Err() in the second. Exit
// is checked before ctx, so once the goroutine is gone Shutdown returns nil
// even for an expired ctx. It is safe to call more than once.
func (l *Limiter) Shutdown(ctx context.Context) error {
	l.cancel()
	select {
	case <-l.done:
		return nil
	default:
	}
	select {
	case <-l.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (l *Limiter) pruneLoop(ctx context.Context) {
	defer close(l.done)
	ticker := time.NewTicker(l.prune)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			l.reportEvictions()
			return
		case <-ticker.C:
			l.tick()
		}
	}
}

func (l *Limiter) tick() {
	l.pruneAll()
	l.reportEvictions()
}

func (l *Limiter) pruneAll() {
	l.mu.Lock()
	now := l.now()
	l.ip.prune(now)
	l.account.prune(now)
	l.known.prune(now)
	l.lookup.prune(now)
	l.typed.prune(now)
	l.app.prune(now)
	l.mu.Unlock()
	l.requestMu.Lock()
	defer l.requestMu.Unlock()
	now = l.now()
	l.request.prune(now)
	l.task.prune(now)
	l.site.prune(now)
}

// reportEvictions logs one warning per dimension that evicted keys at their
// limit since the last report, with their count. It logs after releasing
// both locks, so a slow log handler never stalls admission.
func (l *Limiter) reportEvictions() {
	type evicted struct {
		dim string
		n   int
	}
	counts := make([]evicted, 0, 8)
	l.mu.Lock()
	counts = append(counts, evicted{l.ip.name, l.ip.drain()}, evicted{l.account.name, l.account.drain()}, evicted{l.known.name, l.known.drain()}, evicted{l.lookup.name, l.lookup.drain()}, evicted{l.typed.name, l.typed.drain()})
	l.mu.Unlock()
	l.requestMu.Lock()
	counts = append(counts, evicted{l.request.name, l.request.drain()}, evicted{l.task.name, l.task.drain()}, evicted{l.site.name, l.site.drain()})
	l.requestMu.Unlock()
	for _, c := range counts {
		if c.n > 0 {
			l.log().Warn("access.rate_limit.evicted",
				"dimension", c.dim, "evicted", c.n, "max_entries", l.maxEntries, "detail", "past max_entries keys a dimension forgets those used least, whose counts start over")
		}
	}
}
