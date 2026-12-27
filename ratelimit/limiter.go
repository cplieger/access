// Package ratelimit bounds, per sliding window and key, failed sign-in
// attempts per IP key, account and trusted device, requests on anonymous
// routes per IP key, and breach lookups per proven account, for the
// Config.MaxEntries keys each dimension used most recently; its windows live
// in memory and reset on restart. Devices follow OWASP's device-cookie
// protocol (https://owasp.org/www-community/Slow_Down_Online_Guessing_Attacks_with_Device_Cookies):
// a signed-in browser's sealed cookie gives it its own failure bucket, so
// locking an account for untrusted clients leaves that browser working.
package ratelimit

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"sync"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/internal/warnlimit"
)

// Rate is a limit of Limit entries per sliding Window.
type Rate struct {
	Limit  int
	Window time.Duration
}

// Config configures a Limiter. Start from DefaultConfig and set Devices.
type Config struct {
	// Devices seals and opens device cookies. Required: the device protocol
	// has no off state. Pass a persisted ring so trusted devices survive a
	// restart; with access.NewEphemeralSealer() a restart makes every browser
	// untrusted until a sign-in by another method reissues its cookie.
	Devices *access.Sealer
	// Logger receives the eviction and unknown-address warnings; nil uses
	// slog.Default().
	Logger *slog.Logger
	// IP bounds failed attempts per IP key.
	IP Rate
	// Account bounds failures from untrusted clients per account.
	Account Rate
	// Device bounds failures per account and device cookie.
	Device Rate
	// Trusted bounds the sign-ins from the device cookies of one account,
	// over all its devices, successes included, keyed on the user ID the
	// cookie seals.
	Trusted Rate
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
// 20 per hour per account, 10 per hour per device, 10 sign-ins a minute
// per account from its device cookies, 60 requests per minute per IP, 20
// breach lookups per hour per proven account, an IPv6 /64 (RFC 6177),
// 10000 keys per dimension and a 5m prune.
// The account rate sits below account.FailureCap, so within one retained
// window untrusted clients add at most 20 an hour toward that lock.
// Devices is left nil for the caller to set.
func DefaultConfig() Config {
	return Config{
		IP:         Rate{Limit: 10, Window: 15 * time.Minute},
		Account:    Rate{Limit: 20, Window: time.Hour},
		Device:     Rate{Limit: 10, Window: time.Hour},
		Trusted:    Rate{Limit: 10, Window: time.Minute},
		Request:    Rate{Limit: 60, Window: time.Minute},
		Lookup:     Rate{Limit: 20, Window: time.Hour},
		IPv6Prefix: 64,
		MaxEntries: 10000,
		Prune:      5 * time.Minute,
	}
}

// The admin code route's rates are fixed, never configured: a granted
// cookie's device bucket, and an IP key's admin-code misses.
var (
	grantedRate   = Rate{Limit: 3, Window: time.Hour}
	adminCodeRate = Rate{Limit: 10, Window: 15 * time.Minute}
)

var (
	// ErrRefused is matched by every *RefusedError.
	ErrRefused = errors.New("ratelimit: too many attempts")
	// ErrConfigInvalid is matched by every *ConfigError.
	ErrConfigInvalid = errors.New("ratelimit: invalid config")
)

// RefusedError is a refused Attempt, Request, Lookup or AdminCodeMiss.
// Dimension is "ip", "account", "device", "granted_device", "request",
// "lookup" or "admin_code", whichever waits longest, and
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
	}{{"IP", c.IP}, {"Account", c.Account}, {"Device", c.Device}, {"Trusted", c.Trusted}, {"Request", c.Request}, {"Lookup", c.Lookup}}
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
	case c.Devices.IsZero():
		return &ConfigError{Field: "Devices"}
	}
	return nil
}

// Limiter admits attempts and requests. Build one with New; it is safe for
// concurrent use.
type Limiter struct {
	logger  *slog.Logger
	devices *access.Sealer
	now     func() time.Time
	cancel  context.CancelFunc
	done    chan struct{}
	ip      *dimension[netip.Addr]
	account *dimension[Account]
	device  *dimension[deviceKey]
	// granted is the device bucket of GrantedCookie's cookies.
	granted *dimension[deviceKey]
	trusted *dimension[int64]
	request *dimension[netip.Addr]
	lookup  *dimension[Account]
	// adminCode counts admin-code misses per IP key (AdminCodeMiss).
	adminCode *dimension[netip.Addr]
	// unknownWarn limits the WARN that the shared unknown IP key was used.
	unknownWarn warnlimit.Limiter
	prune       time.Duration
	ipv6Prefix  int
	maxEntries  int
	lastID      uint64
	mu          sync.Mutex // guards ip, account, device, granted, trusted, lookup, adminCode, lastID and each Reservation's settled
	// requestMu guards request alone, so a flood of Request calls
	// never queues sign-in admission behind its evictions.
	requestMu sync.Mutex
}

// New returns a Limiter whose prune goroutine runs until ctx ends or
// Shutdown. It refuses non-positive limits and windows, an IPv6Prefix
// outside 48 to 128, a non-positive MaxEntries or Prune, and a Devices that
// holds no key (access.Sealer.IsZero), each with *ConfigError naming the field.
func New(ctx context.Context, cfg Config) (*Limiter, error) { //nolint:gocritic // hugeParam: by-value Config is the public signature, so a caller passes an edited DefaultConfig() copy
	return newLimiter(ctx, &cfg, time.Now)
}

func newLimiter(ctx context.Context, cfg *Config, now func() time.Time) (*Limiter, error) {
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(ctx)
	l := &Limiter{
		logger:     cfg.Logger,
		devices:    cfg.Devices,
		now:        now,
		cancel:     cancel,
		done:       make(chan struct{}),
		prune:      cfg.Prune,
		ipv6Prefix: cfg.IPv6Prefix,
		maxEntries: cfg.MaxEntries,
	}
	l.unknownWarn.Now = now
	l.ip = newDimension[netip.Addr]("ip", cfg.IP, cfg.MaxEntries)
	l.account = newDimension[Account]("account", cfg.Account, cfg.MaxEntries)
	l.device = newDimension[deviceKey]("device", cfg.Device, cfg.MaxEntries)
	l.granted = newDimension[deviceKey]("granted_device", grantedRate, cfg.MaxEntries)
	l.trusted = newDimension[int64]("trusted", cfg.Trusted, cfg.MaxEntries)
	l.request = newDimension[netip.Addr]("request", cfg.Request, cfg.MaxEntries)
	l.lookup = newDimension[Account]("lookup", cfg.Lookup, cfg.MaxEntries)
	l.adminCode = newDimension[netip.Addr]("admin_code", adminCodeRate, cfg.MaxEntries)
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
	// Device is the device cookie as presented; zero when absent.
	Device access.Secret
	// Account is zero for an IP-only attempt (setup and token consumption).
	Account Account
	// OmitIP leaves the IP dimension out: IP is neither checked nor charged.
	// It is for a caller already holding a full session for Account (a
	// step-up, a current-password check), and needs an Account. A zero IP
	// without OmitIP is still the shared "unknown" key.
	OmitIP bool
	// MaskAccountLimit admits an attempt whose account window for untrusted
	// clients is full as a masked Reservation that charges the IP dimension
	// alone, so the answer never tells that others failed on the account.
	// It needs an Account and the IP dimension.
	MaskAccountLimit bool
	// Binding is the first step's Reservation.Binding for a later step of
	// its sign-in, so the step trusts Device only as the cookie Binding
	// trusts, and none after an untrusted one.
	Binding Binding
	// Generation is Account's stored device generation
	// (access.User.DeviceGeneration): only a device cookie sealed under it
	// is trusted.
	Generation uint64
}

var (
	errNoDimension    = errors.New("ratelimit: an Attempt with OmitIP needs an Account")
	errMaskDimensions = errors.New("ratelimit: an Attempt with MaskAccountLimit needs an Account and the IP dimension")
)

// Attempt reserves one failure slot in every applicable dimension under the
// lock and refuses with *RefusedError when any is full: the IP dimension
// unless OmitIP, then the device bucket for a valid device cookie of the
// attempt's account that its Binding admits, else the account's untrusted
// bucket, which admits a MaskAccountLimit attempt masked when full. An
// Attempt missing a dimension its flags need fails with another error. A
// reservation is a recorded failure until Succeed or Cancel, so an abandoned
// one never leaks a free attempt.
func (l *Limiter) Attempt(a Attempt) (*Reservation, error) { //nolint:gocritic // hugeParam: by-value Attempt is the public signature, built once per attempt
	switch {
	case a.OmitIP && a.Account.isZero():
		return nil, errNoDimension
	case a.MaskAccountLimit && (a.OmitIP || a.Account.isZero()):
		return nil, errMaskDimensions
	}
	if !a.OmitIP {
		l.warnUnknown(a.IP)
	}
	r := &Reservation{l: l, ip: a.IP.bucket(l.ipv6Prefix), account: a.Account, ipOmitted: a.OmitIP, binding: untrusting(a.Account, a.Generation)}
	if d, ok := l.openDevice(a.Account, a.Generation, a.Device, l.now()); ok && a.Binding.admits(a.Account, a.Generation, d) {
		r.binding = trusting(a.Account, a.Generation, d)
	}
	if err := l.reserve(r, a.MaskAccountLimit); err != nil {
		return nil, err
	}
	return r, nil
}

// reserve checks every dimension that applies to r under l.mu and, when
// none refuses, adds r's entry to each. With mask, a full untrusted account
// window refuses nothing: r becomes masked and keeps no account, so it
// charges the IP alone and a refusal never carries the account's wait.
func (l *Limiter) reserve(r *Reservation, mask bool) error {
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
	switch {
	case r.Trusted():
		dim := r.deviceDimension()
		refuse(dim.name, dim.check(r.deviceKey(), now))
	case !r.account.isZero():
		if wait := l.account.check(r.account, now); wait > 0 && mask {
			r.masked, r.account = true, Account{}
		} else {
			refuse(l.account.name, wait)
		}
	}
	if ref.RetryAfter > 0 {
		return &ref
	}
	l.lastID++
	r.id = l.lastID
	e := entry{at: now, id: r.id, pending: true}
	if !r.ipOmitted {
		l.ip.add(r.ip, e)
	}
	switch {
	case r.Trusted():
		r.deviceDimension().add(r.deviceKey(), e)
	case !r.account.isZero():
		l.account.add(r.account, e)
	}
	return nil
}

// KnownBrowser opens presented, a device cookie, and counts one sign-in in
// the Trusted window of the user it seals, before any store read, so a
// cookie's own lookup is bounded by its account's window. It answers that
// user ID and the device generation the cookie seals, which the caller
// compares with the user's stored one. ok is false, counting nothing, for a
// cookie that does not open now and past a full window: the caller then
// takes the request as a new device's, so a cookie that fills the window
// refuses no other browser.
func (l *Limiter) KnownBrowser(presented access.Secret) (userID int64, generation uint64, ok bool) {
	d, ok := l.openCookie(presented, l.now())
	if !ok {
		return 0, 0, false
	}
	userID, generation = d.userID, d.generation
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now() // read under the lock, as reserve does, so a window's entries stay in time order
	if l.trusted.check(userID, now) > 0 {
		return 0, 0, false
	}
	l.trusted.add(userID, entry{at: now})
	return userID, generation, true
}

// CheckIP refuses with *RefusedError when ip's failure window is full, and
// reserves nothing: a sign-in calls it before it reads the store for the
// typed name, so a client the IP dimension refuses costs no store read.
// The Attempt that follows checks the window again.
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

// AdminCodeMiss counts one admin-code miss from ip, refusing with
// *RefusedError when ip's window of adminCodeRate is full; a refused miss is
// not counted. The code route calls it for a miss only, so the window
// changes a miss's answer and never refuses a right code.
func (l *Limiter) AdminCodeMiss(ip IP) error {
	l.warnUnknown(ip)
	key := ip.bucket(l.ipv6Prefix)
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	if wait := l.adminCode.check(key, now); wait > 0 {
		return &RefusedError{Dimension: l.adminCode.name, RetryAfter: wait}
	}
	l.adminCode.add(key, entry{at: now})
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
	l.unknownWarn.Log(l.log(), "access/ratelimit: a request with no client address is counted on the one IP key every such request shares; if a proxy forwards your clients, make the app's client resolver trust it")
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
	l.device.prune(now)
	l.granted.prune(now)
	l.trusted.prune(now)
	l.lookup.prune(now)
	l.adminCode.prune(now)
	l.mu.Unlock()
	l.requestMu.Lock()
	defer l.requestMu.Unlock()
	l.request.prune(l.now())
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
	counts = append(counts, evicted{l.ip.name, l.ip.drain()}, evicted{l.account.name, l.account.drain()}, evicted{l.device.name, l.device.drain()}, evicted{l.granted.name, l.granted.drain()},
		evicted{l.trusted.name, l.trusted.drain()}, evicted{l.lookup.name, l.lookup.drain()}, evicted{l.adminCode.name, l.adminCode.drain()})
	l.mu.Unlock()
	l.requestMu.Lock()
	counts = append(counts, evicted{l.request.name, l.request.drain()})
	l.requestMu.Unlock()
	for _, c := range counts {
		if c.n > 0 {
			l.log().Warn("access/ratelimit: evicted keys at their limit; past max_entries keys a dimension forgets its least recently used keys, whose counts start over",
				"dimension", c.dim, "evicted", c.n, "max_entries", l.maxEntries)
		}
	}
}
