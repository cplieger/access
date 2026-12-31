package ratelimit

import (
	"net/netip"
	"time"

	"github.com/cplieger/access"
)

// The wrong password tries of new browsers that are free. The typed name counts, whether
// somebody holds it or not, so the answer never tells. No success clears a count: that
// would tell too.
var (
	typedRate = Rate{Limit: 3, Window: time.Hour}
	appRate   = Rate{Limit: 30, Window: 10 * time.Minute}
)

// freeOnIP is the free failures of an address, of any kind, in Config.IP's window.
const freeOnIP = 3

// taskRate bounds the tasks made for one address, and siteRate those for one IPv6 /48,
// which one host may hold whole.
var (
	taskRate = Rate{Limit: 60, Window: time.Minute}
	siteRate = Rate{Limit: 600, Window: time.Minute}
)

const siteBits = 48

// Suspect reports whether a new browser's password sign-in on typed, a [NameKey], needs a
// proof of work now: the name, the address or the whole app has had its free failures,
// tries still being checked included. A zero typed asks for the address and the app alone.
func (l *Limiter) Suspect(ip IP, typed Account) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.suspect(ip.bucket(l.ipv6Prefix), typed, l.now())
}

func (l *Limiter) suspect(ip netip.Addr, typed Account, now time.Time) bool {
	return l.ip.count(ip, now) >= freeOnIP ||
		l.app.check(struct{}{}, now) > 0 ||
		!typed.isZero() && l.typed.check(typed, now) > 0
}

// PasswordAttempt is [Limiter.Attempt] for a password sign-in in an app that asks for a
// proof of work after a few failures. typed is the NameKey of the name it was typed with,
// whoever holds it. While Suspect holds, a new browser's attempt that is not proved is
// refused with [access.ErrProofRequired] and counted nowhere. A known browser's counts on
// no name and never needs one.
func (l *Limiter) PasswordAttempt(a Attempt, typed Account, proved bool) (*Reservation, error) { //nolint:gocritic // hugeParam: Attempt's own form
	r, owes, err := l.attempt(&a, typed, proved)
	if owes {
		return nil, access.ErrProofRequired
	}
	return r, err
}

// Task counts one task made for ip, on its address and, where it is IPv6, on its /48, or
// refuses with *RefusedError. No other call shares these windows, so whoever fetches tasks
// keeps nobody at their address from another way to sign in.
func (l *Limiter) Task(ip IP) error {
	key, site := ip.bucket(l.ipv6Prefix), ip.bucket(siteBits)
	l.requestMu.Lock()
	defer l.requestMu.Unlock()
	now := l.now()
	wait := l.task.check(key, now)
	if ip.addr.Is6() {
		wait = max(wait, l.site.check(site, now))
	}
	if wait > 0 {
		return &RefusedError{Dimension: l.task.name, RetryAfter: wait}
	}
	l.task.add(key, entry{at: now})
	if ip.addr.Is6() {
		l.site.add(site, entry{at: now})
	}
	return nil
}
