package discovery

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/internal/errclass"
	"github.com/cplieger/access/oidc/internal/jwk"
	"github.com/cplieger/access/oidc/internal/jws"
)

const (
	// maxAge is how old the cached set grows before a verify that succeeds
	// from it refreshes it, which bounds how long a retired key verifies.
	maxAge = 24 * time.Hour
	// maxStale is how long after its last good fetch the set verifies at
	// all, so a key the provider withdrew during an outage stops verifying
	// (OpenID Connect Core 1.0 §10.1.1: a provider can withdraw a key at any
	// time). Fixed, not a setting.
	maxStale = 7 * 24 * time.Hour
	// gateInterval spaces refetch attempts, whatever starts them and
	// whatever their outcome, so unknown kids or a dead endpoint cost at
	// most one request a minute (PyJWT CVE-2026-48524, CVE-2026-101917).
	gateInterval = time.Minute
)

// ErrKeys is the error NewKeySet wraps when the fetched JWK Set is refused,
// past the body cap included, or holds no usable key.
var ErrKeys = errors.New("discovery: JWK Set refused")

// ErrKeysStale is Verify's answer while the cached set is older than
// maxStale and no refetch has replaced it.
var ErrKeysStale = errors.New("discovery: JWK Set not refreshed within its limit")

// KeySet is a provider's JWK Set, fetched from its jwks_uri and cached. A
// miss refetches, an aged set refreshes, and every refetch passes one gate
// and is shared by every verify that waits for it. It starts no goroutine
// that outlives a fetch, so it is never stopped.
type KeySet struct {
	// attempted is the last refetch attempt's time. NewKeySet's fetch
	// leaves it zero, so a key rotated just after start refetches at once.
	attempted time.Time
	cur       atomic.Pointer[snapshot]
	// pending is the in-flight refetch's done channel, nil when none runs.
	// It is set with attempted, and the refetch stores its set, clears it
	// and closes it in one mu section: a miss that finds it nil under mu
	// sees that set, and a start only while it is nil keeps two fetches
	// from racing their stores.
	pending chan struct{}
	client  *http.Client
	logger  *slog.Logger
	now     func() time.Time
	uri     string
	logURI  string
	algs    []jwk.Alg
	mu      sync.Mutex
}

type snapshot struct {
	fetched time.Time
	keys    jwk.Set
	// agedWarned is set by the one WARN that a refresh of this set failed
	// past maxAge.
	agedWarned atomic.Bool
}

// NewKeySet fetches doc.JWKSURI through a copy of client that follows no
// redirect; client's Timeout bounds every fetch. It fails with an
// *access.OIDCDiscoveryError or ErrKeys. now is the provider's clock, which the set's age and the gate
// read; logger, nil meaning slog.Default() at each call, receives the
// WARNs for a failed refetch and for two keys of one kid that fit one of
// doc.Algs.
func NewKeySet(ctx context.Context, client *http.Client, doc Document, now func() time.Time, logger *slog.Logger) (*KeySet, error) {
	k := &KeySet{client: client, logger: logger, now: now, uri: doc.JWKSURI, logURI: withoutQuery(doc.JWKSURI), algs: slices.Clone(doc.Algs)}
	s, err := k.fetch(ctx)
	if err != nil {
		return nil, err
	}
	k.cur.Store(s)
	return k, nil
}

// Verify returns t's payload under the first key of the set that fits it
// and verifies its signature (jws.Token.Verify), refetching the set once,
// through the gate, on a miss. It returns ErrKeysStale while the set's last
// good fetch is maxStale or more ago and no refetch the gate lets through
// replaces it, jws.ErrNoKey when no key verifies, or ctx's error when ctx
// ends while it waits.
func (k *KeySet) Verify(ctx context.Context, t *jws.Token) ([]byte, error) {
	seen, err := k.renew(ctx, k.cur.Load())
	if err != nil {
		return nil, err
	}
	if p, err := t.Verify(seen.keys); err == nil {
		k.refreshIfAged(ctx, seen.fetched)
		return p, nil
	}
	for {
		newer, wait := k.afterMiss(ctx, seen)
		switch {
		case newer != nil:
			if p, err := t.Verify(newer.keys); err == nil {
				return p, nil
			}
			seen = newer
		case wait != nil:
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-wait:
			}
			return t.Verify(k.cur.Load().keys)
		default:
			return nil, jws.ErrNoKey
		}
	}
}

// renew returns seen while it is fresher than maxStale, else the set a
// refetch brings: one stored since seen, the one in flight, or one the gate
// lets start.
func (k *KeySet) renew(ctx context.Context, seen *snapshot) (*snapshot, error) {
	for k.stale(seen) {
		newer, wait := k.afterMiss(ctx, seen)
		switch {
		case newer != nil:
			seen = newer
		case wait != nil:
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-wait:
			}
			seen = k.cur.Load()
		default:
			return nil, ErrKeysStale
		}
	}
	return seen, nil
}

// stale reports a set fetched maxStale or more ago. Unlike due, a clock
// that reads before the fetch never makes it stale, so a step back cannot
// refuse every sign-in.
func (k *KeySet) stale(s *snapshot) bool { return k.now().Sub(s.fetched) >= maxStale }

// afterMiss decides what a miss under seen does next, in this order: a set
// stored since seen is returned to re-verify against; the refetch in
// flight, whatever started it, is waited on through its done channel;
// otherwise an open gate starts one. Both nil means the miss is final.
func (k *KeySet) afterMiss(ctx context.Context, seen *snapshot) (newer *snapshot, wait <-chan struct{}) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if cur := k.cur.Load(); cur != seen {
		return cur, nil
	}
	if k.pending != nil {
		return nil, k.pending
	}
	now := k.now()
	if !due(now, k.attempted, gateInterval) {
		return nil, nil
	}
	return nil, k.start(ctx, now)
}

// refreshIfAged starts a refetch, not waited for, when a set fetched at
// fetched is due its refresh, none is in flight and the gate is open.
func (k *KeySet) refreshIfAged(ctx context.Context, fetched time.Time) {
	now := k.now()
	if !due(now, fetched, maxAge) {
		return
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.pending == nil && due(now, k.attempted, gateInterval) {
		k.start(ctx, now)
	}
}

// start begins the one refetch, with k.mu held and k.pending nil, and
// returns its done channel, closed once the set it fetched is stored or
// the fetch failed.
func (k *KeySet) start(ctx context.Context, now time.Time) <-chan struct{} {
	done := make(chan struct{})
	k.attempted, k.pending = now, done
	go k.refetch(context.WithoutCancel(ctx), done)
	return done
}

// refetch runs under a context the waiter that started it cannot cancel,
// so its leaving fails no other waiter; the client's Timeout bounds it.
func (k *KeySet) refetch(ctx context.Context, done chan struct{}) {
	s, err := k.fetch(ctx)
	switch cur := k.cur.Load(); {
	case err == nil:
	case k.stale(cur):
		k.log().Warn("access/oidc: JWKS refetch failed and the cached key set is 7 days or more past its last good fetch; sign-ins through the provider are refused until a fetch succeeds", append([]any{"jwks", k.logURI, "fetched", cur.fetched}, failure(err)...)...)
	default:
		k.log().Warn("access/oidc: JWKS refetch failed; the cached key set stays in use", append([]any{"jwks", k.logURI}, failure(err)...)...)
		k.warnAged(cur)
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if err == nil {
		k.cur.Store(s)
	}
	k.pending = nil
	close(done)
}

// failure is the attributes a refetch WARN names err by: its class and, for
// a fetch that got no usable answer, the answer's status.
func failure(err error) []any {
	attrs := []any{"err_class", errclass.Of(err)}
	if de, ok := errors.AsType[*access.OIDCDiscoveryError](err); ok {
		attrs = append(attrs, "status", de.Status)
	}
	return attrs
}

// warnAged WARNs, once per set, that a refresh of s failed while s is older
// than maxAge, so keys the provider may have withdrawn still verify.
func (k *KeySet) warnAged(s *snapshot) {
	if k.now().Sub(s.fetched) >= maxAge && s.agedWarned.CompareAndSwap(false, true) {
		k.log().Warn("access/oidc: verifying from a JWKS key set older than 24 hours; its refresh failed, and from 7 days after its last good fetch no sign-in through the provider is accepted", "jwks", k.logURI, "fetched", s.fetched)
	}
}

func (k *KeySet) fetch(ctx context.Context) (*snapshot, error) {
	body, err := get(ctx, k.client, k.uri)
	if err != nil {
		return nil, refusedPastCap(ErrKeys, err)
	}
	keys, err := jwk.Parse(body)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrKeys, err)
	}
	if keys.Len() == 0 {
		return nil, fmt.Errorf("%w: no usable key", ErrKeys)
	}
	for _, kid := range k.sharedKIDs(keys) {
		k.log().Warn("access/oidc: two JWKS keys share a kid and fit one algorithm; both are tried", "jwks", k.logURI, "kid", kid)
	}
	return &snapshot{keys: keys, fetched: k.now()}, nil
}

// sharedKIDs is each kid two keys carry while both fit one of the
// provider's rows (RFC 7517 §4.5 allows a shared kid).
func (k *KeySet) sharedKIDs(keys jwk.Set) []string {
	all := slices.Collect(keys.All())
	var kids []string
	for i, a := range all {
		kid, ok := a.KeyID()
		if !ok || slices.Contains(kids, kid) {
			continue
		}
		if slices.ContainsFunc(all[i+1:], func(b jwk.Key) bool {
			other, ok := b.KeyID()
			return ok && other == kid && k.fitTogether(a, b)
		}) {
			kids = append(kids, kid)
		}
	}
	return kids
}

func (k *KeySet) fitTogether(a, b jwk.Key) bool {
	return slices.ContainsFunc(k.algs, func(alg jwk.Alg) bool { return a.Fits(alg) && b.Fits(alg) })
}

func (k *KeySet) log() *slog.Logger {
	if k.logger != nil {
		return k.logger
	}
	return slog.Default()
}

// due reports whether interval has passed since then, or now reads before
// then: the provider's clock may carry no monotonic reading, so a clock
// that steps back opens the age and the gate rather than shutting them for
// the length of the step.
func due(now, then time.Time, interval time.Duration) bool {
	return now.Sub(then) >= interval || now.Before(then)
}

// withoutQuery is the URL a WARN names: a jwks_uri's query may carry a
// secret.
func withoutQuery(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return (&url.URL{Scheme: u.Scheme, Host: u.Host, Path: u.Path}).String()
}
