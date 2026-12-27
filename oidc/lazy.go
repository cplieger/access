package oidc

import (
	"context"
	"errors"
	"log/slog"
	"math/rand/v2"
	"sync"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/internal/errclass"
)

// The bounds of LazyProvider's wait after a failed build: the first is at
// most lazyFirstWait, each later one at most twice the last bound, never
// above lazyMaxWait.
const (
	lazyFirstWait = time.Second
	lazyMaxWait   = 5 * time.Minute
)

// LazyProvider builds a Provider in the background, so an app starts while
// its identity provider is down and single sign-on turns on once discovery
// answers. Pass its Current to Method.
type LazyProvider struct {
	provider *Provider
	err      error
	mu       sync.Mutex
}

// NewLazyProvider refuses a cfg that fails Validate, then calls NewProvider
// on one goroutine, at once and after each failure, until a build succeeds or
// ctx ends. The wait after a failure is drawn at random up to 1 s, then up to
// twice the last bound, never above 5 minutes (full jitter), and each
// failure logs a WARN to cfg.Logger naming the error's class, the status
// discovery answered and the wait. A failure is never kept as the provider.
func NewLazyProvider(ctx context.Context, cfg Config) (*LazyProvider, error) { //nolint:gocritic // hugeParam: by value, as NewProvider takes it
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	l := &LazyProvider{}
	go l.build(ctx, cfg)
	return l, nil
}

// Current answers the built provider, nil until a build succeeds.
func (l *LazyProvider) Current() *Provider {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.provider
}

// Err answers the last failed build's error, nil once a build succeeded or
// before the first one ends.
func (l *LazyProvider) Err() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.err
}

func (l *LazyProvider) build(ctx context.Context, cfg Config) { //nolint:gocritic // hugeParam: NewLazyProvider's copy, read on this goroutine alone
	for bound := lazyFirstWait; ; bound = min(2*bound, lazyMaxWait) {
		p, err := NewProvider(ctx, cfg)
		l.mu.Lock()
		l.provider, l.err = p, err
		l.mu.Unlock()
		if err == nil || ctx.Err() != nil {
			return
		}
		wait := rand.N(bound + 1) //nolint:gosec // G404: jitter spreads retries; nothing secret is drawn
		logger := cfg.Logger
		if logger == nil {
			logger = slog.Default()
		}
		attrs := []any{"issuer", cfg.IssuerURL, "retry_in", wait, "err_class", errclass.Of(err)}
		if de, ok := errors.AsType[*access.OIDCDiscoveryError](err); ok {
			attrs = append(attrs, "status", de.Status)
		}
		logger.Warn("access/oidc: building the provider failed; single sign-on stays off until a build succeeds", attrs...)
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}
