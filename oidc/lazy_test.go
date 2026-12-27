package oidc_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/oidc"
)

const discoveryPath = "/.well-known/openid-configuration"

// replayIdP answers discovery and the key set from the bodies an
// accesstest.IdP served, the first failures discovery requests with 503,
// and records when each discovery request came, on the bubble's clock.
type replayIdP struct {
	bodies   map[string][]byte
	at       []time.Time
	failures int
	mu       sync.Mutex
}

func (r *replayIdP) RoundTrip(req *http.Request) (*http.Response, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	status, body := http.StatusOK, r.bodies[req.URL.Path]
	if strings.HasSuffix(req.URL.Path, discoveryPath) {
		r.at = append(r.at, time.Now())
		if len(r.at) <= r.failures {
			status, body = http.StatusServiceUnavailable, nil
		}
	}
	return &http.Response{
		StatusCode: status, Header: http.Header{"Content-Type": {"application/json"}},
		Body: io.NopCloser(bytes.NewReader(body)), ContentLength: int64(len(body)), Request: req,
	}, nil
}

func (r *replayIdP) attempts() []time.Time {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]time.Time(nil), r.at...)
}

// lockedBuffer is a log sink the build goroutine writes while the test
// reads.
type lockedBuffer struct {
	b  bytes.Buffer
	mu sync.Mutex
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) lines() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Split(strings.TrimSpace(l.b.String()), "\n")
}

// lazyConfig is idp's configuration over a replayIdP failing failures
// discovery requests, with its warnings in the returned buffer.
func lazyConfig(t *testing.T, idp *accesstest.IdP, failures int) (oidc.Config, *replayIdP, *lockedBuffer) {
	t.Helper()
	bodies := map[string][]byte{}
	get := func(u string) []byte {
		resp, err := idp.Client().Get(u)
		if err != nil {
			t.Fatalf("GET %s: %v", u, err)
		}
		defer func() { _ = resp.Body.Close() }()
		b, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	doc := get(idp.Issuer() + discoveryPath)
	var d struct {
		JWKSURI string `json:"jwks_uri"`
	}
	if err := json.Unmarshal(doc, &d); err != nil {
		t.Fatal(err)
	}
	jwks := get(d.JWKSURI)
	for raw, body := range map[string][]byte{idp.Issuer() + discoveryPath: doc, d.JWKSURI: jwks} {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		bodies[u.Path] = body
	}
	rt := &replayIdP{bodies: bodies, failures: failures}
	logs := &lockedBuffer{}
	cfg := configFor(idp)
	cfg.HTTPClient = &http.Client{Transport: rt}
	cfg.Logger = slog.New(slog.NewTextHandler(logs, nil))
	return cfg, rt, logs
}

// The standard's rule 12.5 (a failed discovery is never cached and is
// retried with a bounded backoff) and "Exponential Backoff And Jitter"
// (AWS Architecture Blog, full jitter: each wait is random between 0 and
// the doubled bound). The first build runs at once; after the nth failure
// the wait is at most 2^(n-1) seconds; Current is nil and Err the failure
// until a build succeeds, then the provider, and nothing is built again.
func TestLazyProviderRetriesWithBackoff(t *testing.T) {
	idp := accesstest.NewIdP(t, accesstest.IdPOptions{})
	cfg, rt, logs := lazyConfig(t, idp, 3)
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		lp, err := oidc.NewLazyProvider(t.Context(), cfg)
		if err != nil {
			t.Fatalf("NewLazyProvider = %v", err)
		}
		synctest.Wait()
		if lp.Current() != nil {
			t.Fatal("Current after a failed first build = a provider, want nil")
		}
		if de, ok := errors.AsType[*access.OIDCDiscoveryError](lp.Err()); !ok || de.Status != http.StatusServiceUnavailable {
			t.Fatalf("Err after a failed first build = %v, want the 503 discovery error", lp.Err())
		}
		time.Sleep(8 * time.Second)
		synctest.Wait()
		p := lp.Current()
		if p == nil || p.Issuer() != idp.Issuer() || lp.Err() != nil {
			t.Fatalf("after three failures and 8 s: Current %v, Err %v; want the provider and nil", p, lp.Err())
		}
		at := rt.attempts()
		if len(at) != 4 || !at[0].Equal(start) {
			t.Fatalf("discovery requests at %v, want four, the first at the start %v", at, start)
		}
		for i := 1; i < len(at); i++ {
			if bound := time.Second << (i - 1); at[i].Sub(at[i-1]) > bound {
				t.Errorf("wait %d = %v, want at most %v", i, at[i].Sub(at[i-1]), bound)
			}
		}
		warns := logs.lines()
		if len(warns) != 3 {
			t.Fatalf("warnings = %q, want one per failed build", warns)
		}
		for _, w := range warns {
			if !strings.Contains(w, "level=WARN") || !strings.Contains(w, "status=503") || !strings.Contains(w, "retry_in=") {
				t.Errorf("warning %q, want a WARN naming the status and the wait", w)
			}
		}
		time.Sleep(time.Hour)
		synctest.Wait()
		if n := len(rt.attempts()); n != 4 || lp.Current() != p {
			t.Errorf("an hour after the build: %d discovery requests, Current %p; want 4 and the same provider %p", n, lp.Current(), p)
		}
	})
}

// "Exponential Backoff And Jitter" (AWS Architecture Blog): the doubled
// bound stops at its cap, here 5 minutes, and full jitter draws each wait
// at random under it, so the waits are not the bounds themselves.
func TestLazyProviderCeiling(t *testing.T) {
	idp := accesstest.NewIdP(t, accesstest.IdPOptions{})
	cfg, rt, _ := lazyConfig(t, idp, 1<<20)
	synctest.Test(t, func(t *testing.T) {
		if _, err := oidc.NewLazyProvider(t.Context(), cfg); err != nil {
			t.Fatalf("NewLazyProvider = %v", err)
		}
		time.Sleep(2 * time.Hour)
		synctest.Wait()
		at := rt.attempts()
		if len(at) < 15 {
			t.Fatalf("%d builds in 2 hours, want at least 15 under a 5-minute ceiling", len(at))
		}
		jittered := false
		for i := 1; i < len(at); i++ {
			wait, bound := at[i].Sub(at[i-1]), min(time.Second<<min(i-1, 20), 5*time.Minute)
			if wait > bound {
				t.Errorf("wait %d = %v, want at most %v", i, wait, bound)
			}
			jittered = jittered || wait != bound
		}
		if !jittered {
			t.Error("every wait equals its bound, want waits drawn at random under it")
		}
	})
}

// The build stops when the context ends: no request after it, the last
// failure kept, and the goroutine gone (synctest.Test returns only once
// every goroutine of the bubble has).
func TestLazyProviderStopsOnCancel(t *testing.T) {
	idp := accesstest.NewIdP(t, accesstest.IdPOptions{})
	cfg, rt, _ := lazyConfig(t, idp, 1<<20)
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		lp, err := oidc.NewLazyProvider(ctx, cfg)
		if err != nil {
			t.Fatalf("NewLazyProvider = %v", err)
		}
		time.Sleep(3 * time.Second)
		cancel()
		synctest.Wait()
		n := len(rt.attempts())
		time.Sleep(time.Hour)
		synctest.Wait()
		if got := len(rt.attempts()); got != n || lp.Current() != nil || lp.Err() == nil {
			t.Errorf("after the cancel: %d builds then %d, Current %v, Err %v; want no new build, nil and the last failure", n, got, lp.Current(), lp.Err())
		}
	})
}

// A configuration Validate refuses never builds, so it is answered at once
// with ErrConfigInvalid and nothing is requested.
func TestLazyProviderRefusesInvalidConfig(t *testing.T) {
	idp := accesstest.NewIdP(t, accesstest.IdPOptions{})
	cfg, rt, _ := lazyConfig(t, idp, 0)
	cfg.ClientID = ""
	synctest.Test(t, func(t *testing.T) {
		lp, err := oidc.NewLazyProvider(t.Context(), cfg)
		if !errors.Is(err, oidc.ErrConfigInvalid) || lp != nil {
			t.Fatalf("NewLazyProvider = %v, %v; want nil and ErrConfigInvalid", lp, err)
		}
		time.Sleep(time.Minute)
		synctest.Wait()
		if n := len(rt.attempts()); n != 0 {
			t.Errorf("%d discovery requests, want none", n)
		}
	})
}
