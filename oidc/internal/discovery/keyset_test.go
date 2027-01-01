package discovery_test

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/oidc/internal/bodycap"
	"github.com/cplieger/access/oidc/internal/discovery"
	"github.com/cplieger/access/oidc/internal/jwk"
	"github.com/cplieger/access/oidc/internal/jws"
)

// The two intervals of docs/oidc-checks.md "The key cache": a cached set is
// refreshed once it is 24 hours old, and refetch attempts are at least 60
// seconds apart.
const (
	maxAge = 24 * time.Hour
	gate   = 60 * time.Second
)

// docs/oidc-checks.md "The key cache": the key set is fetched when the provider is
// built, which fails when the JWKS cannot be fetched (Discovery 1.0 §4.2:
// only a 200 answer is read) or holds no usable key (RFC 7517 §5 skips the
// rest).
func TestNewKeySet_Refusals(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		want  error
		reply reply
	}{
		"500":                {access.ErrOIDCDiscovery, reply{status: 500, body: `{"keys":[]}`}},
		"404":                {access.ErrOIDCDiscovery, reply{status: 404}},
		"204":                {access.ErrOIDCDiscovery, reply{status: 204}},
		"transport error":    {access.ErrOIDCDiscovery, reply{err: errors.New("dial refused")}},
		"body read error":    {access.ErrOIDCDiscovery, reply{status: 200, cutBody: true}},
		"not JSON":           {discovery.ErrKeys, reply{status: 200, body: "<html>"}},
		"no keys member":     {discovery.ErrKeys, reply{status: 200, body: `{}`}},
		"empty set":          {discovery.ErrKeys, reply{status: 200, body: `{"keys":[]}`}},
		"no usable key":      {discovery.ErrKeys, reply{status: 200, body: octOnly}},
		"a private EC key":   {discovery.ErrKeys, reply{status: 200, body: jsonText(map[string]any{"keys": []any{map[string]any{"kty": "EC", "crv": "P-256", "x": "AA", "y": "AA", "d": "AA"}}})}},
		"redirect":           {access.ErrOIDCDiscovery, reply{location: jwksURI}},
		"redirect to http":   {access.ErrOIDCDiscovery, reply{location: "http://idp.example/jwks"}},
		"redirect elsewhere": {access.ErrOIDCDiscovery, reply{location: "https://attacker.example/jwks"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			idp := &jwksIdP{}
			idp.serve(tc.reply)
			ks, err := discovery.NewKeySet(t.Context(), idp.client(), testIssuer, discovery.Document{JWKSURI: jwksURI, Algs: testAlgs}, newClock().now, slog.New(&logSink{}))
			if ks != nil || !errors.Is(err, tc.want) {
				t.Fatalf("NewKeySet = %v, %v; want nil, %v", ks, err, tc.want)
			}
			if errors.Is(err, access.ErrOIDCDiscovery) == errors.Is(err, discovery.ErrKeys) || errors.Is(err, discovery.ErrDocument) {
				t.Errorf("NewKeySet = %v, want exactly one of ErrOIDCDiscovery and ErrKeys", err)
			}
			if got := idp.requests(); got != 1 {
				t.Errorf("the JWKS saw %d requests, want 1: a redirect is never followed", got)
			}
		})
	}
}

// A JWK Set over the body cap is one the provider published
// and access refuses, so it is a refused set, never a failed fetch, while
// one at the cap is read whole.
func TestNewKeySet_BodyPastCap(t *testing.T) {
	t.Parallel()
	set := jsonText(map[string]any{"keys": []any{ecSigner(t, "a").jwk(t)}})
	build := func(size int) error {
		idp := &jwksIdP{}
		idp.serve(reply{status: http.StatusOK, body: string(padded([]byte(set), size))})
		client := &http.Client{Transport: bodycap.Transport{Next: idp}, Timeout: 10 * time.Second}
		_, err := discovery.NewKeySet(t.Context(), client, testIssuer, discovery.Document{JWKSURI: jwksURI, Algs: testAlgs}, newClock().now, slog.New(&logSink{}))
		return err
	}
	if err := build(bodycap.MaxBytes); err != nil {
		t.Errorf("a set of exactly the cap: NewKeySet = %v, want nil", err)
	}
	err := build(bodycap.MaxBytes + 1)
	if !errors.Is(err, discovery.ErrKeys) || errors.Is(err, access.ErrOIDCDiscovery) || !errors.Is(err, bodycap.ErrTooLarge) {
		t.Errorf("a set one byte past the cap: NewKeySet = %v, want ErrKeys alone, wrapping bodycap.ErrTooLarge", err)
	}
}

// octOnly is a JWK Set whose one key is symmetric, which RFC 7517 §5 has
// skipped, so it holds no usable key.
var octOnly = jsonText(map[string]any{"keys": []any{map[string]any{"kty": "oct", "k": "c2VjcmV0"}}})

// docs/oidc-checks.md "Outbound calls": the fetch ends within the client's
// timeout, so a JWKS that never answers fails construction after 10 seconds.
func TestNewKeySet_HangingJWKS(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		idp := newJWKSIdP(t)
		release := idp.holdRequests()
		defer release()
		start := time.Now()
		ks, err := discovery.NewKeySet(t.Context(), idp.client(), testIssuer, discovery.Document{JWKSURI: jwksURI, Algs: testAlgs}, newClock().now, slog.New(&logSink{}))
		if ks != nil || !errors.Is(err, access.ErrOIDCDiscovery) {
			t.Fatalf("NewKeySet = %v, %v; want nil, ErrOIDCDiscovery", ks, err)
		}
		if waited := time.Since(start); waited != 10*time.Second {
			t.Errorf("NewKeySet waited %v, want the client's 10s timeout", waited)
		}
	})
}

// A fetch error never carries the jwks_uri, whose query may hold a secret
// (net/http's *url.Error prints the request URL).
func TestNewKeySet_ErrorOmitsURL(t *testing.T) {
	t.Parallel()
	idp := &jwksIdP{}
	idp.serve(reply{err: errors.New("dial refused")})
	_, err := discovery.NewKeySet(t.Context(), idp.client(), testIssuer, discovery.Document{JWKSURI: jwksURI + "?sig=query-secret", Algs: testAlgs}, newClock().now, slog.New(&logSink{}))
	if !errors.Is(err, access.ErrOIDCDiscovery) || strings.Contains(err.Error(), "query-secret") {
		t.Fatalf("NewKeySet = %v; want ErrOIDCDiscovery without the URL's query", err)
	}
}

// docs/oidc-checks.md "Outbound calls": every JWKS request, the first included,
// sends Cache-Control: no-cache, so a caching intermediary cannot pin a
// stale set (RFC 9111 §5.2.1.4).
func TestKeySet_NoCache(t *testing.T) {
	t.Parallel()
	a, b := ecSigner(t, "a"), ecSigner(t, "b")
	f := newFixture(t, a)
	f.idp.publish(t, a, b)
	f.verifies(t, b)
	headers := f.idp.requestHeaders()
	if len(headers) != 2 {
		t.Fatalf("the JWKS saw %d requests, want 2", len(headers))
	}
	for i, h := range headers {
		if got := h.Values("Cache-Control"); !reflect.DeepEqual(got, []string{"no-cache"}) {
			t.Errorf("request %d: Cache-Control = %q, want [no-cache]", i, got)
		}
	}
}

// OpenID Connect Core 1.0 §10.1.1: a provider rotates by publishing a new
// kid, so a token under a kid the cache lacks is a miss that refetches
// once and verifies (docs/oidc-checks.md "Parsing a token" step 6).
func TestKeySet_MissRefetches(t *testing.T) {
	t.Parallel()
	t.Run("new kid", func(t *testing.T) {
		t.Parallel()
		a, b := ecSigner(t, "a"), ecSigner(t, "b")
		f := newFixture(t, a)
		f.idp.publish(t, a, b)
		f.verifies(t, b)
		f.wantRequests(t, 2)
		f.verifies(t, b)
		f.wantRequests(t, 2)
	})
	t.Run("new material under the same kid", func(t *testing.T) {
		t.Parallel()
		old, replaced := ecSigner(t, "k"), ecSigner(t, "k")
		f := newFixture(t, old)
		f.idp.publish(t, replaced)
		f.verifies(t, replaced)
		f.wantRequests(t, 2)
	})
	t.Run("new algorithm under the same kid", func(t *testing.T) {
		t.Parallel()
		old, replaced := ecSigner(t, "k"), edSigner(t, "k")
		f := newFixture(t, old)
		f.idp.publish(t, replaced)
		f.verifies(t, replaced)
		f.wantRequests(t, 2)
	})
	t.Run("the refetched set still lacks the kid", func(t *testing.T) {
		t.Parallel()
		a, b := ecSigner(t, "a"), ecSigner(t, "b")
		f := newFixture(t, a)
		f.misses(t, b)
		f.wantRequests(t, 2)
		f.idp.publish(t, a, b)
		f.clock.advance(gate - time.Second)
		f.misses(t, b)
		f.wantRequests(t, 2)
	})
}

// docs/oidc-checks.md "The key cache"; PyJWT CVE-2026-48524, CVE-2026-101917: at
// most one refetch attempt per 60 seconds of Config.Now, and NewKeySet's own
// fetch does not start the gate.
func TestKeySet_Gate(t *testing.T) {
	t.Parallel()
	a, b, c := ecSigner(t, "a"), ecSigner(t, "b"), ecSigner(t, "c")
	f := newFixture(t, a)
	f.clock.advance(time.Second)
	f.idp.publish(t, b)
	f.verifies(t, b)
	f.wantRequests(t, 2)

	f.idp.publish(t, c)
	f.clock.advance(59 * time.Second)
	f.misses(t, c)
	f.wantRequests(t, 2)
	f.clock.advance(2 * time.Second)
	f.verifies(t, c)
	f.wantRequests(t, 3)

	d := ecSigner(t, "d")
	f.idp.publish(t, d)
	f.clock.advance(gate)
	f.verifies(t, d)
	f.wantRequests(t, 4)
}

// PyJWT CVE-2026-48524, CVE-2026-101917: a stream of tokens under unknown
// kids costs at most one JWKS request per 60 seconds.
func TestKeySet_UnknownKIDAmplification(t *testing.T) {
	t.Parallel()
	a := ecSigner(t, "a")
	f := newFixture(t, a)
	unknown := ecSigner(t, "unknown").token(t)
	for range 1000 {
		if _, err := f.keys.Verify(t.Context(), unknown); !errors.Is(err, jws.ErrNoKey) {
			t.Fatalf("Verify = %v, want ErrNoKey", err)
		}
		f.clock.advance(50 * time.Millisecond)
	}
	f.wantRequests(t, 2)
}

// docs/oidc-checks.md "The key cache"; PyJWT CVE-2026-48524, CVE-2026-101917: a dead
// JWKS endpoint costs one attempt a minute, and a miss while the gate is shut
// answers at once, without the network.
func TestKeySet_DeadEndpoint(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		a, b := ecSigner(t, "a"), ecSigner(t, "b")
		f := newFixture(t, a)
		release := f.idp.holdRequests()
		defer release()

		start := time.Now()
		f.refetchFails(t, b, access.ErrOIDCDiscovery)
		if waited := time.Since(start); waited != 10*time.Second {
			t.Errorf("the gated miss waited %v, want the client's 10s timeout", waited)
		}
		f.wantRequests(t, 2)

		f.clock.advance(time.Second)
		start = time.Now()
		f.refetchFails(t, b, access.ErrOIDCDiscovery) // the last attempt's failure
		if waited := time.Since(start); waited != 0 {
			t.Errorf("a miss in the shut window waited %v, want 0", waited)
		}
		f.wantRequests(t, 2)

		f.clock.advance(gate)
		f.refetchFails(t, b, access.ErrOIDCDiscovery)
		f.wantRequests(t, 3)
		f.verifies(t, a)
	})
}

// docs/oidc-checks.md "The key cache": a verify that succeeds from a set whose age
// is due starts one refresh and does not wait for it.
func TestKeySet_AgeRefresh(t *testing.T) {
	t.Parallel()
	t.Run("boundary", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			a := ecSigner(t, "a")
			f := newFixture(t, a)
			f.clock.advance(maxAge - time.Second)
			f.verifies(t, a)
			synctest.Wait()
			f.wantRequests(t, 1)
			f.clock.advance(time.Second)
			f.verifies(t, a)
			synctest.Wait()
			f.wantRequests(t, 2)
			f.verifies(t, a)
			synctest.Wait()
			f.wantRequests(t, 2)
		})
	})
	t.Run("hanging JWKS", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			a := ecSigner(t, "a")
			f := newFixture(t, a)
			release := f.idp.holdRequests()
			defer release()
			f.clock.advance(maxAge)
			start := time.Now()
			f.verifies(t, a)
			synctest.Wait()
			f.wantRequests(t, 2)
			f.clock.advance(time.Second)
			f.verifies(t, a)
			synctest.Wait()
			f.wantRequests(t, 2)
			if waited := time.Since(start); waited != 0 {
				t.Errorf("the age-due verifies waited %v, want 0", waited)
			}
		})
	})
	t.Run("new kid on an aged set", func(t *testing.T) {
		t.Parallel()
		a, b := ecSigner(t, "a"), ecSigner(t, "b")
		f := newFixture(t, a)
		f.clock.advance(maxAge)
		f.idp.publish(t, a, b)
		f.verifies(t, b)
		f.wantRequests(t, 2)
	})
}

// docs/oidc-checks.md "The key cache": a miss while a refetch is in flight joins it,
// whatever started it, and verifies with the key it brings.
func TestKeySet_MissJoinsAgeRefresh(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		a, b := ecSigner(t, "a"), ecSigner(t, "b")
		f := newFixture(t, a)
		release := f.idp.holdRequests()
		f.clock.advance(maxAge)
		f.verifies(t, a)
		synctest.Wait()
		f.wantRequests(t, 2)

		f.idp.publish(t, a, b)
		done := make(chan error)
		go func() {
			_, err := f.keys.Verify(t.Context(), b.token(t))
			done <- err
		}()
		synctest.Wait()
		release()
		if err := <-done; err != nil {
			t.Fatalf("the joined miss = %v, want the payload", err)
		}
		f.wantRequests(t, 2)
	})
}

// docs/oidc-checks.md "The key cache": concurrent misses share one fetch.
func TestKeySet_ConcurrentMisses(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		a, b := ecSigner(t, "a"), ecSigner(t, "b")
		f := newFixture(t, a)
		release := f.idp.holdRequests()
		f.idp.publish(t, a, b)
		tok := b.token(t)
		errs := make(chan error, 10)
		for range 10 {
			go func() {
				_, err := f.keys.Verify(t.Context(), tok)
				errs <- err
			}()
		}
		synctest.Wait()
		release()
		for range 10 {
			if err := <-errs; err != nil {
				t.Errorf("a coalesced miss = %v, want the payload", err)
			}
		}
		f.wantRequests(t, 2)
	})
}

// docs/oidc-checks.md "The key cache": the fetch runs under context.WithoutCancel,
// so the first waiter leaving fails only itself, and the second waiter
// verifies from the same fetch.
func TestKeySet_CancelledFirstWaiter(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		a, b := ecSigner(t, "a"), ecSigner(t, "b")
		f := newFixture(t, a)
		release := f.idp.holdRequests()
		f.idp.publish(t, a, b)
		tok := b.token(t)

		ctx, cancel := context.WithCancel(t.Context())
		first := make(chan error)
		go func() {
			_, err := f.keys.Verify(ctx, tok)
			first <- err
		}()
		synctest.Wait()
		second := make(chan error)
		go func() {
			_, err := f.keys.Verify(t.Context(), tok)
			second <- err
		}()
		synctest.Wait()
		cancel()
		if err := <-first; !errors.Is(err, context.Canceled) {
			t.Errorf("the cancelled first waiter = %v, want context.Canceled", err)
		}
		release()
		if err := <-second; err != nil {
			t.Errorf("the second waiter = %v, want the payload", err)
		}
		f.wantRequests(t, 2)
	})
}

// docs/oidc-checks.md "The key cache": Config.Now may step back, so the gate and the
// age both open when now reads before the last attempt or the fetch.
func TestKeySet_ClockStepsBack(t *testing.T) {
	t.Parallel()
	t.Run("gate", func(t *testing.T) {
		t.Parallel()
		a, b, c := ecSigner(t, "a"), ecSigner(t, "b"), ecSigner(t, "c")
		f := newFixture(t, a)
		f.idp.publish(t, b)
		f.verifies(t, b)
		f.wantRequests(t, 2)
		f.idp.publish(t, c)
		f.clock.advance(-time.Hour)
		f.verifies(t, c)
		f.wantRequests(t, 3)
	})
	t.Run("age", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			a := ecSigner(t, "a")
			f := newFixture(t, a)
			f.clock.advance(-time.Hour)
			f.verifies(t, a)
			synctest.Wait()
			f.wantRequests(t, 2)
		})
	})
	// One fetch at a time (docs/oidc-checks.md "The key cache"): a step back while
	// the age refresh is in flight opens the age and the gate, and starts no
	// second fetch.
	t.Run("refresh in flight", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			a := ecSigner(t, "a")
			f := newFixture(t, a)
			release := f.idp.holdRequests()
			f.clock.advance(maxAge)
			f.verifies(t, a)
			synctest.Wait()
			f.wantRequests(t, 2)
			f.clock.advance(-2 * maxAge)
			f.verifies(t, a)
			synctest.Wait()
			f.wantRequests(t, 2)
			release()
			synctest.Wait()
		})
	})
}

// docs/oidc-checks.md "The key cache": a failed refetch keeps the last good set and
// logs one WARN, and the miss that waited for it answers the refetch's
// error: ErrOIDCDiscovery for a provider that could not be reached
// (OpenID Connect Discovery 1.0 section 4.2), ErrKeys for a set it refuses
// (RFC 7517 section 5).
func TestKeySet_FailedRefetchKeepsSet(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		want  error
		reply reply
	}{
		"500":             {access.ErrOIDCDiscovery, reply{status: 500}},
		"redirect":        {access.ErrOIDCDiscovery, reply{location: jwksURI}},
		"transport error": {access.ErrOIDCDiscovery, reply{err: errors.New("dial refused")}},
		"body read error": {access.ErrOIDCDiscovery, reply{status: 200, cutBody: true}},
		"not JSON":        {discovery.ErrKeys, reply{status: 200, body: "{"}},
		"no usable key":   {discovery.ErrKeys, reply{status: 200, body: octOnly}},
		"a private key":   {discovery.ErrKeys, reply{status: 200, body: jsonText(map[string]any{"keys": []any{map[string]any{"kty": "OKP", "crv": "Ed25519", "x": "AA", "d": "AA"}}})}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			a, b := ecSigner(t, "a"), ecSigner(t, "b")
			f := newFixture(t, a)
			f.idp.serve(tc.reply)
			f.refetchFails(t, b, tc.want)
			f.wantRequests(t, 2)
			f.verifies(t, a)
			if got := f.log.warns(); len(got) != 1 {
				t.Errorf("WARNs = %q, want one", got)
			}
		})
	}
}

// The security standard's rule 10.2 and the OWASP Logging Cheat Sheet,
// "Data to exclude": no key-set WARN holds a URL from the provider's
// document, whose path or query may carry a tenant secret, or a kid, the
// provider's own text (RFC 7517 section 4.5). Each names the configured
// issuer, a refetch's failure by error_type and status, and a shared kid by
// its length.
func TestKeySetWarningsNameNoURL(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		const secretKID = "tenant-secret-kid"
		first, second, a, b := ecSigner(t, secretKID), ecSigner(t, secretKID), ecSigner(t, "a"), ecSigner(t, "b")
		idp := newJWKSIdP(t, first, second, a)
		sink, clk := &logSink{}, newClock()
		ks, err := discovery.NewKeySet(t.Context(), idp.client(), testIssuer, discovery.Document{JWKSURI: "https://idp.test/t0ken-in-path/jwks?k=v", Algs: testAlgs}, clk.now, slog.New(sink))
		if err != nil {
			t.Fatalf("NewKeySet = %v", err)
		}
		f := &fixture{idp: idp, clock: clk, log: sink, keys: ks}
		idp.serve(reply{status: http.StatusServiceUnavailable})
		_, _ = ks.Verify(t.Context(), b.token(t))
		clk.advance(maxAge)
		f.verifies(t, a)
		synctest.Wait()
		clk.advance(7 * 24 * time.Hour)
		_, _ = ks.Verify(t.Context(), a.token(t))

		recs := sink.warnAttrs()
		if len(recs) != 5 {
			t.Fatalf("WARNs = %q, want five: the shared kid, three failed refetches, the aged set", sink.warns())
		}
		for _, attrs := range recs {
			if attrs["issuer"] != testIssuer {
				t.Errorf("WARN %v: issuer = %q, want %q", attrs, attrs["issuer"], testIssuer)
			}
			for key, v := range attrs {
				for _, secret := range []string{"t0ken-in-path", "jwks", secretKID} {
					if strings.Contains(key, secret) || strings.Contains(v, secret) {
						t.Errorf("WARN %v: %s=%q holds %q", attrs, key, v, secret)
					}
				}
			}
			switch {
			case strings.Contains(attrs["msg"], "access.oidc.keys_ambiguous"):
				if attrs["kid_length"] != fmt.Sprint(len(secretKID)) {
					t.Errorf("shared-kid WARN %v, want kid_length %d", attrs, len(secretKID))
				}
			case strings.Contains(attrs["msg"], "access.oidc.keys_fetch_failed"):
				if attrs["status"] != "503" || attrs["error_type"] == "" {
					t.Errorf("refetch WARN %v, want status 503 and an error_type", attrs)
				}
			}
		}
	})
}

// Config.Logger's nil means slog.Default() when the WARN is written.
func TestKeySet_NilLoggerUsesDefault(t *testing.T) {
	a, b := ecSigner(t, "a"), ecSigner(t, "b")
	idp := newJWKSIdP(t, a)
	ks, err := discovery.NewKeySet(t.Context(), idp.client(), testIssuer, discovery.Document{JWKSURI: jwksURI, Algs: testAlgs}, newClock().now, nil)
	if err != nil {
		t.Fatalf("NewKeySet = %v", err)
	}
	sink := &logSink{}
	prev := slog.Default()
	slog.SetDefault(slog.New(sink))
	t.Cleanup(func() { slog.SetDefault(prev) })
	idp.serve(reply{status: 500})
	if _, err := ks.Verify(t.Context(), b.token(t)); !errors.Is(err, access.ErrOIDCDiscovery) {
		t.Fatalf("Verify = %v, want ErrOIDCDiscovery", err)
	}
	if got := sink.warns(); len(got) != 1 {
		t.Errorf("slog.Default() WARNs = %q, want one", got)
	}
}

// RFC 7517 §4.5: two keys may share a kid. When both fit one of the
// provider's algorithms both are tried, and the fetch logs a WARN; keys
// of different types sharing a kid are told apart by the header's alg.
func TestKeySet_SharedKID(t *testing.T) {
	t.Parallel()
	t.Run("one algorithm", func(t *testing.T) {
		t.Parallel()
		first, second := ecSigner(t, "k"), ecSigner(t, "k")
		f := newFixture(t, first, second)
		if got := f.log.warns(); len(got) != 1 || !strings.Contains(got[0], "kid_length=1") {
			t.Errorf("WARNs = %q, want one naming the kid's length", got)
		}
		f.verifies(t, second)
		f.verifies(t, first)
		f.wantRequests(t, 1)
	})
	t.Run("different algorithms", func(t *testing.T) {
		t.Parallel()
		ec, ed := ecSigner(t, "k"), edSigner(t, "k")
		f := newFixture(t, ec, ed)
		if got := f.log.warns(); len(got) != 0 {
			t.Errorf("WARNs = %q, want none", got)
		}
		f.verifies(t, ec)
		f.verifies(t, ed)
		f.wantRequests(t, 1)
	})
	t.Run("an algorithm outside the provider's set", func(t *testing.T) {
		t.Parallel()
		first, second := ecSigner(t, "k"), ecSigner(t, "k")
		idp := newJWKSIdP(t, first, second)
		sink := &logSink{}
		_, err := discovery.NewKeySet(t.Context(), idp.client(), testIssuer, discovery.Document{JWKSURI: jwksURI, Algs: []jwk.Alg{jwk.EdDSA}}, newClock().now, slog.New(sink))
		if err != nil {
			t.Fatalf("NewKeySet = %v", err)
		}
		if got := sink.warns(); len(got) != 0 {
			t.Errorf("WARNs = %q, want none: no accepted token can name both keys", got)
		}
	})
}

// docs/oidc-checks.md "The key cache" and OpenID Connect Core 1.0 §10.1.1: a key the
// provider retires verifies from the cache until the first successful refetch
// after the age is due, or an earlier miss's refetch; a failed refresh keeps
// it.
func TestKeySet_RetiredKey(t *testing.T) {
	t.Parallel()
	t.Run("age refresh drops it", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			a, b := ecSigner(t, "a"), ecSigner(t, "b")
			f := newFixture(t, a)
			f.idp.publish(t, b)
			f.clock.advance(maxAge - time.Second)
			f.verifies(t, a)
			f.clock.advance(time.Second)
			f.verifies(t, a)
			synctest.Wait()
			f.wantRequests(t, 2)
			f.misses(t, a)
			f.wantRequests(t, 2)
		})
	})
	t.Run("failed age refresh keeps it", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			a := ecSigner(t, "a")
			f := newFixture(t, a)
			f.idp.serve(reply{status: 503})
			f.clock.advance(maxAge)
			f.verifies(t, a)
			synctest.Wait()
			f.wantRequests(t, 2)
			f.clock.advance(gate - time.Second)
			f.verifies(t, a)
			synctest.Wait()
			f.wantRequests(t, 2)
			if got := f.log.warns(); len(got) != 2 || !strings.Contains(got[0], "access.oidc.keys_fetch_failed") || !strings.Contains(got[1], "access.oidc.keys_old") {
				t.Errorf("WARNs = %q, want the failed refetch's and the aged set's", got)
			}
		})
	})
	t.Run("a miss's refetch drops it", func(t *testing.T) {
		t.Parallel()
		a, b := ecSigner(t, "a"), ecSigner(t, "b")
		f := newFixture(t, a)
		f.idp.publish(t, b)
		f.verifies(t, b)
		f.misses(t, a)
		f.wantRequests(t, 2)
	})
}

// docs/oidc-checks.md "The key cache": no long-lived goroutine. Once an age refresh
// has ended, nothing the KeySet started is left running, and it has nothing
// to stop.
func TestKeySet_NoGoroutineLeft(t *testing.T) {
	for _, name := range []string{"Stop", "Close", "Shutdown"} {
		if _, ok := reflect.TypeFor[*discovery.KeySet]().MethodByName(name); ok {
			t.Errorf("KeySet has a %s method; it is an immutable value never stopped", name)
		}
	}
	baseline := runtime.NumGoroutine()
	a := ecSigner(t, "a")
	f := newFixture(t, a)
	f.clock.advance(maxAge)
	f.verifies(t, a)
	deadline := time.Now().Add(5 * time.Second)
	for f.idp.requests() < 2 || runtime.NumGoroutine() > baseline {
		if time.Now().After(deadline) {
			t.Fatalf("after the age refresh: %d requests, %d goroutines; want 2 and at most the baseline %d", f.idp.requests(), runtime.NumGoroutine(), baseline)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// OpenID Connect Core 1.0 §10.1.1: a provider can withdraw a signing key at
// any time. With every refresh failing, a set past 24 hours still verifies
// and WARNs once; from 7 days after its last good fetch Verify answers
// ErrKeysStale, still through the gate, until a fetch succeeds.
func TestKeySetStaleRefusesAfterSevenDays(t *testing.T) {
	t.Parallel()
	const maxStale = 7 * 24 * time.Hour
	stale := func(t *testing.T, f *fixture, s signer) {
		t.Helper()
		if got, err := f.keys.Verify(t.Context(), s.token(t)); !errors.Is(err, discovery.ErrKeysStale) || got != nil {
			t.Fatalf("Verify(kid %q) = %q, %v; want ErrKeysStale", s.kid, got, err)
		}
	}
	aged := func(f *fixture) (n int) {
		for _, w := range f.log.warns() {
			if strings.Contains(w, "access.oidc.keys_old") {
				n++
			}
		}
		return n
	}
	t.Run("seven_days", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			a, b := ecSigner(t, "a"), ecSigner(t, "b")
			f := newFixture(t, a)
			f.idp.serve(reply{status: 500})
			f.clock.advance(maxAge - time.Second)
			f.verifies(t, a)
			synctest.Wait()
			if n := aged(f); n != 0 {
				t.Errorf("%d age WARNs before 24 hours, want 0", n)
			}
			f.clock.advance(time.Second)
			f.verifies(t, a)
			synctest.Wait()
			f.wantRequests(t, 2)
			f.clock.advance(gate)
			f.verifies(t, a)
			synctest.Wait()
			f.wantRequests(t, 3)
			if n := aged(f); n != 1 {
				t.Errorf("%d age WARNs after two failed refreshes, want 1 (%q)", n, f.log.warns())
			}

			f.clock.advance(maxStale - maxAge - gate - time.Second)
			f.verifies(t, a)
			synctest.Wait()
			f.wantRequests(t, 4)
			f.clock.advance(time.Second)
			stale(t, f, a)
			f.wantRequests(t, 4)
			f.clock.advance(gate)
			stale(t, f, a)
			f.wantRequests(t, 5)
			stale(t, f, a)
			stale(t, f, b)
			f.wantRequests(t, 5)

			f.idp.publish(t, a)
			f.clock.advance(gate)
			f.verifies(t, a)
			f.wantRequests(t, 6)
			f.verifies(t, a)
			synctest.Wait()
			f.wantRequests(t, 6)
		})
	})
	t.Run("a young set's failed refetch", func(t *testing.T) {
		t.Parallel()
		a, b := ecSigner(t, "a"), ecSigner(t, "b")
		f := newFixture(t, a)
		f.idp.serve(reply{status: 500})
		f.refetchFails(t, b, access.ErrOIDCDiscovery)
		f.wantRequests(t, 2)
		if n := aged(f); n != 0 {
			t.Errorf("%d age WARNs for a set fetched now, want 0 (%q)", n, f.log.warns())
		}
	})
	t.Run("a refresh in flight is waited on", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			a := ecSigner(t, "a")
			f := newFixture(t, a)
			f.clock.advance(maxStale)
			f.verifies(t, a)
			f.wantRequests(t, 2)
		})
	})
	t.Run("a clock stepped back", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			a := ecSigner(t, "a")
			f := newFixture(t, a)
			f.idp.serve(reply{status: 500})
			f.clock.advance(-maxStale)
			f.verifies(t, a)
		})
	})
}

// OpenID Connect Core 1.0 §10.1.1: from 7 days after its last good fetch a
// set verifies nothing, so a refresh that first fails then WARNs that the
// provider's sign-ins are refused until a fetch succeeds, never that the
// cached keys stay in use.
func TestKeySetWarnPastMaxStale(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		a := ecSigner(t, "a")
		f := newFixture(t, a)
		f.idp.serve(reply{status: 500})
		f.clock.advance(7 * 24 * time.Hour)
		if got, err := f.keys.Verify(t.Context(), a.token(t)); !errors.Is(err, discovery.ErrKeysStale) || got != nil {
			t.Fatalf("Verify = %q, %v; want ErrKeysStale", got, err)
		}
		synctest.Wait()
		f.wantRequests(t, 2)
		warns := f.log.warns()
		if len(warns) != 1 || !strings.Contains(warns[0], "access.oidc.keys_expired") {
			t.Errorf("WARNs = %q, want one saying sign-ins through the provider are refused until a fetch succeeds", warns)
		}
	})
}

// OWASP Logging Cheat Sheet, "Data to exclude": a failed refetch's WARN, the
// one while the cached set stays in use and the one past 7 days, names the
// error's class and never its text, which a transport fills with addresses
// and certificate names.
func TestKeySet_RefetchWarnOmitsErrorText(t *testing.T) {
	t.Parallel()
	const secretText = "dial 10.0.0.7: proxy-user:hunter2" // gitleaks:allow (test fixture)
	for name, past := range map[string]bool{"cached_set_in_use": false, "past_7_days": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				a, b := ecSigner(t, "a"), ecSigner(t, "b")
				f := newFixture(t, a)
				f.idp.serve(reply{err: errors.New(secretText)})
				if past {
					f.clock.advance(7 * 24 * time.Hour)
					_, _ = f.keys.Verify(t.Context(), a.token(t))
					synctest.Wait()
				} else {
					f.refetchFails(t, b, access.ErrOIDCDiscovery)
				}
				warns := f.log.warns()
				if len(warns) != 1 || strings.Contains(warns[0], "hunter2") || !strings.Contains(warns[0], "error_type=*errors.errorString") {
					t.Errorf("WARNs = %q, want one naming error_type and no transport text", warns)
				}
			})
		})
	}
}

// A JWK Set fetch that fails is an *access.OIDCDiscoveryError holding the
// answer's status, a redirect's included, and 0 when no answer came, at the
// first fetch and at a refetch, whose WARN names the status beside the
// error's class (the security standard's rule 10.2: no upstream text).
// Only a 200 answer is read (OpenID Connect Discovery 1.0 §4.2).
func TestKeySet_FetchErrorCarriesStatus(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		reply  reply
		status int
	}{
		"503":       {reply{status: http.StatusServiceUnavailable}, http.StatusServiceUnavailable},
		"404":       {reply{status: http.StatusNotFound}, http.StatusNotFound},
		"redirect":  {reply{location: "https://idp.example/moved"}, http.StatusFound},
		"transport": {reply{err: errors.New("dial tcp 10.0.0.7:443: connection refused")}, 0},
	} {
		t.Run("first_fetch_"+name, func(t *testing.T) {
			t.Parallel()
			idp := &jwksIdP{}
			idp.serve(tc.reply)
			_, err := discovery.NewKeySet(t.Context(), idp.client(), testIssuer, discovery.Document{JWKSURI: jwksURI, Algs: testAlgs}, newClock().now, slog.New(&logSink{}))
			de, ok := errors.AsType[*access.OIDCDiscoveryError](err)
			if !ok || de.Status != tc.status {
				t.Fatalf("NewKeySet = %v, want an *access.OIDCDiscoveryError with Status %d", err, tc.status)
			}
			if text := err.Error(); strings.Contains(text, "10.0.0.7") || strings.Contains(text, "idp.example") || strings.Contains(text, "connection refused") {
				t.Errorf("Error() = %q, want no host or transport text", text)
			}
		})
		t.Run("refetch_"+name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				a, b := ecSigner(t, "a"), ecSigner(t, "b")
				f := newFixture(t, a)
				f.idp.serve(tc.reply)
				_, err := f.keys.Verify(t.Context(), b.token(t))
				if de, ok := errors.AsType[*access.OIDCDiscoveryError](err); !ok || de.Status != tc.status {
					t.Errorf("Verify = %v, want the refetch's *access.OIDCDiscoveryError with Status %d", err, tc.status)
				}
				warns := f.log.warns()
				want := fmt.Sprintf("status=%d", tc.status)
				if len(warns) != 1 || !strings.Contains(warns[0], want) || strings.Contains(warns[0], "10.0.0.7") {
					t.Errorf("WARNs = %q, want one naming %s and no transport text", warns, want)
				}
			})
		})
	}
}

// docs/oidc-checks.md "The key cache" and the security standard's rule 12.5: when a
// token's kid needs a refetch and the provider answers 503, every verify
// that waited for that refetch, the one that started it and one that joined
// it, answers the refetch's *access.OIDCDiscoveryError, never a key miss
// that would read as a forged token.
func TestRefreshFailureReachesTheWaiter(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		a, rolled := ecSigner(t, "a"), ecSigner(t, "rolled")
		f := newFixture(t, a)
		f.idp.serve(reply{status: http.StatusServiceUnavailable})
		release := f.idp.holdRequests()
		errs := make(chan error, 2)
		for range 2 {
			go func() {
				_, err := f.keys.Verify(t.Context(), rolled.token(t))
				errs <- err
			}()
		}
		synctest.Wait()
		release()
		for range 2 {
			err := <-errs
			if de, ok := errors.AsType[*access.OIDCDiscoveryError](err); !ok || de.Status != http.StatusServiceUnavailable {
				t.Errorf("Verify = %v, want the refetch's *access.OIDCDiscoveryError with Status 503", err)
			}
		}
		f.wantRequests(t, 2)
	})
}
