package ratelimit

import (
	"errors"
	"testing"
	"time"
)

// TestRefusedFirst checks RefusedError.First: true on a full window's first
// refusal, false on the refusals after it, and true again once the window
// has admitted an entry, for attempts, requests and refusals alike.
func TestRefusedFirst(t *testing.T) {
	t.Parallel()
	cfg := testConfig()
	cfg.IP = Rate{Limit: 1, Window: time.Minute}
	cfg.Request = Rate{Limit: 1, Window: time.Minute}
	cfg.Refusal = Rate{Limit: 1, Window: time.Minute}
	firsts := func(t *testing.T, call func() error) []bool {
		t.Helper()
		var out []bool
		for range 3 {
			ref, ok := errors.AsType[*RefusedError](call())
			if !ok {
				t.Fatalf("call admitted, want a *RefusedError")
			}
			out = append(out, ref.First)
		}
		return out
	}
	for _, tc := range []struct {
		name string
		call func(l *Limiter) func() error
	}{
		{"attempt", func(l *Limiter) func() error {
			return func() error { _, err := l.Attempt(Attempt{IP: ipOf("192.0.2.1")}); return err }
		}},
		{"request", func(l *Limiter) func() error { return func() error { return l.Request(ipOf("192.0.2.1")) } }},
		{"refusal", func(l *Limiter) func() error { return func() error { return l.Refusal(ipOf("192.0.2.1")) } }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			l, clk := newTest(t, cfg)
			call := tc.call(l)
			if err := call(); err != nil {
				t.Fatalf("first call = %v, want admitted", err)
			}
			if got := firsts(t, call); got[0] != true || got[1] != false || got[2] != false {
				t.Errorf("First over three refusals = %v, want [true false false]", got)
			}
			clk.advance(time.Minute)
			if err := call(); err != nil {
				t.Fatalf("call once the window passed = %v, want admitted", err)
			}
			if got := firsts(t, call); got[0] != true || got[1] != false {
				t.Errorf("First after a new admission = %v, want true then false", got)
			}
		})
	}
}

// TestRefusalCountsApart checks that the refusal dimension is its own: a
// full refusal window refuses with Dimension "refusal" and leaves the
// requests and attempts of the same IP admitted.
func TestRefusalCountsApart(t *testing.T) {
	t.Parallel()
	cfg := testConfig()
	cfg.Refusal = Rate{Limit: 2, Window: time.Minute}
	l, clk := newTest(t, cfg)
	ip := ipOf("192.0.2.1")
	for range 2 {
		if err := l.Refusal(ip); err != nil {
			t.Fatalf("Refusal: %v", err)
		}
	}
	clk.advance(10 * time.Second)
	ref, ok := errors.AsType[*RefusedError](l.Refusal(ip))
	if !ok || ref.Dimension != "refusal" || ref.RetryAfter != 50*time.Second {
		t.Fatalf("third Refusal = %+v, want refusal after 50s", ref)
	}
	if err := l.Request(ip); err != nil {
		t.Errorf("Request beside a full refusal window: %v", err)
	}
	admit(t, l, Attempt{IP: ip})
}
