package ratelimit

import (
	"errors"
	"testing"
	"time"

)

// TestCheckIPReservesNothing: CheckIP refuses an IP whose failure window
// is full with the ip dimension's *RefusedError, admits any other, and
// never takes a slot itself.
func TestCheckIPReservesNothing(t *testing.T) {
	t.Parallel()
	cfg := testConfig()
	cfg.IP = Rate{Limit: 1, Window: time.Hour}
	l, _ := newTest(t, cfg)
	ip := ipOf("192.0.2.1")
	for range 3 {
		if err := l.CheckIP(ip); err != nil {
			t.Fatalf("CheckIP on an empty window: %v", err)
		}
	}
	admit(t, l, Attempt{IP: ip, Account: UserKey(1)}).Fail()
	var refused *RefusedError
	if err := l.CheckIP(ip); !errors.As(err, &refused) || refused.Dimension != "ip" || refused.RetryAfter <= 0 {
		t.Errorf("CheckIP on a full window = %v, want an ip *RefusedError with a wait", err)
	}
	if err := l.CheckIP(ipOf("192.0.2.2")); err != nil {
		t.Errorf("CheckIP on another IP: %v", err)
	}
}
