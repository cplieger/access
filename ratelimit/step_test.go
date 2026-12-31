package ratelimit

import (
	"testing"
	"time"
)

// room is how many more attempts on key the account window admits.
func room(t *testing.T, l *Limiter, key Account) int {
	t.Helper()
	var held []*Reservation
	for {
		r, err := l.Attempt(Attempt{OmitIP: true, Account: key})
		if err != nil {
			break
		}
		held = append(held, r)
	}
	for _, r := range held {
		r.Cancel()
	}
	return len(held)
}

// TestTheSecondStepApart: others' wrong passwords take nothing of it, and one that
// completes the sign-in forgives both.
func TestTheSecondStepApart(t *testing.T) {
	t.Parallel()
	cfg := testConfig()
	cfg.Account = Rate{Limit: 4, Window: time.Hour}
	l, _ := newTest(t, cfg)
	for range 3 {
		admit(t, l, Attempt{IP: nthIP(1), Account: UserKey(1)}).Fail()
	}
	checked := admit(t, l, Attempt{IP: nthIP(2), Account: UserKey(1)})
	if got := room(t, l, StepKey(1)); got != 4 {
		t.Errorf("a second step has room for %d, want 4", got)
	}
	admit(t, l, Attempt{IP: nthIP(3), Account: StepKey(1)}).Fail()
	admit(t, l, Attempt{IP: nthIP(3), Account: StepKey(2)}).Succeed()
	if got := room(t, l, UserKey(1)); got != 0 {
		t.Errorf("after another person's second step there is room for %d passwords, want none", got)
	}
	admit(t, l, Attempt{IP: nthIP(3), Account: StepKey(1)}).Succeed()
	if passwords, steps := room(t, l, UserKey(1)), room(t, l, StepKey(1)); passwords != 3 || steps != 4 {
		t.Errorf("after the sign-in there is room for %d passwords and %d second steps, want 3, since one is being checked, and 4", passwords, steps)
	}
	checked.Cancel()

	for range 4 {
		admit(t, l, Attempt{IP: nthIP(4), Account: NameKey("newcomer@home")}).Fail()
	}
	if got := room(t, l, StepNameKey("Newcomer@Home")); got != 4 {
		t.Errorf("an invited person's second step has room for %d, want 4", got)
	}
}

// TestAFailureTheAccountDidNotLookAt counts on its address, and on the name it was typed with.
func TestAFailureTheAccountDidNotLookAt(t *testing.T) {
	t.Parallel()
	cfg := testConfig()
	cfg.Account = Rate{Limit: 2, Window: time.Hour}
	cfg.IP = Rate{Limit: 2, Window: time.Hour}
	l, _ := newTest(t, cfg)
	for range 2 {
		r := admit(t, l, Attempt{IP: nthIP(1), Account: UserKey(1)})
		r.FailUncounted()
		r.Cancel() // the first one acts
	}
	if got := room(t, l, UserKey(1)); got != 2 {
		t.Errorf("the account has room for %d, want 2", got)
	}
	refuseIn(t, l, Attempt{IP: nthIP(1)}, "ip")
	done := admit(t, l, Attempt{IP: nthIP(2), Account: UserKey(1)})
	done.Fail()
	done.FailUncounted()
	if got := room(t, l, UserKey(1)); got != 1 {
		t.Errorf("after a counted failure the account has room for %d, want 1", got)
	}

	names, _ := newTest(t, testConfig())
	for i := range 3 {
		open(t, names, typedBy(nthIP(10+i), "alice@home", true)).FailUncounted()
	}
	suspects(t, names, nthIP(20), NameKey("alice@home"), true, "after three on her name that brought their task")
}
