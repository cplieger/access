package sessioncookie_test

import (
	"testing"
	"time"

	"github.com/cplieger/access/internal/sessioncookie"
)

type hash string

func (h hash) Equal(o hash) bool { return h == o }

func TestStateOf(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	type additions = sessioncookie.Additions[hash]
	for name, tc := range map[string]struct {
		held additions
		h    hash
		want sessioncookie.State
	}{
		"the first cookie":                        {additions{}, "", sessioncookie.Current},
		"an addition no change gave":              {additions{}, "x", sessioncookie.Old},
		"the first one after a change, unused":    {additions{Renewed: at, Current: "a"}, "", sessioncookie.Previous},
		"the newest":                              {additions{Renewed: at, Current: "b", Previous: "a"}, "b", sessioncookie.Current},
		"the one before, just before its end":     {additions{Renewed: at, PreviousUntil: at.Add(1), Current: "b", Previous: "a"}, "a", sessioncookie.Previous},
		"the one before, at its end":              {additions{Renewed: at, PreviousUntil: at, Current: "b", Previous: "a"}, "a", sessioncookie.Old},
		"the first one after two changes, unused": {additions{Renewed: at, Current: "b", Previous: "a"}, "", sessioncookie.Old},
	} {
		if got := tc.held.StateOf(tc.h, at); got != tc.want {
			t.Errorf("%s is %d, want %d", name, got, tc.want)
		}
	}
}

func TestSplitTakesJoinApart(t *testing.T) {
	t.Parallel()
	for value, want := range map[string][2]string{
		sessioncookie.Join("token", "one"): {"token", "one"},
		"token":                            {"token", ""},
		"":                                 {"", ""},
		"token.one.two":                    {"token", "one.two"},
	} {
		if token, addition := sessioncookie.Split(value); token != want[0] || addition != want[1] {
			t.Errorf("Split(%q) = %q, %q; want %q", value, token, addition, want)
		}
	}
}

func TestNext(t *testing.T) {
	t.Parallel()
	made := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	type additions = sessioncookie.Additions[hash]
	const second, minute, hour = time.Second, time.Minute, time.Hour
	for name, tc := range map[string]struct {
		held  additions
		state sessioncookie.State
		at    time.Duration // since the sign-in
		due   bool
		wait  time.Duration
	}{
		"a new sign-in":                              {additions{}, sessioncookie.Current, minute, false, 59 * minute},
		"an hour old":                                {additions{}, sessioncookie.Current, hour, true, 0},
		"the answer may be on its way":               {additions{Renewed: made.Add(hour)}, sessioncookie.Previous, hour + second, false, 59 * second},
		"the answer was lost":                        {additions{Renewed: made.Add(hour)}, sessioncookie.Previous, hour + minute, true, 0},
		"the new one is in use":                      {additions{Renewed: made.Add(hour), PreviousUntil: made.Add(hour + minute)}, sessioncookie.Previous, hour + second, false, 59*minute + 59*second},
		"a lost one used ten hours later":            {additions{Renewed: made.Add(hour), PreviousUntil: made.Add(11*hour + minute)}, sessioncookie.Current, 11 * hour, false, minute},
		"a lost one, once the one before it is over": {additions{Renewed: made.Add(hour), PreviousUntil: made.Add(11*hour + minute)}, sessioncookie.Current, 11*hour + minute, true, 0},
	} {
		if due, wait := tc.held.Next(tc.state, made, made.Add(tc.at)); due != tc.due || wait != tc.wait {
			t.Errorf("%s: %t in %v, want %t in %v", name, due, wait, tc.due, tc.wait)
		}
	}
}
