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
