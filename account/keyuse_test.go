package account_test

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
)

// useWorld is alice with an API key of hers, a key that one minted and one of
// that one's.
func useWorld(t *testing.T) (f *fixture, alice *access.User, p access.Principal, keys [3]account.CreatedKey) {
	t.Helper()
	f = newFixture(t, options{})
	alice = mustUser(t, f.mem, "alice@home", adminRights)
	p = f.sessionPrincipal(t, alice, time.Now())
	all := []string{"read", "write", access.RightAPIKeys}
	var err error
	if keys[0], err = f.svc.CreateAPIKey(t.Context(), account.OutOfBand("cli"), alice.ID, account.NewKey{Label: "root", Rights: all}); err != nil {
		t.Fatal(err)
	}
	for i := range 2 {
		by, err := f.bearer(t, keys[i].Plaintext)
		if err != nil {
			t.Fatal(err)
		}
		if keys[i+1], err = f.svc.CreateAPIKey(t.Context(), account.As(by), alice.ID, account.NewKey{Label: uniqueLabel(), Rights: all[:3-i]}); err != nil {
			t.Fatal(err)
		}
	}
	return f, alice, p, keys
}

func bearerOf(t *testing.T, f *fixture, key account.CreatedKey) access.Principal {
	t.Helper()
	p, err := f.bearer(t, key.Plaintext)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// works is which of keys verify, and what each may do.
func works(t *testing.T, f *fixture, keys [3]account.CreatedKey) (rights [3][]string) {
	t.Helper()
	for i := range keys {
		p, err := f.bearer(t, keys[i].Plaintext)
		switch {
		case err == nil:
			rights[i] = p.Rights
		case !errors.Is(err, access.ErrInvalidAPIKey):
			t.Fatalf("key %d: %v", i, err)
		}
	}
	return rights
}

// TestSetAPIKeyRights: the key keeps its secret, a key below it loses what it
// loses and gains nothing, and nothing goes past the person or the parent.
func TestSetAPIKeyRights(t *testing.T) {
	t.Parallel()
	f, alice, p, keys := useWorld(t)
	set := func(i int, rights ...string) error {
		return f.svc.SetAPIKeyRights(t.Context(), p, keys[i].Key.ID, rights)
	}
	if err := set(0, "read", access.RightAPIKeys); err != nil {
		t.Fatalf("SetAPIKeyRights = %v", err)
	}
	if got := works(t, f, keys); !slices.Equal(got[0], []string{"read", access.RightAPIKeys}) || !slices.Equal(got[1], got[0]) || !slices.Equal(got[2], []string{"read"}) {
		t.Errorf("after the parent lost write: %q", got)
	}
	evs := eventsOf(f.events, account.EventKeyRightsChanged)
	if len(evs) != 3 || !slices.Equal(evs[0].Removed, []string{"write"}) || len(evs[0].Added) != 0 || evs[0].UserID != alice.ID {
		t.Errorf("events = %+v, want one per key that lost write", evs)
	}
	if err := set(1, "read", "write"); reason(err) != account.ReasonRightNotHeld {
		t.Errorf("a child with more than its parent = %v, want right_not_held", err)
	}
	if err := set(0, "read", "write", access.RightAPIKeys); err != nil {
		t.Fatalf("giving it back = %v", err)
	}
	if got := works(t, f, keys); !slices.Contains(got[0], "write") || slices.Contains(got[1], "write") {
		t.Errorf("after the parent got write back: %q, want its child without", got)
	}
	if err := set(0); !errors.Is(err, account.ErrNoRights) {
		t.Errorf("no right at all = %v, want ErrNoRights", err)
	}
	if err := set(0, "fly"); !errors.Is(err, account.ErrUnknownRight) {
		t.Errorf("a right the app has not = %v, want ErrUnknownRight", err)
	}
	alice.Rights = []string{"read", access.RightAPIKeys}
	if err := f.mem.UpdateUser(t.Context(), alice); err != nil {
		t.Fatal(err)
	}
	if err := set(0, "read", "write"); reason(err) != account.ReasonRightNotHeld {
		t.Errorf("a right its user has not = %v, want right_not_held", err)
	}
}

// TestPauseAPIKey: a paused key and what hangs on it verify nothing, forget
// nothing and come back, the parent first.
func TestPauseAPIKey(t *testing.T) {
	t.Parallel()
	f, _, p, keys := useWorld(t)
	held := f.hold(t, bearerOf(t, f, keys[1]))
	if err := f.svc.PauseAPIKey(t.Context(), p, keys[1].Key.ID); err != nil {
		t.Fatalf("PauseAPIKey = %v", err)
	}
	if got := works(t, f, keys); got[0] == nil || got[1] != nil || got[2] != nil {
		t.Errorf("after pausing the middle one: %q, want the first alone", got)
	}
	wantEnded(t, "at the pause", held, access.ErrInvalidAPIKey)
	if err := f.svc.PauseAPIKey(t.Context(), p, keys[0].Key.ID); err != nil {
		t.Fatalf("PauseAPIKey of the parent = %v", err)
	}
	if err := f.svc.ResumeAPIKey(t.Context(), p, keys[1].Key.ID); reason(err) != account.ReasonParentPaused {
		t.Errorf("resuming below a paused key = %v, want parent_paused", err)
	}
	var live account.KeyLiveness
	err := f.mem.View(t.Context(), func(tx account.Tx) (err error) {
		live, err = f.svc.KeyLive(t.Context(), tx, keys[2].Key.ID)
		return err
	})
	if err != nil || live.State != account.KeyStatePaused || live.Rights != nil {
		t.Errorf("KeyLive of a paused key = %+v, %v; want paused", live, err)
	}
	if err := f.svc.ResumeAPIKey(t.Context(), p, keys[0].Key.ID); err != nil {
		t.Fatalf("ResumeAPIKey = %v", err)
	}
	if got := works(t, f, keys); len(got[0]) != 3 || len(got[1]) != 3 || len(got[2]) != 2 {
		t.Errorf("after resuming the first: %q, want all three with what they had", got)
	}
	if n, m := len(eventsOf(f.events, account.EventKeyPaused)), len(eventsOf(f.events, account.EventKeyResumed)); n != 3 || m != 3 {
		t.Errorf("events: %d paused, %d resumed, want one per key each time it changed", n, m)
	}
}

// TestAPIKeyUseIsAPersonsMatter: no key changes a key, and nobody changes
// another person's.
func TestAPIKeyUseIsAPersonsMatter(t *testing.T) {
	t.Parallel()
	f, _, p, keys := useWorld(t)
	bob := f.sessionPrincipal(t, mustUser(t, f.mem, "bob@home", adminRights), time.Now())
	old := f.sessionPrincipal(t, p.User, time.Now().Add(-time.Hour))
	key := bearerOf(t, f, keys[0])
	for name, change := range map[string]func(p access.Principal) error{
		"rights": func(p access.Principal) error {
			return f.svc.SetAPIKeyRights(t.Context(), p, keys[0].Key.ID, []string{"read"})
		},
		"pause":  func(p access.Principal) error { return f.svc.PauseAPIKey(t.Context(), p, keys[0].Key.ID) },
		"resume": func(p access.Principal) error { return f.svc.ResumeAPIKey(t.Context(), p, keys[0].Key.ID) },
	} {
		if err := change(key); !errors.Is(err, account.ErrSessionRequired) {
			t.Errorf("%s by a key = %v, want ErrSessionRequired", name, err)
		}
		if err := change(bob); !errors.Is(err, account.ErrNotFound) {
			t.Errorf("%s by somebody else = %v, want ErrNotFound", name, err)
		}
		if err := change(old); errors.Is(err, access.ErrRecentAuthRequired) == (name == "pause") {
			t.Errorf("%s by an old sign-in = %v; only a pause asks for no confirmation", name, err)
		}
	}
}
