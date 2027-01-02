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

// TestPauseAPIKey: a paused key and what hangs on it verify nothing and forget
// nothing. Whatever was paused by itself is resumed by itself.
func TestPauseAPIKey(t *testing.T) {
	t.Parallel()
	f, _, p, keys := useWorld(t)
	pause := func(i int) {
		t.Helper()
		if err := f.svc.PauseAPIKey(t.Context(), p, keys[i].Key.ID); err != nil {
			t.Fatalf("PauseAPIKey(%d) = %v", i, err)
		}
	}
	resume := func(i int) {
		t.Helper()
		if err := f.svc.ResumeAPIKey(t.Context(), p, keys[i].Key.ID); err != nil {
			t.Fatalf("ResumeAPIKey(%d) = %v", i, err)
		}
	}
	want := func(when string, on ...bool) {
		t.Helper()
		got := works(t, f, keys)
		for i := range got {
			if (got[i] != nil) != on[i] {
				t.Errorf("%s: %q, want these to work: %t", when, got, on)
				return
			}
		}
	}
	held := f.hold(t, bearerOf(t, f, keys[1]))
	pause(1)
	want("after pausing the middle one", true, false, false)
	wantEnded(t, "at the pause", held, access.ErrInvalidAPIKey)
	if _, err := access.VerifyAPIKey(t.Context(), account.AuthStore(f.mem), keys[2].Plaintext.Reveal()); !errors.Is(err, access.ErrInvalidAPIKey) {
		t.Errorf("VerifyAPIKey of the one below = %v, want ErrInvalidAPIKey", err)
	}
	pause(0)
	resume(1)
	want("after resuming the middle one below a paused one", false, false, false)
	pause(1)
	resume(0)
	want("after resuming the first, with the middle one paused by itself", true, false, false)
	resume(0)
	want("after resuming the first again", true, false, false)
	var live account.KeyLiveness
	err := f.mem.View(t.Context(), func(tx account.Tx) (err error) {
		live, err = f.svc.KeyLive(t.Context(), tx, keys[2].Key.ID)
		return err
	})
	if err != nil || live.State != account.KeyStatePaused || live.Rights != nil {
		t.Errorf("KeyLive of one below a paused one = %+v, %v; want paused", live, err)
	}
	resume(1)
	want("after resuming the middle one", true, true, true)
	if got := works(t, f, keys); len(got[0]) != 3 || len(got[1]) != 3 || len(got[2]) != 2 {
		t.Errorf("their rights afterwards: %q, want all they had", got)
	}
	changes := map[int64]int{}
	for _, ev := range eventsOf(f.events, account.EventKeyPaused) {
		changes[ev.KeyID]++
	}
	for _, ev := range eventsOf(f.events, account.EventKeyResumed) {
		changes[ev.KeyID] += 10
	}
	if changes[keys[0].Key.ID] != 11 || changes[keys[1].Key.ID] != 11 || changes[keys[2].Key.ID] != 11 {
		t.Errorf("paused and resumed events by key: %v, want one of each, when it stopped and when it worked again", changes)
	}
}

// TestAnInviteOutlivesAPause: a link that a paused key gave waits for the key.
func TestAnInviteOutlivesAPause(t *testing.T) {
	t.Parallel()
	f, _, p, keys := useWorld(t)
	maker := f.mint(t, account.OutOfBand("cli"), p.User.ID, account.NewKey{Label: "people", Rights: []string{"read", access.RightUsers}})
	iss, err := f.svc.CreateInvite(t.Context(), maker.p, account.NewUser{Username: "carol@home", Rights: []string{"read"}}, 0, account.DeliverLink)
	if err != nil {
		t.Fatalf("CreateInvite: %v", err)
	}
	if err := f.svc.PauseAPIKey(t.Context(), p, maker.p.KeyID); err != nil {
		t.Fatalf("PauseAPIKey: %v", err)
	}
	if _, err := f.accept(t, iss.Plaintext); !errors.Is(err, access.ErrTokenInvalid) {
		t.Errorf("the link while the key is paused = %v, want ErrTokenInvalid", err)
	}
	if err := f.svc.ResumeAPIKey(t.Context(), p, maker.p.KeyID); err != nil {
		t.Fatalf("ResumeAPIKey: %v", err)
	}
	if _, err := f.accept(t, iss.Plaintext); err != nil {
		t.Errorf("the link afterwards = %v, want it to work", err)
	}
	_ = keys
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
