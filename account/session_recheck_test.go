package account_test

import (
	"context"
	"errors"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
)

// sessionWrites are the operations that write for a session.
func sessionWrites() []operation {
	return slices.DeleteFunc(operations(), func(op operation) bool {
		return op.readOnly || op.empty || op.class == classPublic || op.class == classOutOfBand
	})
}

// refusedWrite runs call and requires want, no event and no changed record.
// What a proof leaves behind is not the session's act and stays: a password
// guess is counted, and an assertion's sign count is stored, whoever's
// session it came with.
func refusedWrite(t *testing.T, w *opWorld, op *operation, call opCall, want error) {
	t.Helper()
	before, emitted := snapshot(t, w, nil), len(w.events.all())
	if err := call.run(t.Context()); !errors.Is(err, want) {
		t.Errorf("%s = %v, want %v", op.name, err, want)
	}
	if n := len(w.events.all()) - emitted; n != 0 {
		t.Errorf("%s emitted %d events, want none", op.name, n)
	}
	after := snapshot(t, w, nil)
	if op.name == "StepUpPasskeyFinish" {
		before.passkeys, after.passkeys = nil, nil
	}
	for _, d := range stateDiff(before, after) {
		t.Errorf("%s changed the store: %s", op.name, d)
	}
}

// TestWritesRecheckTheSession: a session authorises a write as the store
// holds it when the write runs, not as the request found it. Once it ended,
// or its user was disabled in between, every operation answers
// ErrSessionGone.
func TestWritesRecheckTheSession(t *testing.T) {
	t.Parallel()
	ends := map[string]func(t *testing.T, w *opWorld, p access.Principal) error{
		"session_ended": func(t *testing.T, w *opWorld, p access.Principal) error {
			return w.mem.DeleteSession(t.Context(), access.SessionRef{ID: p.SessionID, UserID: p.User.ID})
		},
		"user_disabled": func(t *testing.T, w *opWorld, p access.Principal) error {
			u := storedUser(t, w.mem, p.User.ID)
			u.Enabled = false
			return w.mem.UpdateUser(t.Context(), u)
		},
	}
	// A disabled user's password verifies for nobody, and is checked first.
	password := []string{"SetPassword", "RemovePassword", "StepUpPassword"}
	for _, op := range sessionWrites() {
		for name, end := range ends {
			t.Run(op.name+"_"+name, func(t *testing.T) {
				t.Parallel()
				w := newOpWorld(t, worldOptions{scoped: true, rules: op.rules})
				p := w.actorFor(t, op.class)
				call := op.prep(t, w, p)
				if err := end(t, w, p); err != nil {
					t.Fatalf("end the session: %v", err)
				}
				want := account.ErrSessionGone
				if name == "user_disabled" && slices.Contains(password, op.name) {
					want = account.ErrInvalidCredentials
				}
				refusedWrite(t, w, &op, call, want)
			})
		}
	}
}

// TestWritesRecheckTheRecentSignIn: an operation that asks a session for a
// recent sign-in asks again when its write runs, so one that ran out while
// the write waited for the store answers ErrRecentAuthRequired.
func TestWritesRecheckTheRecentSignIn(t *testing.T) {
	t.Parallel()
	asks := []opClass{classRecentAuth, classManageUsers, classCreateKeys}
	for _, op := range sessionWrites() {
		if !slices.Contains(asks, op.class) {
			continue
		}
		t.Run(op.name, func(t *testing.T) {
			t.Parallel()
			// The shortest window, so that no code, ticket or pending link
			// runs out before the sign-in does.
			rules := func(r *account.Rules) {
				if op.rules != nil {
					op.rules(r)
				}
				r.RecentAuth = time.Minute
			}
			var waited atomic.Int64
			now := func() time.Time { return time.Now().Add(time.Duration(waited.Load())) }
			w := newOpWorld(t, worldOptions{scoped: true, rules: rules, now: now})
			call := op.prep(t, w, w.actorFor(t, op.class))
			want, counts := access.ErrRecentAuthRequired, 0
			switch op.name {
			case "LinkPendingOIDC":
				want = account.ErrConfirmRequired // the provider's sign-in, held to the same window, is asked first
			case "RegenerateRecoveryCode":
				counts = 1 // its code is counted, then matched at the clock
			}
			w.fs.onUpdate(func(context.Context, int) {
				if counts--; counts < 0 {
					waited.Add(int64(61 * time.Second))
				}
			})
			refusedWrite(t, w, &op, call, want)
		})
	}
}
