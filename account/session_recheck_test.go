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

// sessionWrites are the operations that write for a session, and the write
// each arranges only under other rules.
func sessionWrites() []operation {
	return append(slices.DeleteFunc(operations(), func(op operation) bool {
		return op.readOnly || op.empty || op.class == classPublic || op.class == classOutOfBand
	}), operation{
		name: "RemoveTOTP_disabled", class: classRecentAuth, rules: func(r *account.Rules) { r.DisableTOTP = true },
		prep: func(t *testing.T, w *opWorld, p access.Principal) opCall {
			sealTOTP(t, w.mem, w.sealer, w.owner(t, p))
			return opCall{run: func(ctx context.Context) error { return w.svc.RemoveTOTP(ctx, w.client, p, account.Removal{}) }}
		},
	})
}

// refusedWhileWaiting runs op in a world build makes, and lets happen run as
// op's last Update starts, after every check op made before it. It requires
// want from op, no event, and no record changed from what happen left. The
// last Update is found by a first run that succeeds.
func refusedWhileWaiting(t *testing.T, op *operation, build func() *opWorld, principal func(w *opWorld) access.Principal, happen func(w *opWorld, p access.Principal), want error) {
	t.Helper()
	updates := 0
	w := build()
	call := op.prep(t, w, principal(w))
	w.fs.onUpdate(func(context.Context, int) { updates++ })
	if err := call.run(t.Context()); err != nil || updates == 0 {
		t.Fatalf("%s undisturbed = %v after %d Updates, want nil after at least one", op.name, err, updates)
	}

	w = build()
	p := principal(w)
	call = op.prep(t, w, p)
	names := []string{w.root.Username, w.alice.Username}
	var before storeState
	n, emitted := 0, 0
	w.fs.onUpdate(func(context.Context, int) {
		if n++; n == updates {
			happen(w, p)
			before, emitted = snapshot(t, w, names), len(w.events.all())
		}
	})
	if err := call.run(t.Context()); !errors.Is(err, want) {
		t.Errorf("%s = %v, want %v", op.name, err, want)
	}
	if n < updates {
		t.Fatalf("%s ran %d Updates, want the %d of its undisturbed run", op.name, n, updates)
	}
	if got := len(w.events.all()) - emitted; got != 0 {
		t.Errorf("%s emitted %d events, want none", op.name, got)
	}
	for _, d := range stateDiff(before, snapshot(t, w, names)) {
		t.Errorf("%s changed the store: %s", op.name, d)
	}
}

// TestWritesRecheckTheSession: a session authorises a write as the store
// holds it when the write runs, not as the request found it. Once it ended,
// or its user was disabled or deleted, while the write waited for the store,
// every operation answers ErrSessionGone.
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
		"user_deleted": func(t *testing.T, w *opWorld, p access.Principal) error {
			return w.mem.DeleteUser(t.Context(), p.User.ID)
		},
	}
	for _, op := range sessionWrites() {
		for name, end := range ends {
			t.Run(op.name+"_"+name, func(t *testing.T) {
				t.Parallel()
				build := func() *opWorld { return newOpWorld(t, worldOptions{scoped: true, rules: op.rules}) }
				refusedWhileWaiting(t, &op, build, func(w *opWorld) access.Principal { return w.actorFor(t, op.class) }, func(w *opWorld, p access.Principal) {
					if err := end(t, w, p); err != nil {
						t.Errorf("end the session: %v", err)
					}
				}, account.ErrSessionGone)
			})
		}
	}
}

// TestWritesRecheckTheRecentSignIn: an operation that asks a session for a
// recent sign-in asks again when its write runs, so one that ran out while
// the write waited for the store answers ErrRecentAuthRequired. An API key's
// creation and rotation ask for a full sign-in, which a later step-up does
// not stand in for.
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
			build := func() *opWorld {
				waited.Store(0)
				return newOpWorld(t, worldOptions{scoped: true, rules: rules, now: func() time.Time { return time.Now().Add(time.Duration(waited.Load())) }})
			}
			signedIn, waits := func(w *opWorld) access.Principal { return w.actorFor(t, op.class) }, 61*time.Second
			if op.name == "CreateAPIKey" || op.name == "RotateAPIKey" {
				waits = 45 * time.Second
				signedIn = func(w *opWorld) access.Principal {
					now := time.Now()
					p, _ := w.principalOf(t, &access.Session{
						ID: newSessionID(t), UserID: w.root.ID, AuthMethod: access.MethodPassword,
						CreatedAt: now, LastActivity: now, AuthTime: now.Add(-30 * time.Second), StepUpTime: now,
					})
					return p
				}
			}
			want := access.ErrRecentAuthRequired
			if op.name == "LinkPendingOIDC" {
				// The provider's sign-in ages by the same window and is asked
				// first; TestPendingProofBothBounds ages the session alone.
				want = account.ErrConfirmRequired
			}
			refusedWhileWaiting(t, &op, build, signedIn, func(*opWorld, access.Principal) { waited.Store(int64(waits)) }, want)
		})
	}
}
