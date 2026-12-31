package account_test

import (
	"fmt"
	"slices"
	"testing"

	"github.com/cplieger/access"
)

// standing is what a person signs in with, and the sessions they have.
type standing struct {
	user      *access.User
	methods   string // beside the password
	sessions  []string
	temporary bool // a temporary password waits to be used
}

func standings(t *testing.T, w *opWorld) map[int64]standing {
	t.Helper()
	users, err := w.mem.ListUsers(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	out := map[int64]standing{}
	for i := range users {
		u := &users[i]
		passkeys, err := w.mem.PasskeysByUserID(t.Context(), u.ID)
		if err != nil {
			t.Fatal(err)
		}
		var ids []int64
		for k := range passkeys {
			ids = append(ids, passkeys[k].ID)
		}
		slices.Sort(ids)
		phone, _, err := w.mem.TOTPByUserID(t.Context(), u.ID)
		if err != nil {
			t.Fatal(err)
		}
		saved, _, err := w.mem.RecoveryCodeByUserID(t.Context(), u.ID)
		if err != nil {
			t.Fatal(err)
		}
		_, temporary, err := w.mem.TemporaryPasswordByUserID(t.Context(), u.ID)
		if err != nil {
			t.Fatal(err)
		}
		out[u.ID] = standing{user: u, temporary: temporary, methods: fmt.Sprint(ids, phone.CreatedAt, saved.Hash.Key(), u.OIDC), sessions: sessionIDsOf(t, w.fixture, u.ID)}
	}
	return out
}

// everybodyManages gives every stored user users, so that each of them can have
// given somebody a temporary password.
func everybodyManages(t *testing.T, w *opWorld) {
	t.Helper()
	users, err := w.mem.ListUsers(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for i := range users {
		if u := &users[i]; !u.May(access.RightUsers) {
			u.Rights = append(u.Rights, access.RightUsers)
			if err := w.mem.UpdateUser(t.Context(), u); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// TestGenerations holds every operation to what access.User says of its two
// generations. A sign-in with a temporary password, a link for a new password and
// a temporary password that somebody gave go on under the one they began with, so
// an operation that forgets to raise it leaves them open to whoever is meant to be
// out.
func TestGenerations(t *testing.T) {
	t.Parallel()
	for _, op := range operations() {
		t.Run(op.name, func(t *testing.T) {
			t.Parallel()
			w := newOpWorld(t, worldOptions{empty: op.empty})
			call := op.prep(t, w, w.actorFor(t, op.class))
			everybodyManages(t, w)
			before := standings(t, w)
			if err := call.run(t.Context()); err != nil {
				t.Fatalf("%s = %v", op.name, err)
			}
			for id, now := range standings(t, w) {
				was, there := before[id]
				if !there {
					continue
				}
				a, b := was.user, now.user
				password := !a.PasswordHash.Equal(b.PasswordHash)
				back := password && !b.PasswordHash.IsZero() || a.Enabled != b.Enabled || a.Owner != b.Owner || a.May(access.RightUsers) != b.May(access.RightUsers)
				used := was.temporary && !now.temporary && op.name != "ApplySSO" // which calls it off
				if (back || used) && b.RecoveryGeneration <= a.RecoveryGeneration {
					t.Errorf("user %d got a password, used a temporary one, or is somebody else to the app, and RecoveryGeneration stays at %d", id, b.RecoveryGeneration)
				}
				// Whoever signs out takes nothing back from anybody.
				ended := op.name != "Logout" && slices.ContainsFunc(was.sessions, func(s string) bool { return !slices.Contains(now.sessions, s) })
				if (back || password || ended || was.methods != now.methods || b.RecoveryGeneration > a.RecoveryGeneration) && b.GrantGeneration <= a.GrantGeneration {
					t.Errorf("user %d has other ways to sign in, or fewer sessions, and GrantGeneration stays at %d", id, b.GrantGeneration)
				}
			}
		})
	}
}
