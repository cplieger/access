package account_test

import (
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
)

// censusPrincipal is one principal of the census matrix, built fresh for
// each cell.
type censusPrincipal struct {
	make func(t *testing.T, w *opWorld) access.Principal
	name string
}

func censusPrincipals() []censusPrincipal {
	key := func(user func(w *opWorld) *access.User, rights ...string) func(t *testing.T, w *opWorld) access.Principal {
		return func(t *testing.T, w *opWorld) access.Principal {
			p, _ := w.keyPrincipalFor(t, w.authn, user(w), time.Time{}, nil, rights...)
			return p
		}
	}
	root := func(w *opWorld) *access.User { return w.root }
	alice := func(w *opWorld) *access.User { return w.alice }
	return []censusPrincipal{
		{name: "zero", make: func(*testing.T, *opWorld) access.Principal { return access.Principal{} }},
		{name: "full", make: func(t *testing.T, w *opWorld) access.Principal {
			return w.sessionPrincipal(t, w.root, time.Now().Add(-time.Hour))
		}},
		{name: "recent", make: func(t *testing.T, w *opWorld) access.Principal { return w.recent(t, w.root) }},
		{name: "recent_user", make: func(t *testing.T, w *opWorld) access.Principal { return w.recent(t, w.alice) }},
		{name: "unscoped_key", make: key(root)},
		{name: "users_key_of_a_plain_user", make: key(alice, usersKey...)},
		{name: "users_key", make: key(root, usersKey...)},
		{name: "keys_key", make: key(root, access.RightAPIKeys)},
		{name: "sign_in_key", make: key(root, access.RightSignIn)},
		{name: "custom_none", make: func(t *testing.T, w *opWorld) access.Principal { return w.customPrincipal(t, "agent", 0) }},
		{name: "custom_every", make: func(t *testing.T, w *opWorld) access.Principal {
			return w.customPrincipal(t, "agent", 0, adminRights...)
		}},
		{name: "bypass", make: func(t *testing.T, w *opWorld) access.Principal { return w.bypassPrincipal(t) }},
	}
}

// censusAnswer is the census cell for a principal calling op directly: nil
// where the call goes through. The zero principal is plain, so an operation
// refusing plain HTTP there refuses it first.
func censusAnswer(op *operation, who string) error {
	if who == "zero" && op.transport == plainRefused {
		return access.ErrHTTPSRequired
	}
	sessionAnswer := func(passes ...string) error {
		switch {
		case slices.Contains(passes, who):
			return nil
		case who == "full":
			return access.ErrRecentAuthRequired
		}
		return account.ErrSessionRequired
	}
	keyAnswer := func(key string, session error) error {
		switch who {
		case key:
			return nil
		case "unscoped_key", "users_key_of_a_plain_user", "users_key", "keys_key", "sign_in_key":
			return account.ErrRightRequired
		}
		return session
	}
	// Whoever manages nobody is refused by the Policy, for want of users.
	manager := func(session error) error {
		if who == "recent_user" {
			return account.ErrPolicyRefused
		}
		return session
	}
	switch op.class {
	case classSession:
		return sessionAnswer("full", "recent", "recent_user")
	case classSignIn:
		if who == "recent_user" {
			return account.ErrPolicyRefused
		}
		return keyAnswer("sign_in_key", sessionAnswer("recent"))
	case classRecentAuth:
		if (op.ownerOnly || op.manages) && who == "recent_user" {
			return account.ErrPolicyRefused
		}
		return sessionAnswer("recent", "recent_user")
	case classKey:
		if slices.Contains([]string{"unscoped_key", "users_key_of_a_plain_user", "users_key", "keys_key", "sign_in_key"}, who) {
			return nil
		}
		return account.ErrKeyRequired
	case classAdminScope:
		return keyAnswer("users_key", manager(sessionAnswer("full", "recent")))
	case classManageUsers:
		return keyAnswer("users_key", manager(sessionAnswer("recent")))
	case classOwnKeys:
		return keyAnswer("keys_key", sessionAnswer("full", "recent", "recent_user"))
	case classCreateKeys:
		return keyAnswer("keys_key", sessionAnswer("recent", "recent_user"))
	case classOutOfBand:
		return account.ErrPolicyRefused
	default:
		return nil
	}
}

func TestDirectCensusMatrix(t *testing.T) {
	t.Parallel()
	for _, op := range operations() {
		if op.class == classPublic {
			continue
		}
		t.Run(op.name, func(t *testing.T) {
			t.Parallel()
			w := newOpWorld(t, worldOptions{})
			w.census = true
			for _, who := range censusPrincipals() {
				p := who.make(t, w)
				call := op.prep(t, w, p)
				want := censusAnswer(&op, who.name)
				err := call.run(t.Context())
				switch {
				case want == nil && err != nil:
					t.Errorf("%s: %s = %v, want it to go through", who.name, op.name, err)
				case want != nil && !errors.Is(err, want):
					t.Errorf("%s: %s = %v, want %v", who.name, op.name, err, want)
				}
			}
		})
	}
	t.Run("user_naming", censusUserNaming)
}

// censusUserNaming holds the cells of the operations that name a user: a
// recent session without users is refused alike for an existing and a
// missing user, and a key with users acts on nobody who manages users.
func censusUserNaming(t *testing.T) {
	t.Parallel()
	const missing = int64(1) << 40
	for _, tc := range []struct {
		call func(t *testing.T, w *opWorld, p access.Principal, id int64) error
		name string
	}{
		{name: "UpdateUser", call: func(t *testing.T, w *opWorld, p access.Principal, id int64) error {
			u, found, err := w.mem.UserByID(t.Context(), id)
			change := account.UserChange{Rights: new(userRights), Enabled: new(true)}
			if err == nil && found {
				change = account.UserChange{Rights: new(u.Rights), Enabled: new(u.Enabled)}
			}
			_, err = w.svc.UpdateUser(t.Context(), p, id, change)
			return err
		}},
		{name: "DeleteUsers", call: func(t *testing.T, w *opWorld, p access.Principal, id int64) error {
			return deleteUser(t.Context(), w.svc, p, id)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := newOpWorld(t, worldOptions{})
			target := w.user(t)
			existing := tc.call(t, w, w.recent(t, w.alice), target.ID)
			absent := tc.call(t, w, w.recent(t, w.alice), missing)
			if !errors.Is(existing, account.ErrPolicyRefused) || !errors.Is(absent, account.ErrPolicyRefused) || existing.Error() != absent.Error() {
				t.Errorf("a recent session without users on an existing user = %v and on a missing one = %v, want one ErrPolicyRefused for both", existing, absent)
			}
			if storedUser(t, w.mem, target.ID) == nil {
				t.Error("the refused call changed the target")
			}
			admin := w.user(t)
			admin.Rights = adminRights
			if err := w.mem.UpdateUser(t.Context(), admin); err != nil {
				t.Fatalf("UpdateUser: %v", err)
			}
			key, _ := w.keyPrincipalFor(t, w.authn, w.root, time.Time{}, nil, adminRights...)
			if err := tc.call(t, w, key, admin.ID); reason(err) != "admin_target" {
				t.Errorf("a key with users on somebody who manages users = %v, want admin_target", err)
			}
			if err := tc.call(t, w, key, w.user(t).ID); err != nil {
				t.Errorf("a key with users on a plain target = %v, want it to go through", err)
			}
		})
	}
}

func TestKeyAuthorityEveryWrite(t *testing.T) {
	t.Parallel()
	want := []string{"AdminUnlinkOIDC", "ApplySSO", "CreateAPIKey", "CreateInvite", "CreateUser", "DeleteUsers", "RenameAPIKey", "RevokeAPIKey", "RevokeAnyAPIKey", "RevokeInvite", "SendInvite", "UpdateUser"}
	var (
		mu      sync.Mutex
		reached []string
	)
	for _, op := range operations() {
		if op.class == classPublic {
			continue
		}
		t.Run(op.name, func(t *testing.T) {
			t.Parallel()
			w := newOpWorld(t, worldOptions{})
			p, _ := w.keyPrincipalFor(t, w.authn, w.root, time.Time{}, nil, slices.Concat(adminRights, keysAlone)...)
			call := op.prep(t, w, p)
			w.fs.resetRecord()
			err := call.run(t.Context())
			if errors.Is(err, account.ErrSessionRequired) || reason(err) == "out_of_band_only" {
				return
			}
			if err != nil {
				t.Fatalf("%s by a key with every right = %v", op.name, err)
			}
			calls := w.fs.recorded()
			for _, n := range mutatingUpdates(calls) {
				mu.Lock()
				reached = append(reached, op.name)
				mu.Unlock()
				var first []string
				for _, c := range calls {
					if c.update == n && c.name != "Update" && len(first) < 2 {
						first = append(first, c.name)
					}
				}
				if !slices.Equal(first, []string{"APIKeyByID", "UserByID"}) {
					t.Errorf("%s's writing Update %d first read %v, want the key's APIKeyByID and its user's UserByID", op.name, n, first)
				}
			}
		})
	}
	t.Cleanup(func() {
		mu.Lock()
		defer mu.Unlock()
		slices.Sort(reached)
		if got := slices.Compact(reached); !slices.Equal(got, want) {
			t.Errorf("writes a key reached = %v, want %v", got, want)
		}
	})
}

// mutatingUpdates are the ordinals of the Updates in calls that wrote.
func mutatingUpdates(calls []storeCall) []int {
	var out []int
	for _, c := range calls {
		if c.update > 0 && c.name != "Update" && isWrite(c.name) && !slices.Contains(out, c.update) {
			out = append(out, c.update)
		}
	}
	return out
}
