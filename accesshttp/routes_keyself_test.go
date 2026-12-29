package accesshttp

import (
	"net/http"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
)

// GET /apikeys/self answers an API key its own entry and no other, whatever it
// may do: its rights and which of them count, its end, and after a rotation how
// long the secret it was asked with still works.
func TestKeySelf(t *testing.T) {
	t.Parallel()
	ask := func(t *testing.T, e *env, key access.Secret) KeyView {
		t.Helper()
		return decoded[KeyView](t, e, do(e.route(t, "authKeySelf"), withBearer(e.at(t, "authKeySelf", "", ""), key)), http.StatusOK)
	}
	t.Run("its_own_entry", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t, envOptions{})
		e.createUser(t, "root@home", adminRights)
		all := e.mintKey(t, "root@home", account.NewKey{Label: "all", Rights: adminRights})
		one := e.mintKey(t, "root@home", account.NewKey{Label: "backup", Rights: []string{"read"}, ExpiresIn: 72 * time.Hour})
		for _, k := range []account.CreatedKey{all, one} {
			got := ask(t, e, k.Plaintext)
			if got.ID != Number(k.Key.ID) || got.Label != k.Key.Label || len(got.Rights) != len(k.Key.Rights) || !got.ExpiresAt.Equal(k.Key.ExpiresAt) || got.ExpiresAt.IsZero() != (k.Key.ID == all.Key.ID) {
				t.Errorf("%s gets %+v, want its own entry %+v", k.Key.Label, got, k.Key)
			}
		}
	})
	t.Run("a_right_its_user_lost", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t, envOptions{})
		e.createUser(t, "root@home", adminRights)
		e.createUser(t, "kim@home", adminRights) // root is the owner, who has every right
		k := e.mintKey(t, "kim@home", account.NewKey{Label: "ops", Rights: []string{"read", access.RightUsers}})
		u := e.user(t, "kim@home")
		u.Rights = []string{"read"}
		if err := e.mem.UpdateUser(t.Context(), u); err != nil {
			t.Fatalf("UpdateUser: %v", err)
		}
		for _, r := range ask(t, e, k.Plaintext).Rights {
			if r.Counts != (r.Name == "read") {
				t.Errorf("right %s counts %t; its user has read alone", r.Name, r.Counts)
			}
		}
	})
	t.Run("the_old_secret_after_a_rotation", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t, envOptions{})
		e.createUser(t, "root@home", adminRights)
		old := e.mintKey(t, "root@home", account.NewKey{Label: "ci", Rights: []string{"read"}})
		rotated, err := e.svc.RotateAPIKey(t.Context(), account.OutOfBand("test"), old.Key.ID)
		if err != nil {
			t.Fatalf("RotateAPIKey: %v", err)
		}
		if got := ask(t, e, old.Plaintext); got.ID != Number(old.Key.ID) || got.PreviousUntil.IsZero() {
			t.Errorf("the old secret gets %+v, want the end of its overlap", got)
		}
		if got := ask(t, e, rotated.Plaintext); got.ID != Number(old.Key.ID) {
			t.Errorf("the new secret gets key %d, want %d", got.ID, old.Key.ID)
		}
		e.requireRefused(t, do(e.route(t, "authKeySelf"), withBearer(e.at(t, "authKeySelf", "", ""), old.Plaintext)), access.CodeKeyInvalid)
	})
}
