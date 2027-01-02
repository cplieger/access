package accesshttp

import (
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
	"github.com/cplieger/go/core/errcode"
	"github.com/cplieger/go/core/masked"
)

// GET /apikeys/self answers an API key its own entry and no other, whatever it
// may do: its rights and which of them count, its end, and after a rotation how
// long the secret it was asked with still works.
func TestKeySelf(t *testing.T) {
	t.Parallel()
	ask := func(t *testing.T, e *env, key masked.Secret) KeyView {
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
			want := keyView(&k.Key, k.Key.Rights, "", time.Now())
			want.LastUsedAt = got.LastUsedAt // this request's
			if jsonBody(t, got) != jsonBody(t, want) || got.LastUsedAt.IsZero() {
				t.Errorf("%s gets %+v, want its own entry %+v", k.Key.Label, got, want)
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
		want := []RightView{{Name: "read", Counts: true}, {Name: access.RightUsers}}
		if got := ask(t, e, k.Plaintext).Rights; !slices.Equal(got, want) {
			t.Errorf("rights %+v, want %+v: its user has read alone", got, want)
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
		if got := ask(t, e, old.Plaintext); got.ID != Number(old.Key.ID) || !got.PreviousUntil.Equal(rotated.Key.PreviousUntil) {
			t.Errorf("the old secret gets %+v, want the end of its overlap, %v", got, rotated.Key.PreviousUntil)
		}
		if got := ask(t, e, rotated.Plaintext); got.ID != Number(old.Key.ID) || !got.PreviousUntil.IsZero() {
			t.Errorf("the new secret gets %+v, want key %d and no overlap left", got, old.Key.ID)
		}
		e.requireRefused(t, do(e.route(t, "authKeySelf"), withBearer(e.at(t, "authKeySelf", "", ""), old.Plaintext)), access.CodeKeyInvalid)
	})
	// What the route refuses in clear it refuses before the app's Admit hook, whose budget
	// a stranger would spend otherwise, as every other route does.
	t.Run("the_hook_hears_of_no_refused_one", func(t *testing.T) {
		t.Parallel()
		for name, takes := range map[string]func(access.ClientAddr) bool{"never": nil, "not_from_there": func(access.ClientAddr) bool { return false }} {
			asked := 0
			e := newEnv(t, envOptions{
				authn: func(_ *env, c *access.Config) { c.PlainKeys = takes },
				handler: func(c *Config) {
					c.Admit, c.AdmitCodes = func(*http.Request, string) error { asked++; return nil }, []errcode.Code{"app_busy"}
				},
			})
			e.createUser(t, "root@home", adminRights)
			k := e.mintKey(t, "root@home", account.NewKey{Label: "widget", Rights: []string{"read"}})
			r := withBearer(e.at(t, "authKeySelf", "", ""), k.Plaintext)
			r.TLS = nil
			e.requireRefused(t, do(e.route(t, "authKeySelf"), r), access.CodeHTTPSRequired)
			if asked != 0 {
				t.Errorf("keys in clear %s: the hook was asked %d times, want none", name, asked)
			}
		}
	})
	t.Run("over_https_nobody_asks_where_from", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t, envOptions{authn: func(_ *env, c *access.Config) {
			c.PlainKeys = func(access.ClientAddr) bool { t.Error("PlainKeys was asked about a request over HTTPS"); return false }
		}})
		e.createUser(t, "root@home", adminRights)
		ask(t, e, e.mintKey(t, "root@home", account.NewKey{Label: "ci", Rights: []string{"read"}}).Plaintext)
	})
	t.Run("in_clear_at_home", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t, envOptions{authn: func(_ *env, c *access.Config) { c.PlainKeys = func(access.ClientAddr) bool { return true } }})
		e.createUser(t, "root@home", adminRights)
		k := e.mintKey(t, "root@home", account.NewKey{Label: "widget", Rights: []string{"read"}})
		ops := e.mintKey(t, "root@home", account.NewKey{Label: "ops", Rights: []string{"read", access.RightUsers}})
		plain := func(route string, key masked.Secret) *http.Request {
			r := withBearer(e.at(t, route, "", ""), key)
			r.TLS = nil
			return r
		}
		got := decoded[KeyView](t, e, do(e.route(t, "authKeySelf"), plain("authKeySelf", k.Plaintext)), http.StatusOK)
		if got.ID != Number(k.Key.ID) {
			t.Errorf("a key in clear gets %+v, want its own entry", got)
		}
		refused := e.requireRefused(t, do(e.route(t, "authKeySelf"), plain("authKeySelf", ops.Plaintext)), access.CodeHTTPSRequired)
		if refused.Reason != ReasonKeyManages {
			t.Errorf("a key that manages people is refused with the reason %q, want %s", refused.Reason, ReasonKeyManages)
		}
		used := func() time.Time {
			key, _, err := e.mem.APIKeyByID(t.Context(), k.Key.ID)
			if err != nil {
				t.Fatal(err)
			}
			return key.LastUsedAt
		}
		before := used()
		for _, route := range []string{"authKeys", "authAdminUsers", "authMe", "authLoginPassword", "authLogout"} {
			e.requireRefused(t, do(e.route(t, route), plain(route, k.Plaintext)), access.CodeHTTPSRequired)
		}
		if !used().Equal(before) {
			t.Error("a route that takes nothing in clear counted the key as used")
		}
	})
}
