package accesshttp

import (
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/cplieger/access"
)

// TestAdminUsersSecondFactorRows checks the UserMethodsView gaining
// totp and temporary_password{expires_at}: the admin list reads each from
// the user's records, and a lapsed temporary password lists as none.
func TestAdminUsersSecondFactorRows(t *testing.T) {
	e := newEnv(t, envOptions{})
	root := e.rootSession(t)
	e.createUser(t, "bob@home", access.RoleUser)
	now := time.Now().UTC().Truncate(time.Second)
	alice, bob := e.user(t, "alice@home"), e.user(t, "bob@home")
	if err := e.mem.SetTOTP(t.Context(), access.TOTP{UserID: alice.ID, Sealed: "sealed", CreatedAt: now}); err != nil {
		t.Fatalf("SetTOTP: %v", err)
	}
	live := now.Add(time.Hour)
	for id, exp := range map[int64]time.Time{alice.ID: live, bob.ID: now.Add(-time.Hour)} {
		if err := e.mem.SetTemporaryPassword(t.Context(), access.TemporaryPassword{UserID: id, Hash: access.NewHash("$argon2id$t"), CreatedAt: now.Add(-2 * time.Hour), ExpiresAt: exp}); err != nil {
			t.Fatalf("SetTemporaryPassword: %v", err)
		}
	}
	w := do(e.route(t, "authAdminUsers"), e.post(t, "authAdminUsers", "", root))
	views := decoded[[]UserView](t, e, w, http.StatusOK)
	want := map[string]UserMethodsView{
		"root@home":  {Password: true},
		"alice@home": {Password: true, TOTP: true, TemporaryPassword: &TemporaryPasswordView{ExpiresAt: live}},
		"bob@home":   {Password: true},
	}
	for _, v := range views {
		if w, ok := want[v.Username]; !ok || v.Methods == nil || !reflect.DeepEqual(*v.Methods, w) {
			t.Errorf("%s methods %s, want %+v", v.Username, indexedJSON(t, v.Methods), w)
		}
	}
	if n := strings.Count(w.Body.String(), `"temporary_password"`); n != 1 {
		t.Errorf("body %s holds temporary_password %d times, want only alice's", w.Body.String(), n)
	}
}
