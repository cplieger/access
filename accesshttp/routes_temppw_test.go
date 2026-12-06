package accesshttp

import (
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
)

// issueTemporary posts authAdminTemporaryPassword for name with body under
// cookie on origin.
func (e *env) issueTemporary(t *testing.T, origin, name, body string, cookie *http.Cookie) *http.Request {
	t.Helper()
	rt := e.route(t, "authAdminTemporaryPassword")
	return requestAt(origin, strings.Replace(rt.Path, "{id}", e.userID(t, name), 1), rt, body, cookie)
}

// TestRouteAuthAdminTemporaryPassword checks authAdminTemporaryPassword's
// request and answer: the body decodes into TemporaryPasswordOptions, and
// the answer serialises IssuedTemporaryPassword.
func TestRouteAuthAdminTemporaryPassword(t *testing.T) {
	const origin = "https://grelot.example"
	withOrigin := envOptions{rules: func(r *account.Rules) { r.HTTPSOrigin = origin }}
	t.Run("usable", func(t *testing.T) {
		e := newEnv(t, withOrigin)
		root := e.rootSession(t)
		before := time.Now()
		w := do(e.route(t, "authAdminTemporaryPassword"), e.issueTemporary(t, testOrigin, "alice", `{"ttl_hours":2}`, root))
		got := decoded[TemporaryPasswordResponse](t, e, w, http.StatusOK)
		// Shown as XXXX-XXXX-XXXX-XXXX; 2 hours from the issue.
		if len(got.Password) != 19 || strings.Count(got.Password, "-") != 3 {
			t.Errorf("password %q, want XXXX-XXXX-XXXX-XXXX", got.Password)
		}
		if lo, hi := before.Add(2*time.Hour), time.Now().Add(2*time.Hour); got.ExpiresAt.Before(lo.Add(-time.Second)) || got.ExpiresAt.After(hi.Add(time.Second)) {
			t.Errorf("expires_at %v, want 2 hours after the issue", got.ExpiresAt)
		}
		if got.HTTPSOrigin != origin || got.Dormant || got.PasswordKept {
			t.Errorf("answer %+v, want https_origin %s and both flags false", got, origin)
		}
		for _, key := range []string{`"dormant":false`, `"password_kept":false`} {
			if !strings.Contains(w.Body.String(), key) {
				t.Errorf("body %s lacks %s", w.Body.String(), key)
			}
		}
		rec, found, err := e.mem.TemporaryPasswordByUserID(t.Context(), e.user(t, "alice").ID)
		if err != nil || !found || !rec.ExpiresAt.Equal(got.ExpiresAt) || !e.user(t, "alice").PasswordHash.IsZero() {
			t.Errorf("record %+v (%t, %v), alice's password kept %t; want the answer's record and no password", rec, found, err, !e.user(t, "alice").PasswordHash.IsZero())
		}
	})
	t.Run("no_origin", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		root := e.rootSession(t)
		w := do(e.route(t, "authAdminTemporaryPassword"), e.issueTemporary(t, testOrigin, "alice", `{}`, root))
		e.requireStatus(t, w, http.StatusOK)
		if strings.Contains(w.Body.String(), `"https_origin"`) {
			t.Errorf("body %s holds https_origin with no Rules.HTTPSOrigin", w.Body.String())
		}
	})
	// Dormant and password_kept are what the issuing Update decided
	// (an unlinked non-owner under SSOOnly).
	t.Run("dormant", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		e.createUser(t, "root", access.RoleAdmin)
		e.createUser(t, "alice", access.RoleUser)
		root := e.sessionCookie(t, "root")
		if err := e.mem.SetSSOMode(t.Context(), account.SSOOnly); err != nil {
			t.Fatalf("SetSSOMode: %v", err)
		}
		w := do(e.route(t, "authAdminTemporaryPassword"), e.issueTemporary(t, testOrigin, "alice", `{}`, root))
		got := decoded[TemporaryPasswordResponse](t, e, w, http.StatusOK)
		if !got.Dormant || !got.PasswordKept || e.user(t, "alice").PasswordHash.IsZero() {
			t.Errorf("answer %+v, alice's password kept %t; want dormant and password_kept, the password kept", got, !e.user(t, "alice").PasswordHash.IsZero())
		}
	})
	// The body's three fields reach TemporaryPasswordOptions.
	t.Run("options", func(t *testing.T) {
		e := newEnv(t, passkeys)
		root := e.rootSession(t)
		e.enrol(t, "alice")
		key := e.mintKey(t, "alice", account.NewKey{Label: "ci"})
		w := do(e.route(t, "authAdminTemporaryPassword"), e.issueTemporary(t, testOrigin, "alice", `{"revoke_passkeys":true,"keep_keys":true}`, root))
		e.requireStatus(t, w, http.StatusOK)
		alice := e.user(t, "alice")
		passkeys, err := e.mem.PasskeysByUserID(t.Context(), alice.ID)
		if err != nil || len(passkeys) != 0 {
			t.Errorf("alice's passkeys %d (%v), want revoked", len(passkeys), err)
		}
		if keys, err := e.mem.ListAPIKeysByUserID(t.Context(), alice.ID); err != nil || len(keys) != 1 || keys[0].ID != key.Key.ID {
			t.Errorf("alice's keys %+v (%v), want key %d kept", keys, err, key.Key.ID)
		}
	})
	// Issuing answers a new secret, so it is refused.
	t.Run("plain_refused", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		e.createUser(t, "root", access.RoleAdmin)
		e.createUser(t, "alice", access.RoleUser)
		w := do(e.route(t, "authAdminTemporaryPassword"), e.issueTemporary(t, plainOrigin, "alice", `{}`, e.transportSession(t, "root", false)))
		e.requireRefused(t, w, access.CodeHTTPSRequired)
		if _, found, err := e.mem.TemporaryPasswordByUserID(t.Context(), e.user(t, "alice").ID); err != nil || found {
			t.Errorf("record stored (%t, %v), want none", found, err)
		}
	})
	// Never for yourself.
	t.Run("self_recovery", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		root := e.rootSession(t)
		got := e.requireRefused(t, do(e.route(t, "authAdminTemporaryPassword"), e.issueTemporary(t, testOrigin, "root", `{}`, root)), access.CodeForbidden)
		if got.Reason != account.ReasonSelfRecovery {
			t.Errorf("reason %q, want %q", got.Reason, account.ReasonSelfRecovery)
		}
	})
	// A linked non-owner under SSOForLinked is refused, reason linked.
	t.Run("linked", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		root := e.rootSession(t)
		e.keepDormant(t, "alice")
		got := e.requireRefused(t, do(e.route(t, "authAdminTemporaryPassword"), e.issueTemporary(t, testOrigin, "alice", `{}`, root)), access.CodeSSOOnly)
		if got.Reason != ReasonLinked {
			t.Errorf("reason %q, want %q", got.Reason, ReasonLinked)
		}
	})
}

// TestAdminUsersSecondFactorRows checks the UserMethodsView gaining
// totp and temporary_password{expires_at}: the admin list reads each from
// the user's records, and a lapsed temporary password lists as none.
func TestAdminUsersSecondFactorRows(t *testing.T) {
	e := newEnv(t, envOptions{})
	root := e.rootSession(t)
	e.createUser(t, "bob", access.RoleUser)
	now := time.Now().UTC().Truncate(time.Second)
	alice, bob := e.user(t, "alice"), e.user(t, "bob")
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
		"root":  {Password: true},
		"alice": {Password: true, TOTP: true, TemporaryPassword: &TemporaryPasswordView{ExpiresAt: live}},
		"bob":   {Password: true},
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
