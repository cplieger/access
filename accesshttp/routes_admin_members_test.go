package accesshttp

import (
	"net/http"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/cplieger/access"
)

// TestRouteAuthAdminUserSessions pins the security standard's rule 3.12 and
// ASVS 5.0 V7.4.5 over the wire: an admin lists another account's sessions
// as SessionView rows, ends one by its ID with 204, and ends the rest with
// a count; the ended sessions no longer authenticate.
func TestRouteAuthAdminUserSessions(t *testing.T) {
	e := newEnv(t, envOptions{})
	root := e.rootSession(t)
	first, second := e.sessionCookie(t, "alice"), e.sessionCookie(t, "alice")
	aliceID := e.userID(t, "alice")
	list := func() []SessionView {
		return decoded[[]SessionView](t, e, do(e.route(t, "authAdminUserSessions"), e.at(t, "authAdminUserSessions", aliceID, "", root)), http.StatusOK)
	}
	views := list()
	if len(views) != 2 || views[0].Current || views[1].Current {
		t.Fatalf("authAdminUserSessions = %+v, want alice's two, neither the caller's", views)
	}
	rt := e.route(t, "authAdminUserSessionRevoke")
	e.requireStatus(t, do(rt, requestAt(testOrigin, pathWith(rt, aliceID, views[0].ID), rt, "", root)), http.StatusNoContent)
	if left := list(); len(left) != 1 || left[0].ID != views[1].ID {
		t.Errorf("after ending %s alice holds %+v", views[0].ID, left)
	}
	ended := decoded[SessionsEndedResponse](t, e, do(e.route(t, "authAdminUserSessionsRevoke"), e.at(t, "authAdminUserSessionsRevoke", aliceID, "", root)), http.StatusOK)
	if ended.Ended != 1 {
		t.Errorf("authAdminUserSessionsRevoke answered %+v, want 1 ended", ended)
	}
	for _, c := range []*http.Cookie{first, second} {
		w := do(e.route(t, "authMe"), e.at(t, "authMe", "", "", c))
		e.requireRefused(t, w, access.CodeSessionExpired)
	}
	if n := len(list()); n != 0 {
		t.Errorf("alice holds %d sessions after all were ended", n)
	}
}

// TestRouteAuthAdminUserPasskeys: an admin lists another account's
// passkeys and removes one by its ID; the last way in is refused
// auth_last_method.
func TestRouteAuthAdminUserPasskeys(t *testing.T) {
	e := newEnv(t, envOptions{passkeys: true})
	root := e.rootSession(t)
	alice := e.user(t, "alice")
	alice.PasswordHash = access.Hash{}
	if err := e.mem.UpdateUser(t.Context(), alice); err != nil {
		t.Fatalf("UpdateUser(alice): %v", err)
	}
	var ids []int64
	for _, cred := range []string{"cred-a", "cred-b"} {
		pk := &access.PasskeyCredential{UserID: alice.ID, CredentialID: []byte(cred), PublicKey: []byte("pk"), RPID: testRPID, CreatedAt: time.Now()}
		if err := e.mem.CreatePasskey(t.Context(), pk); err != nil {
			t.Fatalf("CreatePasskey: %v", err)
		}
		ids = append(ids, pk.ID)
	}
	aliceID := e.userID(t, "alice")
	views := decoded[[]PasskeyView](t, e, do(e.route(t, "authAdminUserPasskeys"), e.at(t, "authAdminUserPasskeys", aliceID, "", root)), http.StatusOK)
	got := []int64{}
	for _, v := range views {
		got = append(got, v.ID)
		if !v.Removable {
			t.Errorf("passkey %d of two lists as not removable", v.ID)
		}
	}
	if !slices.Equal(got, ids) {
		t.Fatalf("authAdminUserPasskeys = %v, want %v", got, ids)
	}
	rt := e.route(t, "authAdminUserPasskeyRemove")
	remove := func(id int64) *http.Request {
		return requestAt(testOrigin, pathWith(rt, aliceID, strconv.FormatInt(id, 10)), rt, "", root)
	}
	e.requireStatus(t, do(rt, remove(ids[0])), http.StatusNoContent)
	e.requireRefused(t, do(rt, remove(ids[1])), access.CodeLastMethod)
	if left, err := e.mem.PasskeysByUserID(t.Context(), alice.ID); err != nil || len(left) != 1 || left[0].ID != ids[1] {
		t.Errorf("alice holds %+v (%v), want passkey %d alone", left, err, ids[1])
	}
}

// TestAdminItemPathRefused: a malformed {item} is refused auth_bad_request
// naming the item, before any account call, as a malformed {id} is.
func TestAdminItemPathRefused(t *testing.T) {
	e := newEnv(t, envOptions{})
	root := e.rootSession(t)
	for name, item := range map[string]string{"authAdminUserSessionRevoke": "zz", "authAdminUserPasskeyRemove": "0"} {
		rt := e.route(t, name)
		got := e.requireRefused(t, do(rt, requestAt(testOrigin, pathWith(rt, e.userID(t, "alice"), item), rt, "", root)), access.CodeBadRequest)
		if got.Reason != pathItemKey {
			t.Errorf("%s with item %q: reason %q, want %q", name, item, got.Reason, pathItemKey)
		}
	}
}
