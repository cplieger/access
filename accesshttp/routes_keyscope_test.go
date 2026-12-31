package accesshttp

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
	"github.com/cplieger/go/core/errcode"
	"github.com/cplieger/go/core/masked"
)

// A key under the right api_keys lists, renames and revokes its
// own user's keys, and a key under the right users reads SSO readiness; a key
// without the right is refused before the operation.
func TestKeyScopeRoutes(t *testing.T) {
	t.Parallel()
	t.Run("own_keys_by_key", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t, envOptions{})
		e.rootSession(t)
		k := e.mintKey(t, "root@home", account.NewKey{Label: "ci", Rights: []string{access.RightAPIKeys}})
		sibling := e.mintKey(t, "root@home", account.NewKey{Label: "agent", Rights: []string{"read"}})
		id := strconv.FormatInt(sibling.Key.ID, 10)
		if w := do(e.route(t, "authKeys"), withBearer(e.at(t, "authKeys", "", ""), k.Plaintext)); w.Code != http.StatusOK {
			t.Errorf("GET /apikeys by key = %d %s", w.Code, w.Body)
		}
		if w := do(e.route(t, "authKeyRename"), withBearer(e.at(t, "authKeyRename", id, jsonBody(t, NameRequest{Name: "deploy"})), k.Plaintext)); w.Code != http.StatusNoContent {
			t.Errorf("POST /apikeys/{id}/rename by key = %d %s", w.Code, w.Body)
		}
		if w := do(e.route(t, "authKeyRevoke"), withBearer(e.at(t, "authKeyRevoke", id, ""), k.Plaintext)); w.Code != http.StatusNoContent {
			t.Errorf("DELETE /apikeys/{id} by key = %d %s", w.Code, w.Body)
		}
	})
	t.Run("own_keys_without_the_right", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t, envOptions{})
		e.rootSession(t)
		k := e.mintKey(t, "root@home", account.NewKey{Label: "ci", Rights: []string{"read"}})
		w := do(e.route(t, "authKeys"), withBearer(e.at(t, "authKeys", "", ""), k.Plaintext))
		e.requireRefused(t, w, access.CodeRightRequired)
	})
	t.Run("readiness_by_admin_key", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t, envOptions{})
		e.rootSession(t)
		k := e.mintKey(t, "root@home", account.NewKey{Label: "ops", Rights: []string{access.RightUsers}})
		if w := do(e.route(t, "authAdminSSOReadiness"), withBearer(e.at(t, "authAdminSSOReadiness", "", ""), k.Plaintext)); w.Code != http.StatusOK {
			t.Errorf("GET /sso/readiness by an AdminScope key = %d %s", w.Code, w.Body)
		}
	})
	t.Run("readiness_by_non_owner_admin", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t, envOptions{})
		e.rootSession(t)
		e.createUser(t, "kim@home", adminRights)
		stale := e.storedSession(t, "kim@home", time.Hour, 0)
		if w := do(e.route(t, "authAdminSSOReadiness"), e.at(t, "authAdminSSOReadiness", "", "", stale)); w.Code != http.StatusOK {
			t.Errorf("GET /sso/readiness by a non-owner admin an hour after sign-in = %d %s", w.Code, w.Body)
		}
	})
}

// TestMixedCredentialsMounted pins standard rule 3.7 on the mounted
// handler: every route, the public ones included, since each reads the
// session cookie, answers a request carrying the session cookie and a
// Bearer key 400 auth_mixed_credentials with no reason and the
// challenge error="invalid_request" (RFC 6750 sec. 2 and sec. 3.1), lists
// the code, writes no session activity, ends no session, sets no cookie
// and audits nothing, since neither credential was read (rule 10.5).
func TestMixedCredentialsMounted(t *testing.T) {
	e := newEnv(t, envOptions{})
	e.useIdP(t, accesstest.IdPOptions{}, nil)
	e.createUser(t, "root@home", adminRights)
	cookie := e.sessionCookie(t, "root@home")
	key := e.mintKey(t, "root@home", account.NewKey{Label: "ci", Rights: []string{access.RightUsers, access.RightAPIKeys}})
	activity := func(t *testing.T) time.Time {
		t.Helper()
		s, found, err := e.mem.SessionByHash(t.Context(), access.SessionHash(cookie.Value))
		if err != nil || !found {
			t.Fatalf("SessionByHash = %v, %v; the session is gone", found, err)
		}
		return s.LastActivity
	}
	before := activity(t)
	checked := 0
	for _, rt := range e.h.Routes() {
		checked++
		t.Run(rt.Name, func(t *testing.T) {
			path := strings.ReplaceAll(rt.Path, "{id}", censusPathValue(t, rt))
			r := withBearer(requestAt(testOrigin, path, rt, censusBody(t, rt), cookie), key.Plaintext)
			if rt.Name == "authOIDCCallback" {
				// A callback that would sign in: its own flow cookie and state.
				b := newBrowser(t, cookie)
				r = withBearer(b.with(authorize(t, e.idp, e.startSignIn(t, b, ""))), key.Plaintext)
			}
			audits := len(e.audits.all())
			errs := len(e.errs.all())
			w := do(rt, r)
			got := e.errs.all()[errs:]
			if w.Code != http.StatusBadRequest || len(got) != 1 || got[0].Code != "auth_mixed_credentials" || got[0].Reason != "" {
				t.Fatalf("status %d, refusals %+v; want one 400 auth_mixed_credentials with no reason", w.Code, got)
			}
			if h, want := w.Header().Get("WWW-Authenticate"), `Bearer realm="access", error="invalid_request"`; h != want {
				t.Errorf("WWW-Authenticate = %q, want %q", h, want)
			}
			if !slices.Contains(rt.Codes, "auth_mixed_credentials") {
				t.Errorf("Codes %v, want auth_mixed_credentials listed", rt.Codes)
			}
			if ev := e.audits.all()[audits:]; len(ev) != 0 {
				t.Errorf("audit %+v, want none: neither credential was read (standard rule 10.5)", ev)
			}
			if got := activity(t); !got.Equal(before) {
				t.Errorf("LastActivity %v, want unchanged %v", got, before)
			}
			if set := w.Result().Cookies(); len(set) != 0 {
				t.Errorf("Set-Cookie %v, want none", set)
			}
		})
	}
	if checked < 70 {
		t.Errorf("%d routes checked, want every one", checked)
	}
}

// TestKeyOnPersonOnlyRoutePersonRequired: a key on a person-only route is
// refused with 403 person_required before any effect (the standard's rule
// 4.3; RFC 9110 sec. 15.5.4), even one holding every right. No effect
// includes the key's recorded use: a rotated key's new secret sent there
// leaves the previous secret verifying (rule 3.6).
func TestKeyOnPersonOnlyRoutePersonRequired(t *testing.T) {
	e := newEnv(t, envOptions{})
	e.createUser(t, "root@home", adminRights)
	e.sessionCookie(t, "root@home")
	rights := []string{access.RightUsers, access.RightAPIKeys}
	key := e.mintKey(t, "root@home", account.NewKey{Label: "ci", Rights: rights})
	old := e.mintKey(t, "root@home", account.NewKey{Label: "rotating", Rights: rights})
	rotated, err := e.svc.RotateAPIKey(t.Context(), account.OutOfBand("test"), old.Key.ID)
	if err != nil {
		t.Fatalf("RotateAPIKey: %v", err)
	}
	state := func(t *testing.T) string {
		t.Helper()
		users, uErr := e.mem.ListUsers(t.Context())
		keys, kErr := e.mem.ListAPIKeys(t.Context())
		if uErr != nil || kErr != nil {
			t.Fatalf("reading the store: %v, %v", uErr, kErr)
		}
		out := fmt.Sprintf("%+v %+v", users, keys)
		for i := range users {
			sessions, err := e.mem.SessionsByUserID(t.Context(), users[i].ID)
			if err != nil {
				t.Fatalf("SessionsByUserID: %v", err)
			}
			out += fmt.Sprintf(" %+v", sessions)
		}
		return out
	}
	before := state(t)
	checked := 0
	for _, rt := range e.h.Routes() {
		if rt.Class != ClassSession && rt.Class != ClassRecentAuth {
			continue
		}
		checked++
		t.Run(rt.Name, func(t *testing.T) {
			path := strings.ReplaceAll(rt.Path, "{id}", censusPathValue(t, rt))
			for name, secret := range map[string]masked.Secret{"key": key.Plaintext, "rotated_key_new_secret": rotated.Plaintext} {
				errs := len(e.errs.all())
				w := do(rt, withBearer(requestAt(testOrigin, path, rt, censusBody(t, rt)), secret))
				got := e.errs.all()[errs:]
				if w.Code != http.StatusForbidden || len(got) != 1 || got[0].Code != "person_required" {
					t.Fatalf("%s: status %d, refusals %+v; want one 403 person_required", name, w.Code, got)
				}
				if after := state(t); after != before {
					t.Errorf("%s: the store changed:\n%s\nwant\n%s", name, after, before)
				}
			}
			if !slices.Contains(rt.Codes, errcode.Code("person_required")) {
				t.Errorf("Codes %v, want person_required listed", rt.Codes)
			}
		})
	}
	if checked < 20 {
		t.Errorf("%d person-only routes checked, want every one", checked)
	}
	if p := e.keyPrincipal(t, old.Plaintext); p.KeyID != old.Key.ID {
		t.Errorf("the previous secret authenticates key %d, want %d: its overlap is still open", p.KeyID, old.Key.ID)
	}
}

// TestAdminKeyRevokeGuardsTarget: an admin key MUST NOT revoke an owner's
// or another admin's key (the standard's rule 3.12; ASVS 5.0 V8.2.2). The
// mounted authAdminKeyRevoke answers such a key 403 auth_forbidden with
// reason admin_target and keeps the key; a regular user's key is revoked.
func TestAdminKeyRevokeGuardsTarget(t *testing.T) {
	e := newEnv(t, envOptions{})
	cookie := e.rootSession(t)
	e.createUser(t, "kim@home", adminRights)
	actor := e.mintKey(t, "kim@home", account.NewKey{Label: "ops", Rights: []string{access.RightUsers}})
	revoke := func(t *testing.T, id int64, r ...*http.Cookie) *httptest.ResponseRecorder {
		t.Helper()
		req := e.at(t, "authAdminKeyRevoke", strconv.FormatInt(id, 10), "", r...)
		if len(r) == 0 {
			req = withBearer(req, actor.Plaintext)
		}
		return do(e.route(t, "authAdminKeyRevoke"), req)
	}
	ownerKey := e.mintKey(t, "root@home", account.NewKey{Label: "ci", Rights: []string{"read"}})
	got := e.requireRefused(t, revoke(t, ownerKey.Key.ID), access.CodeForbidden)
	if got.Reason != account.ReasonAdminTarget {
		t.Errorf("reason %q, want admin_target", got.Reason)
	}
	if !slices.Contains(e.route(t, "authAdminKeyRevoke").Codes, access.CodeForbidden) {
		t.Errorf("authAdminKeyRevoke's Codes lack auth_forbidden")
	}
	aliceKey := e.mintKey(t, "alice@home", account.NewKey{Label: "ci", Rights: []string{"read"}})
	e.requireStatus(t, revoke(t, aliceKey.Key.ID), http.StatusNoContent)
	e.requireStatus(t, revoke(t, ownerKey.Key.ID, cookie), http.StatusNoContent)
}
