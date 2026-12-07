package accesshttp

import (
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
)

// A key under CreateKeysScope lists, renames and revokes its
// own user's keys, and a key under AdminScope reads SSO readiness; a key
// without the scope is refused before the operation.
func TestKeyScopeRoutes(t *testing.T) {
	t.Parallel()
	t.Run("own_keys_by_key", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t, allScopes)
		e.rootSession(t)
		k := e.mintKey(t, "root", account.NewKey{Label: "ci", Scopes: []string{scopeKeysName}})
		sibling := e.mintKey(t, "root", account.NewKey{Label: "agent"})
		id := strconv.FormatInt(sibling.Key.ID, 10)
		if w := do(e.route(t, "authKeys"), bearer(e.at(t, "authKeys", "", ""), k.Plaintext)); w.Code != http.StatusOK {
			t.Errorf("GET /apikeys by key = %d %s", w.Code, w.Body)
		}
		if w := do(e.route(t, "authKeyRename"), bearer(e.at(t, "authKeyRename", id, jsonBody(t, NameRequest{Name: "deploy"})), k.Plaintext)); w.Code != http.StatusNoContent {
			t.Errorf("PUT /apikeys/{id} by key = %d %s", w.Code, w.Body)
		}
		if w := do(e.route(t, "authKeyRevoke"), bearer(e.at(t, "authKeyRevoke", id, ""), k.Plaintext)); w.Code != http.StatusNoContent {
			t.Errorf("DELETE /apikeys/{id} by key = %d %s", w.Code, w.Body)
		}
	})
	t.Run("own_keys_without_the_scope", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t, allScopes)
		e.rootSession(t)
		k := e.mintKey(t, "root", account.NewKey{Label: "ci", Scopes: []string{"read"}})
		w := do(e.route(t, "authKeys"), bearer(e.at(t, "authKeys", "", ""), k.Plaintext))
		e.requireRefused(t, w, access.CodeScopeRequired)
	})
	t.Run("readiness_by_admin_key", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t, allScopes)
		e.rootSession(t)
		k := e.mintKey(t, "root", account.NewKey{Label: "ops", Scopes: []string{scopeAdminName}})
		if w := do(e.route(t, "authAdminSSOReadiness"), bearer(e.at(t, "authAdminSSOReadiness", "", ""), k.Plaintext)); w.Code != http.StatusOK {
			t.Errorf("GET /sso/readiness by an AdminScope key = %d %s", w.Code, w.Body)
		}
	})
	t.Run("readiness_by_non_owner_admin", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t, envOptions{})
		e.rootSession(t)
		e.createUser(t, "kim", access.RoleAdmin)
		stale := e.storedSession(t, "kim", time.Hour, 0)
		if w := do(e.route(t, "authAdminSSOReadiness"), e.at(t, "authAdminSSOReadiness", "", "", stale)); w.Code != http.StatusOK {
			t.Errorf("GET /sso/readiness by a non-owner admin an hour after sign-in = %d %s", w.Code, w.Body)
		}
	})
}

// TestMixedCredentialsMounted pins standard rule 3.7 on the mounted
// handler: every route that authenticates answers a request carrying the
// session cookie and a Bearer key 400 auth_bad_request with reason
// mixed_credentials and the challenge error="invalid_request" (RFC 6750
// sec. 2 and sec. 3.1), lists the code, writes no session activity and
// audits the refusal under that reason.
func TestMixedCredentialsMounted(t *testing.T) {
	e := newEnv(t, allScopes)
	e.createUser(t, "root", access.RoleAdmin)
	cookie := e.sessionCookie(t, "root")
	key := e.mintKey(t, "root", account.NewKey{Label: "ci", Scopes: []string{scopeAdminName, scopeUsersName, scopeKeysName}})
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
		if rt.Class == ClassPublic {
			continue
		}
		checked++
		t.Run(rt.Name, func(t *testing.T) {
			path := strings.NewReplacer("{id}", censusPathValue(t, rt), "{method}", censusPathValue(t, rt)).Replace(rt.Path)
			r := bearer(requestAt(testOrigin, path, rt, censusBody(t, rt), cookie), key.Plaintext)
			audits := len(e.audits.all())
			errs := len(e.errs.all())
			w := do(rt, r)
			got := e.errs.all()[errs:]
			if w.Code != http.StatusBadRequest || len(got) != 1 || got[0].Code != access.CodeBadRequest || got[0].Reason != "mixed_credentials" {
				t.Fatalf("status %d, refusals %+v; want one 400 auth_bad_request reason mixed_credentials", w.Code, got)
			}
			if h, want := w.Header().Get("WWW-Authenticate"), `Bearer realm="access", error="invalid_request"`; h != want {
				t.Errorf("WWW-Authenticate = %q, want %q", h, want)
			}
			if !slices.Contains(rt.Codes, access.CodeBadRequest) {
				t.Errorf("Codes %v, want auth_bad_request listed", rt.Codes)
			}
			if ev := e.audits.all()[audits:]; len(ev) != 1 || ev[0].Reason != "mixed_credentials" || !strings.HasSuffix(ev[0].Kind, ".failure") {
				t.Errorf("audit %+v, want one failure event with reason mixed_credentials", ev)
			}
			if got := activity(t); !got.Equal(before) {
				t.Errorf("LastActivity %v, want unchanged %v", got, before)
			}
		})
	}
	if checked < 40 {
		t.Errorf("%d authenticating routes checked, want every one", checked)
	}
}
