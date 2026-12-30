package accesshttp

import (
	"encoding/hex"
	"encoding/json"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/cplieger/access"
)

// staleSession stores a full password session of name, signed in two
// hours ago and active now, and returns its cookie.
func (e *env) staleSession(t *testing.T, name string) *http.Cookie {
	t.Helper()
	token, hash := access.GenerateSessionToken()
	now := time.Now()
	s := &access.Session{
		ID: hex.EncodeToString(randomBytes(16)), UserID: e.user(t, name).ID, TokenHash: hash, AuthMethod: access.MethodPassword,
		CreatedAt: now.Add(-2 * time.Hour), LastActivity: now, AuthTime: now.Add(-2 * time.Hour),
	}
	if err := e.mem.CreateSession(t.Context(), s); err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	cfg := e.authn.Cookie()
	return &http.Cookie{Name: cfg.CookieName(), Value: token.Reveal()}
}

// TestRecentAuthRoutes pins recent auth on the routes: a stale session is
// refused with no reason, a password sign-in presenting it replaces it,
// and a plain logout is refused with the presented session kept, since a
// plain request reads no cookie (standard rule 5.1; RFC 6265bis
// sec. 4.1.3.2: the browser sends no __Host- cookie there, so only another
// client can).
func TestRecentAuthRoutes(t *testing.T) {
	set := func(t *testing.T, e *env, origin string, cookie *http.Cookie) (int, []access.Error) {
		t.Helper()
		rt := e.route(t, "authPasswordSet")
		before := len(e.errs.all())
		w := do(rt, requestAt(origin, rt.Path, rt, passwordSetBody(t, testPassword, testPassword+"-new"), cookie))
		return w.Code, e.errs.all()[before:]
	}
	gone := func(t *testing.T, e *env, cookie *http.Cookie) bool {
		t.Helper()
		_, found, err := e.mem.SessionByHash(t.Context(), access.SessionHash(cookie.Value))
		if err != nil {
			t.Fatalf("SessionByHash: %v", err)
		}
		return !found
	}
	t.Run("stale_no_reason", func(t *testing.T) {
		e := newEnv(t, strictCookie)
		e.createUser(t, "alice@home", userRights)
		code, errs := set(t, e, testOrigin, e.staleSession(t, "alice@home"))
		if code != http.StatusForbidden || len(errs) != 1 || errs[0].Code != access.CodeRecentAuthRequired || errs[0].Reason != "" {
			t.Errorf("stale secure authPasswordSet: status %d, errors %+v; want 403 auth_recent_auth_required with no reason", code, errs)
		}
	})
	t.Run("sign_in_replaces_presented", func(t *testing.T) {
		e := newEnv(t, strictCookie)
		e.createUser(t, "alice@home", userRights)
		stale := e.staleSession(t, "alice@home")
		rt := e.route(t, "authLoginPassword")
		w := do(rt, requestAt(testOrigin, rt.Path, rt, jsonBody(t, LoginRequest{Username: "alice@home", Password: testPassword}), stale))
		if w.Code != http.StatusOK {
			t.Fatalf("sign-in presenting the stale session: status %d, errors %+v; want 200", w.Code, e.errs.all())
		}
		if !gone(t, e, stale) {
			t.Error("the presented session survived the fresh sign-in, want it replaced")
		}
		fresh := setCookies(t, w)[stale.Name]
		if fresh == nil {
			t.Fatalf("the sign-in set no %s cookie", stale.Name)
		}
		if code, errs := set(t, e, testOrigin, &http.Cookie{Name: fresh.Name, Value: fresh.Value}); code != http.StatusNoContent && code != http.StatusOK {
			t.Errorf("authPasswordSet after the fresh sign-in: status %d, errors %+v; want it admitted", code, errs)
		}
	})
	t.Run("plain_logout_refused", func(t *testing.T) {
		e := newEnv(t, strictCookie)
		e.createUser(t, "alice@home", userRights)
		cookie := e.signedInNow(t, "alice@home")
		rt := e.route(t, "authLogout")
		w := do(rt, requestAt(plainOrigin, rt.Path, rt, "", cookie))
		e.requireRefused(t, w, access.CodeHTTPSRequired)
		if len(w.Result().Cookies()) != 0 {
			t.Errorf("Set-Cookie %v, want none", w.Result().Cookies())
		}
		if gone(t, e, cookie) {
			t.Error("the presented session ended over plain HTTP, want it kept")
		}
	})
}

// TestSignInEndsPresentedOtherUserMounted pins ASVS 5.0 V7.2.4 and the
// standard's rule 2.7 on the mounted sign-in: bob signing in on the browser
// that presents alice's session cookie ends alice's session.
func TestSignInEndsPresentedOtherUserMounted(t *testing.T) {
	e := newEnv(t, strictCookie)
	e.createUser(t, "alice@home", userRights)
	e.createUser(t, "bob@home", userRights)
	alices := e.signedInNow(t, "alice@home")
	rt := e.route(t, "authLoginPassword")
	w := do(rt, requestAt(testOrigin, rt.Path, rt, jsonBody(t, LoginRequest{Username: "bob@home", Password: testPassword}), alices))
	if w.Code != http.StatusOK {
		t.Fatalf("bob's sign-in presenting alice's session: status %d, errors %+v; want 200", w.Code, e.errs.all())
	}
	if _, found, err := e.mem.SessionByHash(t.Context(), access.SessionHash(alices.Value)); err != nil || found {
		t.Errorf("alice's presented session after bob's sign-in: found %t, %v; want it ended", found, err)
	}
	if fresh := setCookies(t, w)[alices.Name]; fresh == nil || fresh.Value == alices.Value {
		t.Errorf("the sign-in's %s cookie = %+v, want bob's new session", alices.Name, fresh)
	}
}

// codeSteppedUp stores a session of name signed in two hours ago and
// stepped up now by an authenticator-app code, and returns its cookie.
func (e *env) codeSteppedUp(t *testing.T, name string) *http.Cookie {
	t.Helper()
	token, hash := access.GenerateSessionToken()
	now := time.Now()
	s := &access.Session{
		ID: hex.EncodeToString(randomBytes(16)), UserID: e.user(t, name).ID, TokenHash: hash, AuthMethod: access.MethodTOTP,
		CreatedAt: now.Add(-2 * time.Hour), LastActivity: now, AuthTime: now.Add(-2 * time.Hour), StepUpTime: now,
	}
	if err := e.mem.CreateSession(t.Context(), s); err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	return e.cookie(token)
}

// TestFullSignInRoutes: the standard's rules 3.4 and 4.2. Minting or
// rotating a key and changing the sign-on mode need a recent full sign-in,
// so a session whose only recent proof is a code's step-up is answered 403
// auth_recent_auth_required with reason full_sign_in; that session still
// passes an ordinary recent-sign-in route.
func TestFullSignInRoutes(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ route, id, body string }{
		{route: "authKeyCreate", body: `{"label":"ci","rights":["read"]}`},
		{route: "authKeyRights", id: "1", body: `{"rights":["read"]}`},
		{route: "authKeyResume", id: "1"},
		{route: "authKeyRotate", id: "1"},
		{route: "authAdminSSOApply", body: `{"mode":"alongside"}`},
	} {
		t.Run(tc.route, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t, envOptions{})
			e.rootSession(t)
			rt := e.route(t, tc.route)
			before := len(e.errs.all())
			w := do(rt, requestFor(rt, tc.id, tc.body, e.codeSteppedUp(t, "root@home")))
			errs := e.errs.all()[before:]
			if w.Code != http.StatusForbidden || len(errs) != 1 || errs[0].Code != access.CodeRecentAuthRequired || errs[0].Reason != ReasonFullSignIn {
				t.Errorf("%s from a code's step-up: status %d, errors %+v; want 403 auth_recent_auth_required with reason full_sign_in", tc.route, w.Code, errs)
			}
			if !slices.Contains(rt.Codes, access.CodeRecentAuthRequired) {
				t.Errorf("%s Codes %v, want auth_recent_auth_required listed", tc.route, rt.Codes)
			}
		})
	}
	// The screen tells a full sign-in from a step-up by these two times.
	t.Run("me_and_sessions_give_both_times", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t, envOptions{})
		e.createUser(t, "alice@home", userRights)
		cookie := e.codeSteppedUp(t, "alice@home")
		stored, found, err := e.mem.SessionByHash(t.Context(), access.SessionHash(cookie.Value))
		if err != nil || !found {
			t.Fatalf("SessionByHash = %t, %v", found, err)
		}
		var me MeResponse
		rt := e.route(t, "authMe")
		if w := do(rt, requestFor(rt, "", "", cookie)); w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &me) != nil {
			t.Fatalf("authMe: status %d %s", w.Code, w.Body)
		}
		if !me.Session.AuthTime.Equal(stored.AuthTime) || !me.Session.StepUpTime.Equal(stored.StepUpTime) {
			t.Errorf("authMe session auth_time %v step_up_time %v, want %v and %v", me.Session.AuthTime, me.Session.StepUpTime, stored.AuthTime, stored.StepUpTime)
		}
		var list []SessionView
		rt = e.route(t, "authSessions")
		if w := do(rt, requestFor(rt, "", "", cookie)); w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &list) != nil || len(list) != 1 {
			t.Fatalf("authSessions: status %d %s", w.Code, w.Body)
		}
		if !list[0].AuthTime.Equal(stored.AuthTime) || !list[0].StepUpTime.Equal(stored.StepUpTime) {
			t.Errorf("authSessions auth_time %v step_up_time %v, want %v and %v", list[0].AuthTime, list[0].StepUpTime, stored.AuthTime, stored.StepUpTime)
		}
	})
	t.Run("ordinary_route_admits_it", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t, envOptions{})
		e.createUser(t, "alice@home", userRights)
		rt := e.route(t, "authSessionsRevokeOthers")
		if w := do(rt, requestFor(rt, "", "", e.codeSteppedUp(t, "alice@home"))); w.Code != http.StatusNoContent {
			t.Errorf("authSessionsRevokeOthers from a code's step-up: status %d, errors %+v; want 204", w.Code, e.errs.all())
		}
	})
}
