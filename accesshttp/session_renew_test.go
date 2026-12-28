package accesshttp

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
)

// age makes the session of cookie by old, its cookie included.
func (e *env) age(t *testing.T, cookie *http.Cookie, by time.Duration) {
	t.Helper()
	sess, found, err := e.mem.SessionByHash(t.Context(), access.SessionHash(cookie.Value))
	if err != nil || !found {
		t.Fatalf("SessionByHash = %t, %v", found, err)
	}
	sess.CreatedAt = sess.CreatedAt.Add(-by)
	if !sess.PreviousUntil.IsZero() {
		sess.PreviousUntil = sess.PreviousUntil.Add(-by)
	}
	if err := e.mem.RotateSession(t.Context(), account.Rotation{ID: sess.ID, UserID: sess.UserID, Next: *sess}); err != nil {
		t.Fatalf("RotateSession: %v", err)
	}
}

// The page asks, and the browser has another cookie only when one was due. One
// from before that comes back later ends the session, and the answer says why.
func TestRouteAuthSessionRenew(t *testing.T) {
	e := newEnv(t, envOptions{})
	first := e.aliceSession(t)
	var set []*http.Cookie
	ask := func(cookie *http.Cookie) *http.Cookie {
		t.Helper()
		w := do(e.route(t, "authSessionRenew"), e.post(t, "authSessionRenew", "", cookie))
		var got SessionRenewedResponse
		if err := json.Unmarshal(w.Body.Bytes(), &got); w.Code != http.StatusOK || err != nil || got.NextMS <= 0 || int64(got.NextMS) > time.Hour.Milliseconds() {
			t.Fatalf("authSessionRenew = %d %s, want 200 with the time until the next", w.Code, w.Body)
		}
		set = w.Result().Cookies()
		for _, c := range set {
			if c.Name == cookie.Name && got.Renewed {
				return c
			}
		}
		if got.Renewed || len(set) != 0 {
			t.Errorf("the answer says a cookie came: %t, and %v was set", got.Renewed, set)
		}
		return nil
	}
	if got := ask(first); got != nil {
		t.Errorf("a new session's page got %v, want no cookie", got)
	}
	e.age(t, first, 2*time.Hour)
	second := ask(first)
	if len(set) != 1 {
		t.Errorf("a change of the cookie set %v, want the session cookie alone: a single sign-on may be under way", set)
	}
	if second == nil || second.Value == first.Value || !second.HttpOnly || !second.Secure {
		t.Fatalf("the cookie of a session two hours old = %v, want another", second)
	}
	me := func(cookie *http.Cookie) int { return do(e.route(t, "authMe"), e.post(t, "authMe", "", cookie)).Code }
	if one, two := me(first), me(second); one != http.StatusOK || two != http.StatusOK {
		t.Errorf("both cookies right afterwards = %d, %d; want 200", one, two)
	}
	e.age(t, second, 2*time.Minute)
	before := len(e.errs.all())
	if got := me(first); got != http.StatusUnauthorized {
		t.Errorf("the old cookie two minutes later = %d, want 401", got)
	}
	if errs := e.errs.all()[before:]; len(errs) != 1 || errs[0].Code != access.CodeSessionExpired || errs[0].Reason != ReasonOldCookie {
		t.Errorf("its refusal = %+v, want auth_session_expired with old_cookie", errs)
	}
	before = len(e.errs.all())
	if got := me(second); got != http.StatusUnauthorized {
		t.Errorf("the new cookie after that = %d, want 401", got)
	}
	if errs := e.errs.all()[before:]; len(errs) != 1 || errs[0].Reason != ReasonOldCookie {
		t.Errorf("its refusal = %+v, want old_cookie too, so whoever is the person hears of it", errs)
	}
}
