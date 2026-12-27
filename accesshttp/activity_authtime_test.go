package accesshttp

import (
	"encoding/json"
	"net/http"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cplieger/access"
)

// OpenID Connect Core 1.0 §2 (auth_time) and NIST SP 800-63B-4 §5.2
// (reauthentication): a sign-in time is when the person authenticated, so a
// client polling through the mounted handler moves the session's activity
// across many throttle windows and never its sign-in time, and the
// recent-sign-in check lapses on schedule however active the session is.
func TestActivityNeverMovesAuthTime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const throttle, recent = time.Minute, 10 * time.Minute
		e := newEnv(t, envOptions{authn: func(_ *env, c *access.Config) { c.ActivityThrottle = throttle }})
		e.createUser(t, "alice@home", access.RoleUser)
		cookie := e.sessionCookie(t, "alice@home")
		stored := func() access.Session {
			t.Helper()
			s, found, err := e.mem.SessionByHash(t.Context(), access.SessionHash(cookie.Value))
			if err != nil || !found {
				t.Fatalf("SessionByHash = %v, %t", err, found)
			}
			return *s
		}
		signedIn := stored().AuthTime
		if signedIn.IsZero() || !signedIn.Equal(time.Now()) {
			t.Fatalf("AuthTime after the sign-in = %v, want the sign-in instant %v", signedIn, time.Now())
		}
		// authMe is passive and writes no activity, so the poll reads the
		// session list, which does.
		list, others := e.route(t, "authSessions"), e.route(t, "authSessionsRevokeOthers")
		activity := map[time.Time]bool{}
		for elapsed := time.Duration(0); elapsed < recent+2*time.Minute; elapsed += 20 * time.Second {
			time.Sleep(20 * time.Second)
			w := do(list, request(list, "", cookie))
			var views []struct {
				AuthTime     time.Time `json:"auth_time"`
				LastActivity time.Time `json:"last_activity"`
			}
			if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &views) != nil || len(views) != 1 {
				t.Fatalf("authSessions at %v: status %d, body %s; want alice's one session", elapsed, w.Code, w.Body.String())
			}
			s := stored()
			if !s.AuthTime.Equal(signedIn) || !views[0].AuthTime.Equal(signedIn) {
				t.Fatalf("at %v: stored AuthTime %v, answered auth_time %v; want the sign-in's %v", elapsed, s.AuthTime, views[0].AuthTime, signedIn)
			}
			activity[s.LastActivity] = true
			if elapsed == recent-2*time.Minute {
				e.requireStatus(t, do(others, request(others, "", cookie)), http.StatusNoContent)
			}
		}
		if n := len(activity); n < 10 {
			t.Errorf("the polling wrote %d distinct activity times over %v at a %v throttle, want at least 10", n, recent+2*time.Minute, throttle)
		}
		if last := stored().LastActivity; time.Since(last) > throttle {
			t.Errorf("LastActivity = %v, want within the %v throttle of now %v", last, throttle, time.Now())
		}
		// The last request is due an activity write, so it meets the
		// session as the verifier rewrote it.
		time.Sleep(throttle)
		e.requireRefused(t, do(others, request(others, "", cookie)), access.CodeRecentAuthRequired)
		if s := stored(); !s.LastActivity.Equal(time.Now()) || !s.AuthTime.Equal(signedIn) {
			t.Errorf("after the refused request: LastActivity %v, AuthTime %v; want now %v and the sign-in's %v", s.LastActivity, s.AuthTime, time.Now(), signedIn)
		}
	})
}
