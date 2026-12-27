package accesshttp

import (
	"net/http"
	"testing"

	"github.com/cplieger/access"
)

// TestStoredSessionGrantedMounted pins that a stored session presented over
// HTTPS is the caller's, whatever an earlier release recorded of its
// transport: authMe answers 200 and the session stays (RFC 6265bis sec.
// 4.1.3.2, a __Host- cookie only ever reaches a secure origin).
func TestStoredSessionGrantedMounted(t *testing.T) {
	e := newEnv(t, strictCookie)
	e.createUser(t, "alice@home", access.RoleUser)
	cookie := e.signedInNow(t, "alice@home")
	me := e.route(t, "authMe")
	if w := do(me, request(me, "", cookie)); w.Code != http.StatusOK {
		t.Fatalf("authMe with a stored session: status %d, errors %+v; want 200", w.Code, e.errs.all())
	}
	if _, found, err := e.mem.SessionByHash(t.Context(), access.SessionHash(cookie.Value)); err != nil || !found {
		t.Errorf("SessionByHash after authMe = (%t, %v), want the session kept", found, err)
	}
}
