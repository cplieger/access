package accesshttp

import (
	"net/http"
	"testing"

	"github.com/cplieger/access"
)

// TestTransportChangedRoute pins the answer to a session stored as plain,
// presented over HTTPS: 401 auth_session_expired with reason
// transport_changed, and the session is gone.
func TestTransportChangedRoute(t *testing.T) {
	e := newEnv(t, perRequest)
	e.createUser(t, "alice", access.RoleUser)
	plain := e.transportSession(t, "alice", false)
	me := e.route(t, "authMe")
	w := do(me, request(me, "", plain))
	errs := e.errs.all()
	if w.Code != http.StatusUnauthorized || len(errs) != 1 || errs[0].Code != access.CodeSessionExpired || errs[0].Reason != "transport_changed" {
		t.Fatalf("authMe with a plain session: status %d, errors %+v; want 401 auth_session_expired transport_changed", w.Code, errs)
	}
	if _, found, _ := e.mem.SessionByHash(t.Context(), access.SessionHash(plain.Value)); found {
		t.Error("the session survived the refusal, want it revoked")
	}
}
