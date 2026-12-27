package accesshttp

import (
	"cmp"
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/internal/lockwait"
)

// TestClientLeftAudit: a pending sign-in step takes its ticket's lock before
// it judges any credential the request carries, so a request ending in that
// wait judged no guess and answers as an outage, with no failure event; one
// that ends after a check keeps its event, so ending a request never hides a
// guess (an admin code found before its lock, a passkey finish whose
// ceremony was). Each request has ended before it is served, and keylock
// answers an ended context in the wait, the key free or not. OWASP Logging
// Cheat Sheet, "Which events to log".
func TestClientLeftAudit(t *testing.T) {
	ended, cancel := context.WithCancel(t.Context())
	cancel()
	const ticket = "an-unchecked-ticket"
	code := jsonBody(t, CodeRequest{Ticket: ticket, Code: "123456"})
	begin := jsonBody(t, TicketRequest{Ticket: ticket})
	for _, tc := range []struct {
		name, route string
		arrange     func(t *testing.T, e *env) *http.Request
		event       string // the failure event's kind; "" for none
	}{
		{route: "authLoginCode", arrange: posting("authLoginCode", code)},
		{route: "authLoginRecoveryCode", arrange: posting("authLoginRecoveryCode", code)},
		{route: "authLoginSecondPasskeyBegin", arrange: posting("authLoginSecondPasskeyBegin", begin)},
		{route: "authLoginSetPassword", arrange: posting("authLoginSetPassword", jsonBody(t, SetPasswordRequest{Ticket: ticket, Password: testPassword}))},
		{route: "authLoginSetPasskeyBegin", arrange: posting("authLoginSetPasskeyBegin", begin)},
		{route: "authPendingTOTPBegin", arrange: posting("authPendingTOTPBegin", begin)},
		{route: "authPendingTOTPFinish", arrange: posting("authPendingTOTPFinish", code)},
		{route: "authPendingPasskeyBegin", arrange: posting("authPendingPasskeyBegin", begin)},
		{name: "admin_code_found", route: "authLoginAdminCode", event: "login.admin_code.failure", arrange: func(t *testing.T, e *env) *http.Request {
			e.createUser(t, "alice", access.RoleUser)
			return e.redeem(t, testOrigin, e.adminCode(t, "alice", account.LostNothing).Code.Reveal())
		}},
		{name: "ceremony_found", route: "authLoginSecondPasskeyFinish", event: "login.failure", arrange: func(t *testing.T, e *env) *http.Request {
			e.createUser(t, "alice", access.RoleUser)
			e.enrol(t, "alice")
			e.giveTOTP(t, "alice", e.sealer)
			pc, err := e.svc.SecondFactorPasskeyBegin(t.Context(), account.Client{Secure: true, Host: testRPID, Origin: testOriginOf(t)}, access.NewSecret(e.pendingTicket(t, "alice")))
			if err != nil {
				t.Fatalf("SecondFactorPasskeyBegin: %v", err)
			}
			return finish(e.route(t, "authLoginSecondPasskeyFinish"), pc.ID, []byte(`{}`))
		}},
	} {
		t.Run(cmp.Or(tc.name, tc.route), func(t *testing.T) {
			e := newEnv(t, with(passkeys, totpOn))
			r := tc.arrange(t, e).WithContext(ended)
			events := len(e.audits.all())
			w := do(e.route(t, tc.route), r)
			got := e.requireRefused(t, w, access.CodeAccountsUnavailable)
			if !errors.Is(got.Err, context.Canceled) {
				t.Fatalf("answer's error %v, want the request's end: the account call did not end in its lock wait", got.Err)
			}
			if _, marked := errors.AsType[*lockwait.Error](got.Err); marked != (tc.event == "") {
				t.Errorf("answer's error %v marked %v, want marked only before any check", got.Err, marked)
			}
			var kinds []string
			for _, ev := range e.audits.all()[events:] {
				kinds = append(kinds, ev.Kind)
			}
			switch {
			case tc.event == "" && len(kinds) != 0:
				t.Errorf("events %v for a request that ended before any check, want none", kinds)
			case tc.event != "" && (len(kinds) != 1 || kinds[0] != tc.event):
				t.Errorf("events %v for a request that ended after a check, want [%s]", kinds, tc.event)
			}
		})
	}
}

func posting(name, body string) func(t *testing.T, e *env) *http.Request {
	return func(t *testing.T, e *env) *http.Request { return e.post(t, name, body) }
}
