package accesshttp

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
)

// chosenPassword is a password a set_credential step accepts for alice.
const chosenPassword = "lantern orbit maple quiet 42" // gitleaks:allow (test fixture password)

// codeTicket issues name an everything admin code out of band and answers
// it with the set_credential ticket its redemption mints.
func (e *env) codeTicket(t testing.TB, name string) (ticket string, code access.Secret) {
	t.Helper()
	issued := e.adminCode(t, name, account.LostEverything)
	out, err := e.svc.RedeemAdminCode(t.Context(), account.Client{Secure: true, Host: testRPID, Origin: testOriginOf(t)}, issued.Code)
	if err != nil || out.Pending == nil || out.Pending.Next != account.NextSetCredential {
		t.Fatalf("RedeemAdminCode = %+v, %v; want a set_credential ticket", out.Pending, err)
	}
	return out.Pending.Ticket.Reveal(), issued.Code
}

// setPassword is authLoginSetPassword's request for ticket and password at
// origin.
func (e *env) setPassword(t *testing.T, origin, ticket, password string) *http.Request {
	t.Helper()
	rt := e.route(t, "authLoginSetPassword")
	return requestAt(origin, rt.Path, rt, jsonBody(t, SetPasswordRequest{Ticket: ticket, Password: password}))
}

// sessionCookieSet reports whether w set e's session cookie.
func sessionCookieSet(e *env, w *httptest.ResponseRecorder) bool {
	cfg := e.authn.Cookie()
	return slices.ContainsFunc(w.Result().Cookies(), func(c *http.Cookie) bool { return c.Name == cfg.CookieName() && c.Value != "" })
}

// signInOutcome decodes w's 200 SignInOutcome strictly.
func signInOutcome(t *testing.T, e *env, w *httptest.ResponseRecorder) SignInOutcome {
	t.Helper()
	e.requireStatus(t, w, http.StatusOK)
	var out SignInOutcome
	strictDecode(t, w.Body.Bytes(), &out)
	return out
}

// signedInOnly decodes w's 200 body as an outcome holding the signed_in arm
// alone, refusing any other member, and requires the session cookie.
func signedInOnly(t *testing.T, e *env, w *httptest.ResponseRecorder) *SignedInResponse {
	t.Helper()
	e.requireStatus(t, w, http.StatusOK)
	var out struct {
		SignedIn *SignedInResponse `json:"signed_in"`
	}
	strictDecode(t, w.Body.Bytes(), &out)
	if out.SignedIn == nil {
		t.Fatalf("answer %s, want {signed_in}", w.Body.Bytes())
	}
	if !sessionCookieSet(e, w) {
		t.Errorf("Set-Cookie %v, want the session cookie", w.Result().Cookies())
	}
	return out.SignedIn
}

// TestSetCredentialStepEndsSignedInMounted checks on the wire that every
// route that completes a set-credential step answers {signed_in} with the
// session cookie and one login.success by its user, the step's recovery
// code shown only when it bound a second factor.
func TestSetCredentialStepEndsSignedInMounted(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		opts envOptions
		// write runs the route that completes the step for ticket.
		write func(t *testing.T, e *env, ticket string) *httptest.ResponseRecorder
		// code is whether the step binds a second factor and so shows a
		// recovery code.
		code bool
	}{
		{"set_password", envOptions{}, func(t *testing.T, e *env, ticket string) *httptest.ResponseRecorder {
			return do(e.route(t, "authLoginSetPassword"), e.setPassword(t, testOrigin, ticket, chosenPassword))
		}, false},
		{"set_passkey", passkeys, func(t *testing.T, e *env, ticket string) *httptest.ResponseRecorder {
			return do(e.route(t, "authLoginSetPasskeyFinish"), e.setPasskeyFinish(t, ticket, nil, nil, nil))
		}, false},
		{"staged_password_enrolment", requireRule, func(t *testing.T, e *env, ticket string) *httptest.ResponseRecorder {
			staged := signInOutcome(t, e, do(e.route(t, "authLoginSetPassword"), e.setPassword(t, testOrigin, ticket, chosenPassword)))
			if staged.Pending == nil {
				t.Fatalf("set-password under the rule = %+v, want {pending} enrol", staged)
			}
			return do(e.route(t, "authPendingPasskeyFinish"), e.pendingPasskeyFinish(t, staged.Pending.Ticket, nil, nil, nil))
		}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t, tc.opts)
			e.createUser(t, "alice", access.RoleUser)
			ticket, _ := e.codeTicket(t, "alice")
			signed := signedInOnly(t, e, tc.write(t, e, ticket))
			if (signed.RecoveryCode != "") != tc.code {
				t.Errorf("recovery_code %q, want one: %t", signed.RecoveryCode, tc.code)
			}
			if ss, err := e.mem.SessionsByUserID(t.Context(), e.user(t, "alice").ID); err != nil || len(ss) != 1 {
				t.Errorf("alice holds %d sessions (%v), want the step's one", len(ss), err)
			}
			var successes int
			for _, ev := range e.audits.all() {
				if ev.Kind == "login.success" && ev.Username == "alice" && ev.Success {
					successes++
				}
			}
			if successes != 1 {
				t.Errorf("events %+v, want one login.success by alice", e.audits.all())
			}
		})
	}
}

// TestLoginSetPassword checks authLoginSetPassword setting the credential
// on the wire, with the client's loginSetPassword answers and its
// set-password transitions.
func TestLoginSetPassword(t *testing.T) {
	t.Parallel()
	// The answer is {pending} enrol with no cookie,
	// and nothing is written until the enrolment finishes.
	t.Run("rule_on_pending_enrol", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t, requireRule)
		e.createUser(t, "alice", access.RoleUser)
		ticket, _ := e.codeTicket(t, "alice")
		w := do(e.route(t, "authLoginSetPassword"), e.setPassword(t, testOrigin, ticket, chosenPassword))
		out := signInOutcome(t, e, w)
		if out.SignedIn != nil || out.Pending == nil || out.Pending.Next != account.NextEnrol || !slices.Equal(out.Pending.Methods, []PendingMethod{PendingPasskey}) || out.Pending.Ticket == ticket {
			t.Fatalf("answer %s, want a new {pending} enrol [passkey]", w.Body.Bytes())
		}
		if c := w.Result().Cookies(); len(c) != 0 {
			t.Errorf("a pending answer set cookies %v, want none", c)
		}
		if !e.user(t, "alice").PasswordHash.IsZero() {
			t.Errorf("alice holds a password before the enrolment finished")
		}
	})
	// is_admin_code, the ticket kept.
	t.Run("is_admin_code", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t, envOptions{})
		e.createUser(t, "alice", access.RoleUser)
		ticket, code := e.codeTicket(t, "alice")
		got := e.requireRefused(t, do(e.route(t, "authLoginSetPassword"), e.setPassword(t, testOrigin, ticket, code.Reveal())), access.CodePasswordRejected)
		if got.Reason != string(access.PasswordIsAdminCode) {
			t.Errorf("reason %q, want %q", got.Reason, access.PasswordIsAdminCode)
		}
		signedInOnly(t, e, do(e.route(t, "authLoginSetPassword"), e.setPassword(t, testOrigin, ticket, chosenPassword)))
	})
	// auth_password_login_disabled, register a
	// passkey instead; the ticket stays.
	t.Run("password_login_disabled", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t, with(passkeys, envOptions{rules: func(r *account.Rules) { r.DisablePasswordLogin = true }}))
		e.createUser(t, "alice", access.RoleUser)
		ticket, _ := e.codeTicket(t, "alice")
		e.requireRefused(t, do(e.route(t, "authLoginSetPassword"), e.setPassword(t, testOrigin, ticket, chosenPassword)), access.CodePasswordLoginDisabled)
		id, options := e.begin(t, "authLoginSetPasskeyBegin", "", jsonBody(t, TicketRequest{Ticket: ticket}))
		signedInOnly(t, e, do(e.route(t, "authLoginSetPasskeyFinish"), finish(e.route(t, "authLoginSetPasskeyFinish"), id, accesstest.NewPasskeyDevice(t).Register(options))))
	})
}

// TestLoginSetPasskey checks authLoginSetPasskeyBegin and Finish, where a
// registered passkey meets the rule: the finish answers SignInOutcome's
// {signed_in} with the session cookie under either setting, and the passkey
// is the user's.
func TestLoginSetPasskey(t *testing.T) {
	t.Parallel()
	for name, opts := range map[string]envOptions{"rule_off": passkeys, "rule_on": requireRule} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t, opts)
			e.createUser(t, "alice", access.RoleUser)
			ticket, _ := e.codeTicket(t, "alice")
			id, options := e.begin(t, "authLoginSetPasskeyBegin", "", jsonBody(t, TicketRequest{Ticket: ticket}))
			rt := e.route(t, "authLoginSetPasskeyFinish")
			w := do(rt, finish(rt, id, accesstest.NewPasskeyDevice(t).Register(options)))
			if signed := signedInOnly(t, e, w); signed.RecoveryCode != "" {
				t.Errorf("a passkey alone was shown a recovery code %q", signed.RecoveryCode)
			}
			if pks, err := e.mem.PasskeysByUserID(t.Context(), e.user(t, "alice").ID); err != nil || len(pks) != 1 {
				t.Errorf("alice's passkeys %d (%v), want the registered one", len(pks), err)
			}
		})
	}
}
