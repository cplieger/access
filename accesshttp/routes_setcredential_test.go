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

// temporaryTicket issues name a temporary password out of band and answers
// it with the set_credential ticket its step 1 mints.
func (e *env) temporaryTicket(t testing.TB, name string) (ticket string, issued access.Secret) {
	t.Helper()
	got, err := e.svc.SetTemporaryPassword(t.Context(), account.OutOfBand("cli"), e.user(t, name).ID, account.TemporaryPasswordOptions{})
	if err != nil {
		t.Fatalf("SetTemporaryPassword: %v", err)
	}
	out, err := e.svc.PasswordLogin(t.Context(), account.Client{Secure: true, Host: testRPID, Origin: testOriginOf(t)}, account.Credentials{Username: name, Password: got.Password})
	if err != nil || out.Pending == nil || out.Pending.Next != account.NextSetCredential {
		t.Fatalf("PasswordLogin with the temporary password = %+v, %v; want a set_credential ticket", out.Pending, err)
	}
	return out.Pending.Ticket.Reveal(), got.Password
}

// keptFactorTicket issues name a temporary password and answers the
// second_factor ticket its step 1 mints for the second factor name kept.
func (e *env) keptFactorTicket(t testing.TB, name string) string {
	t.Helper()
	got, err := e.svc.SetTemporaryPassword(t.Context(), account.OutOfBand("cli"), e.user(t, name).ID, account.TemporaryPasswordOptions{})
	if err != nil {
		t.Fatalf("SetTemporaryPassword: %v", err)
	}
	out, err := e.svc.PasswordLogin(t.Context(), account.Client{Secure: true, Host: testRPID, Origin: testOriginOf(t)}, account.Credentials{Username: name, Password: got.Password})
	if err != nil || out.Pending == nil || out.Pending.Next != account.NextSecondFactor {
		t.Fatalf("PasswordLogin with the temporary password = %+v, %v; want a second_factor ticket", out.Pending, err)
	}
	return out.Pending.Ticket.Reveal()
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

// credentialSetOnly decodes w's 200 body as an outcome holding the
// credential_set arm alone, refusing any other member.
func credentialSetOnly(t *testing.T, e *env, w *httptest.ResponseRecorder) *CredentialSetResponse {
	t.Helper()
	e.requireStatus(t, w, http.StatusOK)
	var out struct {
		CredentialSet *CredentialSetResponse `json:"credential_set"`
	}
	strictDecode(t, w.Body.Bytes(), &out)
	if out.CredentialSet == nil {
		t.Fatalf("answer %s, want {credential_set}", w.Body.Bytes())
	}
	return out.CredentialSet
}

// TestTemporaryReplacementIssuesNoSessionMounted checks the standard's rule
// 6.5 on the wire: every route that writes a temporary password's
// replacement answers {credential_set} with no cookie and leaves no
// session, its audit event login.credential_set, and the new password then
// signs in through authLoginPassword (ASVS 5.0 V6.4.3; OWASP Forgot
// Password Cheat Sheet).
func TestTemporaryReplacementIssuesNoSessionMounted(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		opts envOptions
		// write runs the route that writes the replacement for ticket.
		write func(t *testing.T, e *env, ticket string) *httptest.ResponseRecorder
		// code is whether the replacement binds a second factor and so
		// shows a recovery code; next is the new password's sign-in.
		code bool
		next func(out SignInOutcome) bool
	}{
		{"set_password", envOptions{}, func(t *testing.T, e *env, ticket string) *httptest.ResponseRecorder {
			return do(e.route(t, "authLoginSetPassword"), e.setPassword(t, testOrigin, ticket, chosenPassword))
		}, false, func(out SignInOutcome) bool { return out.SignedIn != nil }},
		{"set_passkey", passkeys, func(t *testing.T, e *env, ticket string) *httptest.ResponseRecorder {
			return do(e.route(t, "authLoginSetPasskeyFinish"), e.setPasskeyFinish(t, ticket, nil, nil, nil))
		}, false, nil},
		{"staged_password_enrolment", requireRule, func(t *testing.T, e *env, ticket string) *httptest.ResponseRecorder {
			staged := signInOutcome(t, e, do(e.route(t, "authLoginSetPassword"), e.setPassword(t, testOrigin, ticket, chosenPassword)))
			if staged.Pending == nil {
				t.Fatalf("set-password under the rule = %+v, want {pending} enrol", staged)
			}
			return do(e.route(t, "authPendingPasskeyFinish"), e.pendingPasskeyFinish(t, staged.Pending.Ticket, nil, nil, nil))
		}, true, func(out SignInOutcome) bool {
			return out.Pending != nil && out.Pending.Next == account.NextSecondFactor
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t, tc.opts)
			e.createUser(t, "alice@home", access.RoleUser)
			ticket, _ := e.temporaryTicket(t, "alice@home")
			w := tc.write(t, e, ticket)
			set := credentialSetOnly(t, e, w)
			if (set.RecoveryCode != "") != tc.code {
				t.Errorf("recovery_code %q, want one: %t", set.RecoveryCode, tc.code)
			}
			if c := w.Result().Cookies(); len(c) != 0 {
				t.Errorf("the replacement set cookies %v, want none", c)
			}
			if ss, err := e.mem.SessionsByUserID(t.Context(), e.user(t, "alice@home").ID); err != nil || len(ss) != 0 {
				t.Errorf("alice holds %d sessions (%v), want none", len(ss), err)
			}
			var sets, successes int
			for _, ev := range e.audits.all() {
				switch ev.Kind {
				case "login.credential_set":
					sets++
					if ev.Username != "alice@home" || ev.UserID != e.user(t, "alice@home").ID || ev.Success {
						t.Errorf("the replacement's event %+v, want alice's, not a success", ev)
					}
				case "login.success":
					successes++
				}
			}
			if sets != 1 || successes != 0 {
				t.Errorf("events %+v, want one login.credential_set and no login.success", e.audits.all())
			}
			if tc.next == nil {
				return
			}
			login := do(e.route(t, "authLoginPassword"), e.post(t, "authLoginPassword", jsonBody(t, LoginRequest{Username: "alice@home", Password: chosenPassword})))
			if !tc.next(signInOutcome(t, e, login)) {
				t.Errorf("the new password's sign-in answers %s", login.Body.Bytes())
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
		e.createUser(t, "alice@home", access.RoleUser)
		ticket, _ := e.temporaryTicket(t, "alice@home")
		w := do(e.route(t, "authLoginSetPassword"), e.setPassword(t, testOrigin, ticket, chosenPassword))
		out := signInOutcome(t, e, w)
		if out.SignedIn != nil || out.Pending == nil || out.Pending.Next != account.NextEnrol || !slices.Equal(out.Pending.Methods, []PendingMethod{PendingPasskey}) || out.Pending.Ticket == ticket {
			t.Fatalf("answer %s, want a new {pending} enrol [passkey]", w.Body.Bytes())
		}
		if c := w.Result().Cookies(); len(c) != 0 {
			t.Errorf("a pending answer set cookies %v, want none", c)
		}
		if !e.user(t, "alice@home").PasswordHash.IsZero() {
			t.Errorf("alice holds a password before the enrolment finished")
		}
	})
	// is_temporary_password, the ticket kept.
	t.Run("is_temporary_password", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t, envOptions{})
		e.createUser(t, "alice@home", access.RoleUser)
		ticket, issued := e.temporaryTicket(t, "alice@home")
		got := e.requireRefused(t, do(e.route(t, "authLoginSetPassword"), e.setPassword(t, testOrigin, ticket, issued.Reveal())), access.CodePasswordRejected)
		if got.Reason != string(access.PasswordIsTemporary) {
			t.Errorf("reason %q, want %q", got.Reason, access.PasswordIsTemporary)
		}
		credentialSetOnly(t, e, do(e.route(t, "authLoginSetPassword"), e.setPassword(t, testOrigin, ticket, chosenPassword)))
	})
	// auth_password_login_disabled, register a
	// passkey instead; the ticket stays.
	t.Run("password_login_disabled", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t, with(passkeys, envOptions{rules: func(r *account.Rules) { r.DisablePasswordLogin = true }}))
		e.createUser(t, "alice@home", access.RoleUser)
		ticket, _ := e.temporaryTicket(t, "alice@home")
		e.requireRefused(t, do(e.route(t, "authLoginSetPassword"), e.setPassword(t, testOrigin, ticket, chosenPassword)), access.CodePasswordLoginDisabled)
		id, options := e.begin(t, "authLoginSetPasskeyBegin", "", jsonBody(t, TicketRequest{Ticket: ticket}))
		credentialSetOnly(t, e, do(e.route(t, "authLoginSetPasskeyFinish"), finish(e.route(t, "authLoginSetPasskeyFinish"), id, accesstest.NewPasskeyDevice(t).Register(options))))
	})
}

// TestLoginSetPasskey checks authLoginSetPasskeyBegin and Finish, where a
// registered passkey meets the rule: the finish answers SignInOutcome's
// {credential_set} with no session cookie under either setting, and the
// passkey is the user's.
func TestLoginSetPasskey(t *testing.T) {
	t.Parallel()
	for name, opts := range map[string]envOptions{"rule_off": passkeys, "rule_on": requireRule} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t, opts)
			e.createUser(t, "alice@home", access.RoleUser)
			ticket, _ := e.temporaryTicket(t, "alice@home")
			id, options := e.begin(t, "authLoginSetPasskeyBegin", "", jsonBody(t, TicketRequest{Ticket: ticket}))
			rt := e.route(t, "authLoginSetPasskeyFinish")
			w := do(rt, finish(rt, id, accesstest.NewPasskeyDevice(t).Register(options)))
			if set := credentialSetOnly(t, e, w); set.RecoveryCode != "" {
				t.Errorf("a passkey alone was shown a recovery code %q", set.RecoveryCode)
			}
			if sessionCookieSet(e, w) {
				t.Errorf("Set-Cookie %v, want no session cookie", w.Result().Cookies())
			}
			if pks, err := e.mem.PasskeysByUserID(t.Context(), e.user(t, "alice@home").ID); err != nil || len(pks) != 1 {
				t.Errorf("alice's passkeys %d (%v), want the registered one", len(pks), err)
			}
		})
	}
}
