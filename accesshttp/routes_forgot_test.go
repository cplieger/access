package accesshttp

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
)

// mailbox is a Mailer that hands on each letter, and has no room once it is full.
type mailbox chan account.Letter

func (b mailbox) Hold(account.LetterKind) (func(*account.Letter), error) {
	if len(b) == cap(b) {
		return nil, errors.New("the mailbox is full")
	}
	return func(l *account.Letter) {
		if l != nil {
			select {
			case b <- *l:
			default:
			}
		}
	}, nil
}

// next waits for a letter of kind k, past the notes about other changes, and answers
// what it carries.
func (b mailbox) next(t *testing.T, k account.LetterKind) string {
	t.Helper()
	for {
		select {
		case l := <-b:
			if l.Kind == k {
				return l.Secret.Reveal()
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("no letter of kind %s", k)
		}
	}
}

// mailing is an app at testOrigin that sends its mail into box.
func mailing(box mailbox) envOptions {
	return envOptions{
		edit:  func(c *account.Config) { c.Mailer = box },
		rules: func(r *account.Rules) { r.Mail, r.HTTPSOrigin = true, testOrigin },
	}
}

// confirmedUser is createUser with the address confirmed.
func (e *env) confirmedUser(t testing.TB, name string) {
	t.Helper()
	e.createUser(t, name, userRights)
	u := e.user(t, name)
	u.ConfirmedAt = time.Now()
	if err := e.mem.UpdateUser(t.Context(), u); err != nil {
		t.Fatalf("UpdateUser: %v", err)
	}
}

// link asks for a new password as alice does, and answers the secret in her mailbox.
func (e *env) link(t *testing.T, box mailbox) string {
	t.Helper()
	e.requireStatus(t, e.forgot(t, "alice@home"), http.StatusAccepted)
	return box.next(t, account.LetterPasswordLink)
}

func (e *env) forgot(t *testing.T, name string) *httptest.ResponseRecorder {
	t.Helper()
	return do(e.route(t, "authPasswordForgot"), e.post(t, "authPasswordForgot", jsonBody(t, PasswordForgotRequest{Username: name})))
}

func addForgotScenarios(out map[scenarioKey]scenario) {
	const forgot, open = "authPasswordForgot", "authLoginLink"
	ask := func(t *testing.T, e *env) *http.Request {
		return e.post(t, forgot, jsonBody(t, PasswordForgotRequest{Username: "alice@home"}))
	}
	out[scenarioKey{forgot, access.CodeRateLimited}] = scenario{opts: limited, arrange: func(t *testing.T, e *env) *http.Request {
		e.spendRequest(t)
		return ask(t, e)
	}}
	out[scenarioKey{forgot, access.CodeAccountsUnavailable}] = closing(envOptions{}, ask)

	openOf := func(token string) func(t *testing.T, e *env) *http.Request {
		return func(t *testing.T, e *env) *http.Request {
			return e.post(t, open, jsonBody(t, TokenRequest{Token: token}))
		}
	}
	out[scenarioKey{open, access.CodeTokenInvalid}] = scenario{arrange: openOf("not-a-link")}
	out[scenarioKey{open, access.CodeAccountsUnavailable}] = closing(envOptions{}, openOf("not-a-link"))
	out[scenarioKey{open, access.CodeRateLimited}] = scenario{opts: limited, arrange: func(t *testing.T, e *env) *http.Request {
		e.spendAttempt(t)
		return openOf("not-a-link")(t, e)
	}}
	// Nobody but an owner may use a password, and no passkey works here.
	box := make(mailbox, 1)
	out[scenarioKey{open, access.CodeForbidden}] = scenario{opts: with(mailing(box), ownerPasswords), arrange: func(t *testing.T, e *env) *http.Request {
		e.confirmedUser(t, "alice@home")
		return openOf(e.link(t, box))(t, e)
	}}
}

// TestForgottenPassword is a new password by a link in the mail, over HTTP: the same
// answer for every address (OWASP Forgot Password Cheat Sheet), the steps' names and
// numbers, and the person's choice about their keys on both ways to its end.
func TestForgottenPassword(t *testing.T) {
	t.Parallel()
	for _, passkey := range []bool{false, true} {
		for _, keep := range []bool{false, true} {
			t.Run(map[bool]string{false: "password", true: "passkey"}[passkey]+map[bool]string{false: "", true: "_keeping"}[keep], func(t *testing.T) {
				t.Parallel()
				box := make(mailbox, 4)
				e := newEnv(t, with(passkeys, mailing(box)))
				e.confirmedUser(t, "alice@home")
				alice := e.user(t, "alice@home")
				if _, err := e.svc.CreateAPIKey(t.Context(), account.OutOfBand("cli"), alice.ID, account.NewKey{Label: "deploy", Rights: userRights}); err != nil {
					t.Fatalf("CreateAPIKey: %v", err)
				}
				nobody, known := e.forgot(t, "nobody@home"), e.forgot(t, "alice@home")
				for who, w := range map[string]*httptest.ResponseRecorder{"nobody": nobody, "alice": known} {
					if w.Code != http.StatusAccepted || w.Body.Len() != 0 {
						t.Errorf("%s's address: %d %q, want 202 with nothing in it", who, w.Code, w.Body)
					}
				}
				token := box.next(t, account.LetterPasswordLink)
				out := signInOutcome(t, e, do(e.route(t, "authLoginLink"), e.post(t, "authLoginLink", jsonBody(t, TokenRequest{Token: token}))))
				if out.Pending == nil || out.Pending.Next != account.NextSetCredential || out.Pending.ByLink == nil || *out.Pending.ByLink != (PendingByLink{Username: "alice@home", APIKeys: 1}) {
					t.Fatalf("the link answers %+v, want the step for alice's new password with her one API key", out.Pending)
				}
				ticket := out.Pending.Ticket
				if passkey {
					id, options := e.begin(t, "authLoginSetPasskeyBegin", "", jsonBody(t, SetPasskeyBeginRequest{Ticket: ticket, KeepKeys: keep}))
					credentialSetOnly(t, e, do(e.route(t, "authLoginSetPasskeyFinish"), finish(e.route(t, "authLoginSetPasskeyFinish"), id, accesstest.NewPasskeyDevice(t).Register(options))))
				} else {
					credentialSetOnly(t, e, do(e.route(t, "authLoginSetPassword"), e.post(t, "authLoginSetPassword", jsonBody(t, SetPasswordRequest{Ticket: ticket, Password: chosenPassword, KeepKeys: keep}))))
				}
				keys, err := e.mem.ListAPIKeysByUserID(t.Context(), alice.ID)
				if want := map[bool]int{false: 0, true: 1}[keep]; err != nil || len(keys) != want {
					t.Errorf("afterwards alice has %d API keys (%v), want %d", len(keys), err, want)
				}
			})
		}
	}
}
