package accesshttp

import (
	"net/http"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/go/core/masked"
)

// TestInviteNameOracleMounted: ASVS 5.0 V6.3.8: the invite route names the
// account and refuses a taken name to the admin; acceptance takes no name,
// and an invite whose name was taken since answers as a spent one, status
// and body alike.
func TestInviteNameOracleMounted(t *testing.T) {
	t.Parallel()
	e := newEnv(t, envOptions{})
	root := e.rootSession(t)
	invite := func(name string) *http.Request {
		return e.post(t, "authAdminInvite", `{"username":"`+name+`","rights":["read"]}`, root)
	}
	t.Run("issue_refuses_a_taken_name", func(t *testing.T) {
		e.requireRefused(t, do(e.route(t, "authAdminInvite"), invite("alice@home")), access.CodeUsernameTaken)
		if n := len(e.liveTokens(t)); n != 0 {
			t.Errorf("%d live tokens after the refusal, want none", n)
		}
	})
	spent := decoded[TokenResponse](t, e, do(e.route(t, "authAdminInvite"), invite("carol@home")), http.StatusCreated)
	taken := decoded[TokenResponse](t, e, do(e.route(t, "authAdminInvite"), invite("dave@home")), http.StatusCreated)
	accept := func(token string) *http.Request {
		return e.post(t, "authInviteAcceptPassword", jsonBody(t, InviteAcceptRequest{Token: token, Password: testPassword}))
	}
	e.requireLoggedIn(t, do(e.route(t, "authInviteAcceptPassword"), accept(spent.Token)), "carol@home")
	e.createUser(t, "dave@home", userRights)
	t.Run("taken_since_issue_answers_as_spent", func(t *testing.T) {
		a := do(e.route(t, "authInviteAcceptPassword"), accept(spent.Token))
		b := do(e.route(t, "authInviteAcceptPassword"), accept(taken.Token))
		if a.Code != http.StatusUnauthorized || a.Code != b.Code || a.Body.String() != b.Body.String() {
			t.Errorf("a spent invite answers %d %s, a taken name's %d %s; want the same 401", a.Code, a.Body.String(), b.Code, b.Body.String())
		}
		e.requireRefused(t, b, access.CodeTokenInvalid)
	})
	t.Run("acceptance_takes_no_name", func(t *testing.T) {
		body := `{"token":"` + taken.Token + `","username":"erin@home","password":"` + testPassword + `"}`
		if got := e.requireRefused(t, do(e.route(t, "authInviteAcceptPassword"), e.post(t, "authInviteAcceptPassword", body)), access.CodeInvalidBody); got.Reason != "unknown_field" {
			t.Errorf("reason %q, want unknown_field", got.Reason)
		}
	})
	t.Run("single_sign_on_answers_as_spent", func(t *testing.T) {
		idp := e.useIdP(t, accesstest.IdPOptions{}, nil)
		token := decoded[TokenResponse](t, e, do(e.route(t, "authAdminInvite"), invite("frank@home")), http.StatusCreated)
		b := newBrowser(t)
		cb := authorize(t, idp, e.startInvite(t, b, masked.NewSecret(token.Token)))
		e.createUser(t, "frank@home", userRights)
		if loc := location(t, e.callback(t, b, cb)); loc != "/signin?auth_error=auth_token_invalid" {
			t.Errorf("Location %q, want /signin?auth_error=auth_token_invalid", loc)
		}
	})
}
