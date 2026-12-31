package accesshttp

import (
	"net/http"
	"strings"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
	"github.com/cplieger/go/core/masked"
)

// RFC 9110 §9.3.5: an admin withdraws an unspent invite by the ID the token
// list answers, a withdrawn invite no longer signs anyone up, and a resent
// DELETE of the gone resource answers 404.
func TestInviteRevokeMounted(t *testing.T) {
	e := newEnv(t, envOptions{})
	root := e.rootSession(t)
	issue := func(name string) masked.Secret {
		t.Helper()
		issued, err := e.svc.CreateInvite(t.Context(), e.principal(t, root), account.NewUser{Username: name, Rights: plainRights}, 0, account.DeliverLink)
		if err != nil {
			t.Fatalf("CreateInvite(%s): %v", name, err)
		}
		return issued.Plaintext
	}
	gone, kept := issue("gone@home"), issue("kept@home")
	views := decoded[[]TokenView](t, e, do(e.route(t, "authAdminTokens"), e.post(t, "authAdminTokens", "", root)), http.StatusOK)
	var id string
	for _, v := range views {
		if v.Username == "gone@home" {
			id = v.ID
		}
	}
	if len(id) != hexIDLen || strings.Trim(id, "0123456789abcdef") != "" {
		t.Fatalf("listed invite ID %q, want 32 lowercase hex", id)
	}
	revoke := func(id string, cookie *http.Cookie) *http.Request {
		return e.at(t, "authAdminInviteRevoke", id, "", cookie)
	}

	e.requireRefused(t, do(e.route(t, "authAdminInviteRevoke"), revoke(id, e.sessionCookie(t, "alice@home"))), access.CodeRightRequired)
	e.requireRefused(t, do(e.route(t, "authAdminInviteRevoke"), revoke(strings.ToUpper(id), root)), access.CodeNotFound)
	e.requireStatus(t, do(e.route(t, "authAdminInviteRevoke"), revoke(id, root)), http.StatusNoContent)
	e.requireRefused(t, do(e.route(t, "authAdminInviteRevoke"), revoke(id, root)), access.CodeNotFound)

	accept := func(token masked.Secret) *http.Request {
		return e.post(t, "authInviteAcceptPassword", inviteBody(t, token, testPassword))
	}
	e.requireRefused(t, do(e.route(t, "authInviteAcceptPassword"), accept(gone)), access.CodeTokenInvalid)
	e.requireStatus(t, do(e.route(t, "authInviteAcceptPassword"), accept(kept)), http.StatusOK)
	if live := e.liveTokens(t); len(live) != 0 {
		t.Errorf("live invites %+v, want none", live)
	}
}
