package accesshttp

import (
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
)

// missingUserID is a user ID no fixture stores.
const missingUserID = "999"

// rootSession stores admin root and RoleUser alice, and returns root's full
// password session.
func (e *env) rootSession(t testing.TB) *http.Cookie {
	t.Helper()
	e.createUser(t, "root@home", adminRights)
	e.createUser(t, "alice@home", userRights)
	return e.sessionCookie(t, "root@home")
}

// userID is name's stored ID as a path value.
func (e *env) userID(t testing.TB, name string) string {
	t.Helper()
	return strconv.FormatInt(e.user(t, name).ID, 10)
}

func adminScenarios() map[scenarioKey]scenario {
	out := map[scenarioKey]scenario{}
	// byAlice is alice's request on an admin route, which RightsPolicy refuses
	// a RoleUser.
	byAlice := func(name, body string) scenario {
		return scenario{arrange: func(t *testing.T, e *env) *http.Request {
			e.rootSession(t)
			return e.at(t, name, e.userID(t, "root@home"), body, e.sessionCookie(t, "alice@home"))
		}}
	}
	byRoot := func(name string, id func(t *testing.T, e *env) string, body string) func(t *testing.T, e *env) *http.Request {
		return func(t *testing.T, e *env) *http.Request {
			cookie := e.rootSession(t)
			return e.at(t, name, id(t, e), body, cookie)
		}
	}
	aliceID := func(t *testing.T, e *env) string { return e.userID(t, "alice@home") }
	missing := func(*testing.T, *env) string { return missingUserID }
	newUser := func(name string) string { return `{"username":"` + name + `","rights":["read"]}` }
	enable := `{"enabled":false}`

	for _, name := range []string{"authAdminUsers", "authAdminKeys", "authAdminTokens", "authAdminSecurityLog"} {
		out[scenarioKey{name, access.CodeForbidden}] = byAlice(name, "")
		out[scenarioKey{name, access.CodeAccountsUnavailable}] = closing(envOptions{}, byRoot(name, missing, ""))
	}

	out[scenarioKey{"authAdminSecurityLog", access.CodeBadQuery}] = scenario{arrange: func(t *testing.T, e *env) *http.Request {
		return e.securityLog(t, "kinds=a.b,", e.rootSession(t))
	}}

	const create = "authAdminUserCreate"
	out[scenarioKey{create, access.CodeForbidden}] = byAlice(create, newUser("carol@home"))
	out[scenarioKey{create, access.CodeAccountsUnavailable}] = closing(envOptions{}, byRoot(create, missing, newUser("carol@home")))
	out[scenarioKey{create, access.CodeUsernameInvalid}] = scenario{arrange: byRoot(create, missing, newUser(""))}
	out[scenarioKey{create, access.CodeUsernameTaken}] = scenario{arrange: byRoot(create, missing, newUser("alice@home"))}

	const update, del = "authAdminUserUpdate", "authAdminUserDelete"
	out[scenarioKey{update, access.CodeForbidden}] = byAlice(update, enable)
	out[scenarioKey{update, access.CodeAccountsUnavailable}] = closing(envOptions{}, byRoot(update, aliceID, enable))
	out[scenarioKey{update, access.CodeInvalidBody}] = scenario{arrange: byRoot(update, aliceID, `{}`)}
	out[scenarioKey{update, access.CodeNotFound}] = scenario{arrange: byRoot(update, missing, enable)}
	out[scenarioKey{update, access.CodeUsernameInvalid}] = scenario{arrange: byRoot(update, aliceID, `{"username":""}`)}
	out[scenarioKey{update, access.CodeUsernameTaken}] = scenario{arrange: byRoot(update, aliceID, `{"username":"root@home"}`)}
	out[scenarioKey{del, access.CodeForbidden}] = byAlice(del, "")
	out[scenarioKey{del, access.CodeAccountsUnavailable}] = closing(envOptions{}, byRoot(del, aliceID, ""))
	out[scenarioKey{del, access.CodeNotFound}] = scenario{arrange: byRoot(del, missing, "")}

	const owner = "authAdminOwner"
	makeOwner := `{"owner":true}`
	out[scenarioKey{owner, access.CodeForbidden}] = byAlice(owner, makeOwner)
	out[scenarioKey{owner, access.CodeAccountsUnavailable}] = closing(envOptions{}, byRoot(owner, aliceID, makeOwner))
	out[scenarioKey{owner, access.CodeNotFound}] = scenario{arrange: byRoot(owner, missing, makeOwner)}

	const unlinkOIDC = "authAdminOIDCUnlink"
	out[scenarioKey{unlinkOIDC, access.CodeForbidden}] = byAlice(unlinkOIDC, "")
	out[scenarioKey{unlinkOIDC, access.CodeAccountsUnavailable}] = closing(envOptions{}, byRoot(unlinkOIDC, aliceID, ""))
	out[scenarioKey{unlinkOIDC, access.CodeNotFound}] = scenario{arrange: byRoot(unlinkOIDC, aliceID, "")}
	// alice's link is her only way in once her password is gone.
	out[scenarioKey{unlinkOIDC, access.CodeLastMethod}] = scenario{arrange: byRoot(unlinkOIDC, func(t *testing.T, e *env) string {
		alice := e.user(t, "alice@home")
		alice.PasswordHash, alice.OIDC = access.Hash{}, idpIdentity(testIssuer)
		if err := e.mem.UpdateUser(t.Context(), alice); err != nil {
			t.Fatalf("UpdateUser(alice): %v", err)
		}
		return e.userID(t, "alice@home")
	}, "")}

	const invite = "authAdminInvite"
	inviteBody := func(name string, n int) string {
		return `{"username":"` + name + `","rights":["read"],"hours":` + strconv.Itoa(n) + `}`
	}
	out[scenarioKey{invite, access.CodeForbidden}] = byAlice(invite, inviteBody("invitee@home", 0))
	out[scenarioKey{invite, access.CodeAccountsUnavailable}] = closing(envOptions{}, byRoot(invite, missing, inviteBody("invitee@home", 0)))
	out[scenarioKey{invite, access.CodeInvalidBody}] = scenario{arrange: byRoot(invite, missing, inviteBody("invitee@home", 7*7*24+1))}
	out[scenarioKey{invite, access.CodeUsernameInvalid}] = scenario{arrange: byRoot(invite, missing, inviteBody("", 0))}
	out[scenarioKey{invite, access.CodeUsernameTaken}] = scenario{arrange: byRoot(invite, missing, inviteBody("alice@home", 0))}

	const revoke = "authAdminKeyRevoke"
	aliceKey := func(t *testing.T, e *env) string {
		created, err := e.svc.CreateAPIKey(t.Context(), account.OutOfBand("test"), e.user(t, "alice@home").ID, account.NewKey{Label: "ci", Rights: []string{"read"}})
		if err != nil {
			t.Fatalf("CreateAPIKey: %v", err)
		}
		return strconv.FormatInt(created.Key.ID, 10)
	}
	out[scenarioKey{revoke, access.CodeForbidden}] = byAlice(revoke, "")
	out[scenarioKey{revoke, access.CodeAccountsUnavailable}] = closing(envOptions{}, byRoot(revoke, aliceKey, ""))
	out[scenarioKey{revoke, access.CodeNotFound}] = scenario{arrange: byRoot(revoke, missing, "")}

	const withdraw = "authAdminInviteRevoke"
	noInvite := func(*testing.T, *env) string { return strings.Repeat("ab", hexIDLen/2) }
	out[scenarioKey{withdraw, access.CodeForbidden}] = scenario{arrange: func(t *testing.T, e *env) *http.Request {
		e.rootSession(t)
		return e.at(t, withdraw, noInvite(t, e), "", e.sessionCookie(t, "alice@home"))
	}}
	out[scenarioKey{withdraw, access.CodeAccountsUnavailable}] = closing(envOptions{}, byRoot(withdraw, noInvite, ""))
	out[scenarioKey{withdraw, access.CodeNotFound}] = scenario{arrange: byRoot(withdraw, noInvite, "")}

	// root's account goes after its request authenticated, as a disable or
	// a demotion that commits first ends its session.
	out[scenarioKey{create, access.CodeSessionExpired}] = scenario{opts: vanishes, arrange: byRoot(create, missing, newUser("carol@home"))}
	out[scenarioKey{update, access.CodeSessionExpired}] = scenario{opts: vanishes, arrange: byRoot(update, aliceID, enable)}
	out[scenarioKey{del, access.CodeSessionExpired}] = scenario{opts: vanishes, arrange: byRoot(del, aliceID, "")}
	out[scenarioKey{unlinkOIDC, access.CodeSessionExpired}] = scenario{opts: vanishes, arrange: byRoot(unlinkOIDC, aliceID, "")}
	out[scenarioKey{invite, access.CodeSessionExpired}] = scenario{opts: vanishes, arrange: byRoot(invite, missing, inviteBody("invitee@home", 0))}
	out[scenarioKey{withdraw, access.CodeSessionExpired}] = scenario{opts: vanishes, arrange: byRoot(withdraw, noInvite, "")}
	out[scenarioKey{owner, access.CodeSessionExpired}] = scenario{opts: vanishes, arrange: byRoot(owner, aliceID, makeOwner)}
	out[scenarioKey{revoke, access.CodeSessionExpired}] = scenario{opts: vanishes, arrange: byRoot(revoke, aliceKey, "")}
	return out
}
