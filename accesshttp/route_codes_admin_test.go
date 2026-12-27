package accesshttp

import (
	"net/http"
	"strconv"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
)

// missingUserID is a user ID no fixture stores.
const missingUserID = "999"

// rootSession stores admin root and RoleUser alice, and returns root's full
// password session.
func (e *env) rootSession(t testing.TB) *http.Cookie {
	t.Helper()
	e.createUser(t, "root", access.RoleAdmin)
	e.createUser(t, "alice", access.RoleUser)
	return e.sessionCookie(t, "root")
}

// userID is name's stored ID as a path value.
func (e *env) userID(t testing.TB, name string) string {
	t.Helper()
	return strconv.FormatInt(e.user(t, name).ID, 10)
}

func adminScenarios() map[scenarioKey]scenario {
	out := map[scenarioKey]scenario{}
	// byAlice is alice's request on an admin route, which RolePolicy refuses
	// a RoleUser.
	byAlice := func(name, body string) scenario {
		return scenario{arrange: func(t *testing.T, e *env) *http.Request {
			e.rootSession(t)
			return e.at(t, name, e.userID(t, "root"), body, e.sessionCookie(t, "alice"))
		}}
	}
	byRoot := func(name string, id func(t *testing.T, e *env) string, body string) func(t *testing.T, e *env) *http.Request {
		return func(t *testing.T, e *env) *http.Request {
			cookie := e.rootSession(t)
			return e.at(t, name, id(t, e), body, cookie)
		}
	}
	aliceID := func(t *testing.T, e *env) string { return e.userID(t, "alice") }
	missing := func(*testing.T, *env) string { return missingUserID }
	newUser := func(name string) string { return `{"username":"` + name + `","role":"user"}` }
	enable := `{"enabled":false}`

	for _, name := range []string{"authAdminUsers", "authAdminKeys", "authAdminTokens", "authAdminSecurityLog"} {
		out[scenarioKey{name, access.CodeForbidden}] = byAlice(name, "")
		out[scenarioKey{name, access.CodeUnavailable}] = closing(envOptions{}, byRoot(name, missing, ""))
	}

	out[scenarioKey{"authAdminSecurityLog", access.CodeBadRequest}] = scenario{arrange: func(t *testing.T, e *env) *http.Request {
		return e.securityLog(t, "kinds=a.b,", e.rootSession(t))
	}}

	const create = "authAdminUserCreate"
	out[scenarioKey{create, access.CodeForbidden}] = byAlice(create, newUser("carol"))
	out[scenarioKey{create, access.CodeUnavailable}] = closing(envOptions{}, byRoot(create, missing, newUser("carol")))
	out[scenarioKey{create, access.CodeUsernameInvalid}] = scenario{arrange: byRoot(create, missing, newUser(""))}
	out[scenarioKey{create, access.CodeUsernameTaken}] = scenario{arrange: byRoot(create, missing, newUser("alice"))}

	const update, del = "authAdminUserUpdate", "authAdminUserDelete"
	out[scenarioKey{update, access.CodeForbidden}] = byAlice(update, enable)
	out[scenarioKey{update, access.CodeUnavailable}] = closing(envOptions{}, byRoot(update, aliceID, enable))
	out[scenarioKey{update, access.CodeBadRequest}] = scenario{arrange: byRoot(update, aliceID, `{}`)}
	out[scenarioKey{update, access.CodeNotFound}] = scenario{arrange: byRoot(update, missing, enable)}
	out[scenarioKey{del, access.CodeForbidden}] = byAlice(del, "")
	out[scenarioKey{del, access.CodeUnavailable}] = closing(envOptions{}, byRoot(del, aliceID, ""))
	out[scenarioKey{del, access.CodeNotFound}] = scenario{arrange: byRoot(del, missing, "")}

	const owner = "authAdminOwner"
	makeOwner := `{"owner":true}`
	out[scenarioKey{owner, access.CodeForbidden}] = byAlice(owner, makeOwner)
	out[scenarioKey{owner, access.CodeUnavailable}] = closing(envOptions{}, byRoot(owner, aliceID, makeOwner))
	out[scenarioKey{owner, access.CodeNotFound}] = scenario{arrange: byRoot(owner, missing, makeOwner)}

	const unlinkOIDC = "authAdminOIDCUnlink"
	out[scenarioKey{unlinkOIDC, access.CodeForbidden}] = byAlice(unlinkOIDC, "")
	out[scenarioKey{unlinkOIDC, access.CodeUnavailable}] = closing(envOptions{}, byRoot(unlinkOIDC, aliceID, ""))
	out[scenarioKey{unlinkOIDC, access.CodeNotFound}] = scenario{arrange: byRoot(unlinkOIDC, aliceID, "")}
	// alice's link is her only way in once her password is gone.
	out[scenarioKey{unlinkOIDC, access.CodeLastMethod}] = scenario{arrange: byRoot(unlinkOIDC, func(t *testing.T, e *env) string {
		alice := e.user(t, "alice")
		alice.PasswordHash, alice.OIDC = access.Hash{}, idpIdentity(testIssuer)
		if err := e.mem.UpdateUser(t.Context(), alice); err != nil {
			t.Fatalf("UpdateUser(alice): %v", err)
		}
		return e.userID(t, "alice")
	}, "")}

	const invite = "authAdminInvite"
	inviteBody := func(name string, n int) string {
		return `{"username":"` + name + `","role":"user","hours":` + strconv.Itoa(n) + `}`
	}
	out[scenarioKey{invite, access.CodeForbidden}] = byAlice(invite, inviteBody("invitee", 0))
	out[scenarioKey{invite, access.CodeUnavailable}] = closing(envOptions{}, byRoot(invite, missing, inviteBody("invitee", 0)))
	out[scenarioKey{invite, access.CodeBadRequest}] = scenario{arrange: byRoot(invite, missing, inviteBody("invitee", 7*7*24+1))}
	out[scenarioKey{invite, access.CodeUsernameInvalid}] = scenario{arrange: byRoot(invite, missing, inviteBody("", 0))}
	out[scenarioKey{invite, access.CodeUsernameTaken}] = scenario{arrange: byRoot(invite, missing, inviteBody("alice", 0))}

	for _, name := range []string{"authAdminUserSessions", "authAdminUserSessionsRevoke", "authAdminUserSessionRevoke", "authAdminUserPasskeys", "authAdminUserPasskeyRemove"} {
		out[scenarioKey{name, access.CodeForbidden}] = byAlice(name, "")
		out[scenarioKey{name, access.CodeUnavailable}] = closing(envOptions{}, byRoot(name, aliceID, ""))
		out[scenarioKey{name, access.CodeNotFound}] = scenario{arrange: byRoot(name, missing, "")}
	}
	// alice's one passkey is her only way in once her password is gone.
	out[scenarioKey{"authAdminUserPasskeyRemove", access.CodeLastMethod}] = scenario{arrange: func(t *testing.T, e *env) *http.Request {
		cookie := e.rootSession(t)
		alice := e.user(t, "alice")
		alice.PasswordHash = access.Hash{}
		if err := e.mem.UpdateUser(t.Context(), alice); err != nil {
			t.Fatalf("UpdateUser(alice): %v", err)
		}
		pk := &access.PasskeyCredential{UserID: alice.ID, CredentialID: []byte("cred-alice"), PublicKey: []byte("pk"), RPID: testRPID, CreatedAt: time.Now()}
		if err := e.mem.CreatePasskey(t.Context(), pk); err != nil {
			t.Fatalf("CreatePasskey: %v", err)
		}
		rt := e.route(t, "authAdminUserPasskeyRemove")
		return requestAt(testOrigin, pathWith(rt, e.userID(t, "alice"), strconv.FormatInt(pk.ID, 10)), rt, "", cookie)
	}}

	const revoke = "authAdminKeyRevoke"
	aliceKey := func(t *testing.T, e *env) string {
		created, err := e.svc.CreateAPIKey(t.Context(), account.OutOfBand("test"), e.user(t, "alice").ID, account.NewKey{Label: "ci"})
		if err != nil {
			t.Fatalf("CreateAPIKey: %v", err)
		}
		return strconv.FormatInt(created.Key.ID, 10)
	}
	out[scenarioKey{revoke, access.CodeForbidden}] = byAlice(revoke, "")
	out[scenarioKey{revoke, access.CodeUnavailable}] = closing(envOptions{}, byRoot(revoke, aliceKey, ""))
	out[scenarioKey{revoke, access.CodeNotFound}] = scenario{arrange: byRoot(revoke, missing, "")}
	return out
}
