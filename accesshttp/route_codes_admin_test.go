package accesshttp

import (
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
)

// missingUserID is a user ID no fixture stores.
const missingUserID = "999"

// rootSession stores admin root and a plain user alice, and returns root's full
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
	// a user without users.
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

	// An app's own Policy may refuse what a right opens.
	policy := func(op account.Operation, arrange func(t *testing.T, e *env) *http.Request) scenario {
		return scenario{opts: envOptions{edit: refuse(op)}, arrange: arrange}
	}
	for name, op := range map[string]account.Operation{
		"authAdminUsers": account.OpListUsers, "authAdminKeys": account.OpManageAllKeys,
		"authAdminTokens": account.OpListUsers, "authAdminSecurityLog": account.OpListUsers,
	} {
		out[scenarioKey{name, access.CodeRightRequired}] = byAlice(name, "")
		out[scenarioKey{name, access.CodeForbidden}] = policy(op, byRoot(name, missing, ""))
		out[scenarioKey{name, access.CodeAccountsUnavailable}] = closing(envOptions{}, byRoot(name, missing, ""))
	}

	out[scenarioKey{"authAdminSecurityLog", access.CodeBadQuery}] = scenario{arrange: func(t *testing.T, e *env) *http.Request {
		return e.securityLog(t, "kind=a.b,", e.rootSession(t))
	}}

	const create = "authAdminUserCreate"
	out[scenarioKey{create, access.CodeForbidden}] = policy(account.OpCreateUser, byRoot(create, missing, newUser("carol@home")))
	out[scenarioKey{create, access.CodeRightRequired}] = byAlice(create, newUser("carol@home"))
	out[scenarioKey{create, access.CodeAccountsUnavailable}] = closing(envOptions{}, byRoot(create, missing, newUser("carol@home")))
	out[scenarioKey{create, access.CodeUnknownRight}] = scenario{arrange: byRoot(create, missing, `{"username":"carol@home","rights":["sudo"]}`)}
	out[scenarioKey{create, access.CodeInvalidBody}] = scenario{arrange: byRoot(create, missing, `{"username":"carol@home","rights":[]}`)}
	out[scenarioKey{create, access.CodeUsernameInvalid}] = scenario{arrange: byRoot(create, missing, newUser(""))}
	out[scenarioKey{create, access.CodeUsernameTaken}] = scenario{arrange: byRoot(create, missing, newUser("alice@home"))}

	const update, del = "authAdminUserUpdate", "authAdminUsersDelete"
	deleting := func(who func(*testing.T, *env) string, more string) func(*testing.T, *env) *http.Request {
		return func(t *testing.T, e *env) *http.Request {
			root := e.rootSession(t)
			return e.post(t, del, `{"users":[`+who(t, e)+`]`+more+`}`, root)
		}
	}
	out[scenarioKey{update, access.CodeForbidden}] = policy(account.OpSetEnabled, byRoot(update, aliceID, enable))
	out[scenarioKey{update, access.CodeRightRequired}] = byAlice(update, enable)
	out[scenarioKey{update, access.CodeAccountsUnavailable}] = closing(envOptions{}, byRoot(update, aliceID, enable))
	out[scenarioKey{update, access.CodeInvalidBody}] = scenario{arrange: byRoot(update, aliceID, `{}`)}
	out[scenarioKey{update, access.CodeNotFound}] = scenario{arrange: byRoot(update, missing, enable)}
	out[scenarioKey{update, access.CodeUnknownRight}] = scenario{arrange: byRoot(update, aliceID, `{"rights":["sudo"]}`)}
	out[scenarioKey{update, access.CodeUsernameInvalid}] = scenario{arrange: byRoot(update, aliceID, `{"username":""}`)}
	out[scenarioKey{update, access.CodeUsernameTaken}] = scenario{arrange: byRoot(update, aliceID, `{"username":"root@home"}`)}
	out[scenarioKey{del, access.CodeForbidden}] = policy(account.OpDeleteUser, deleting(aliceID, ""))
	out[scenarioKey{del, access.CodeRightRequired}] = byAlice(del, `{"users":[7]}`)
	out[scenarioKey{del, access.CodeAccountsUnavailable}] = closing(envOptions{}, deleting(aliceID, ""))
	out[scenarioKey{del, access.CodeNotFound}] = scenario{arrange: deleting(missing, "")}
	out[scenarioKey{del, access.CodeInvalidBody}] = scenario{arrange: byRoot(del, missing, `{}`)}
	out[scenarioKey{del, access.CodeTreeChanged}] = scenario{arrange: deleting(func(t *testing.T, e *env) string {
		alice := e.user(t, "alice@home")
		joined := &access.User{Username: "carol@home", Enabled: true, WebAuthnHandle: access.GenerateWebAuthnHandle(), MadeBy: []access.Maker{{UserID: alice.ID}}}
		if err := e.mem.CreateUser(t.Context(), joined); err != nil {
			t.Fatalf("CreateUser(carol): %v", err)
		}
		return strconv.FormatInt(alice.ID, 10)
	}, `,"whole":true`)}

	const owner = "authAdminOwner"
	makeOwner := `{"owner":true}`
	out[scenarioKey{owner, access.CodeForbidden}] = byAlice(owner, makeOwner)
	out[scenarioKey{owner, access.CodeAccountsUnavailable}] = closing(envOptions{}, byRoot(owner, aliceID, makeOwner))
	out[scenarioKey{owner, access.CodeNotFound}] = scenario{arrange: byRoot(owner, missing, makeOwner)}

	const temporary = "authAdminTemporaryPassword"
	out[scenarioKey{temporary, access.CodeForbidden}] = policy(account.OpGiveTemporaryPassword, byRoot(temporary, aliceID, `{}`))
	out[scenarioKey{temporary, access.CodeRightRequired}] = byAlice(temporary, `{}`)
	out[scenarioKey{temporary, access.CodeAccountsUnavailable}] = closing(envOptions{}, byRoot(temporary, aliceID, `{}`))
	out[scenarioKey{temporary, access.CodeNotFound}] = scenario{arrange: byRoot(temporary, missing, `{}`)}
	out[scenarioKey{temporary, access.CodeSessionExpired}] = scenario{opts: vanishes, arrange: byRoot(temporary, aliceID, `{}`)}
	out[scenarioKey{temporary, access.CodeBusy}] = scenario{arrange: func(t *testing.T, e *env) *http.Request {
		r := byRoot(temporary, aliceID, `{}`)(t, e)
		e.holdBudget(t)
		return r
	}}
	out[scenarioKey{temporary, access.CodeSSOOnly}] = scenario{arrange: byRoot(temporary, func(t *testing.T, e *env) string {
		e.keepDormant(t, "alice@home")
		return e.userID(t, "alice@home")
	}, `{}`)}

	const factors, remove = "authAdminUserFactors", "authAdminFactorsRemove"
	out[scenarioKey{factors, access.CodeForbidden}] = policy(account.OpListUsers, byRoot(factors, aliceID, ""))
	out[scenarioKey{factors, access.CodeRightRequired}] = byAlice(factors, "")
	out[scenarioKey{factors, access.CodeAccountsUnavailable}] = closing(envOptions{}, byRoot(factors, aliceID, ""))
	out[scenarioKey{factors, access.CodeNotFound}] = scenario{arrange: byRoot(factors, missing, "")}

	const browsers, forget = "authAdminUserBrowsers", "authAdminUserBrowsersForget"
	out[scenarioKey{browsers, access.CodeForbidden}] = policy(account.OpListUsers, byRoot(browsers, aliceID, ""))
	out[scenarioKey{browsers, access.CodeRightRequired}] = byAlice(browsers, "")
	out[scenarioKey{browsers, access.CodeAccountsUnavailable}] = closing(envOptions{}, byRoot(browsers, aliceID, ""))
	out[scenarioKey{browsers, access.CodeNotFound}] = scenario{arrange: byRoot(browsers, missing, "")}
	out[scenarioKey{forget, access.CodeForbidden}] = policy(account.OpForgetBrowsers, byRoot(forget, aliceID, `{}`))
	out[scenarioKey{forget, access.CodeRightRequired}] = byAlice(forget, `{}`)
	out[scenarioKey{forget, access.CodeAccountsUnavailable}] = closing(envOptions{}, byRoot(forget, aliceID, `{}`))
	out[scenarioKey{forget, access.CodeNotFound}] = scenario{arrange: byRoot(forget, aliceID, `{"id":"0123456789abcdef0123456789abcdef"}`)}
	out[scenarioKey{forget, access.CodeSessionExpired}] = scenario{opts: vanishes, arrange: byRoot(forget, aliceID, `{}`)}

	// bare is alice with nothing to sign in with, for whom the way back is opened again.
	bare := func(t *testing.T, e *env) string {
		alice := e.user(t, "alice@home")
		alice.PasswordHash = access.Hash{}
		if err := e.mem.UpdateUser(t.Context(), alice); err != nil {
			t.Fatalf("UpdateUser(alice): %v", err)
		}
		return e.userID(t, "alice@home")
	}
	out[scenarioKey{remove, access.CodeForbidden}] = policy(account.OpGiveTemporaryPassword, byRoot(remove, bare, `{}`))
	out[scenarioKey{remove, access.CodeRightRequired}] = byAlice(remove, `{}`)
	out[scenarioKey{remove, access.CodeAccountsUnavailable}] = closing(envOptions{}, byRoot(remove, bare, `{}`))
	out[scenarioKey{remove, access.CodeNotFound}] = scenario{arrange: byRoot(remove, aliceID, `{"totp":true}`)}
	out[scenarioKey{remove, access.CodeInvalidBody}] = scenario{arrange: byRoot(remove, aliceID, `{}`)}
	out[scenarioKey{remove, access.CodeSessionExpired}] = scenario{opts: vanishes, arrange: byRoot(remove, bare, `{}`)}
	out[scenarioKey{remove, access.CodeBusy}] = scenario{arrange: func(t *testing.T, e *env) *http.Request {
		r := byRoot(remove, bare, `{}`)(t, e)
		e.holdBudget(t)
		return r
	}}
	out[scenarioKey{remove, access.CodeSSOOnly}] = scenario{arrange: byRoot(remove, func(t *testing.T, e *env) string {
		e.keepDormant(t, "alice@home")
		return e.userID(t, "alice@home")
	}, `{}`)}

	out[scenarioKey{remove, access.CodeMailBusy}] = scenario{opts: mailing(nil), arrange: byRoot(remove, func(t *testing.T, e *env) string {
		id := bare(t, e)
		alice := e.user(t, "alice@home")
		alice.ConfirmedAt = time.Now()
		if err := e.mem.UpdateUser(t.Context(), alice); err != nil {
			t.Fatalf("UpdateUser(alice): %v", err)
		}
		return id
	}, `{}`)}

	const unlinkOIDC = "authAdminOIDCUnlink"
	out[scenarioKey{unlinkOIDC, access.CodeForbidden}] = policy(account.OpUnlinkOIDC, byRoot(unlinkOIDC, aliceID, ""))
	out[scenarioKey{unlinkOIDC, access.CodeRightRequired}] = byAlice(unlinkOIDC, "")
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
	out[scenarioKey{invite, access.CodeForbidden}] = policy(account.OpInvite, byRoot(invite, missing, inviteBody("invitee@home", 0)))
	out[scenarioKey{invite, access.CodeRightRequired}] = byAlice(invite, inviteBody("invitee@home", 0))
	out[scenarioKey{invite, access.CodeAccountsUnavailable}] = closing(envOptions{}, byRoot(invite, missing, inviteBody("invitee@home", 0)))
	out[scenarioKey{invite, access.CodeInvalidBody}] = scenario{arrange: byRoot(invite, missing, inviteBody("invitee@home", 7*7*24+1))}
	out[scenarioKey{invite, access.CodeUnknownRight}] = scenario{arrange: byRoot(invite, missing, `{"username":"invitee@home","rights":["sudo"]}`)}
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
	out[scenarioKey{revoke, access.CodeForbidden}] = policy(account.OpManageAllKeys, byRoot(revoke, aliceKey, ""))
	out[scenarioKey{revoke, access.CodeRightRequired}] = byAlice(revoke, "")
	out[scenarioKey{revoke, access.CodeAccountsUnavailable}] = closing(envOptions{}, byRoot(revoke, aliceKey, ""))
	out[scenarioKey{revoke, access.CodeNotFound}] = scenario{arrange: byRoot(revoke, missing, "")}

	const withdraw = "authAdminInviteRevoke"
	noInvite := func(*testing.T, *env) string { return strings.Repeat("ab", hexIDLen/2) }
	out[scenarioKey{withdraw, access.CodeForbidden}] = policy(account.OpInvite, byRoot(withdraw, noInvite, ""))
	out[scenarioKey{withdraw, access.CodeRightRequired}] = scenario{arrange: func(t *testing.T, e *env) *http.Request {
		e.rootSession(t)
		return e.at(t, withdraw, noInvite(t, e), "", e.sessionCookie(t, "alice@home"))
	}}
	out[scenarioKey{withdraw, access.CodeAccountsUnavailable}] = closing(envOptions{}, byRoot(withdraw, noInvite, ""))
	out[scenarioKey{withdraw, access.CodeNotFound}] = scenario{arrange: byRoot(withdraw, noInvite, "")}

	const send = "authAdminInviteSend"
	stored := func(t *testing.T, e *env) string {
		_, tok := access.NewOneTimeToken(access.PurposeInvite, time.Hour, time.Now())
		tok.Rights, tok.Username, tok.IssuedByUser = []string{"read"}, "invitee@home", e.user(t, "root@home").ID
		if err := e.mem.CreateOneTimeToken(t.Context(), tok); err != nil {
			t.Fatalf("CreateOneTimeToken: %v", err)
		}
		return tok.ID
	}
	mails := mailing(make(mailbox, 1000))
	byMail := `{"username":"invitee@home","rights":["read"],"deliver":"mail"}`
	// fifty is do after root has sent as many invites as one hour allows.
	fifty := func(then func(t *testing.T, e *env) *http.Request) func(t *testing.T, e *env) *http.Request {
		return func(t *testing.T, e *env) *http.Request {
			r := then(t, e)
			root := e.sessionCookie(t, "root@home")
			for range 50 {
				if w := do(e.route(t, invite), e.post(t, invite, byMail, root)); w.Code != http.StatusCreated {
					t.Fatalf("an invite by mail = %d", w.Code)
				}
			}
			return r
		}
	}
	for route, id := range map[string]func(*testing.T, *env) string{invite: missing, send: stored} {
		body := map[string]string{invite: byMail}[route]
		out[scenarioKey{route, access.CodeMailOff}] = scenario{arrange: byRoot(route, id, body)}
		out[scenarioKey{route, access.CodeMailBusy}] = scenario{opts: mailing(nil), arrange: byRoot(route, id, body)}
		out[scenarioKey{route, access.CodeRateLimited}] = scenario{opts: mails, arrange: fifty(byRoot(route, id, body))}
	}
	refusedSend := policy(account.OpInvite, byRoot(send, stored, ""))
	refusedSend.opts = with(refusedSend.opts, mails)
	out[scenarioKey{send, access.CodeForbidden}] = refusedSend
	out[scenarioKey{send, access.CodeRightRequired}] = scenario{opts: mails, arrange: func(t *testing.T, e *env) *http.Request {
		e.rootSession(t)
		return e.at(t, send, stored(t, e), "", e.sessionCookie(t, "alice@home"))
	}}
	out[scenarioKey{send, access.CodeAccountsUnavailable}] = closing(mails, byRoot(send, stored, ""))
	out[scenarioKey{send, access.CodeNotFound}] = scenario{opts: mails, arrange: byRoot(send, noInvite, "")}
	out[scenarioKey{send, access.CodeUsernameTaken}] = scenario{opts: mails, arrange: func(t *testing.T, e *env) *http.Request {
		r := byRoot(send, stored, "")(t, e)
		e.createUser(t, "invitee@home", userRights)
		return r
	}}
	out[scenarioKey{send, access.CodeSessionExpired}] = scenario{opts: with(mails, vanishes), arrange: byRoot(send, stored, "")}

	// root's account goes after its request authenticated, as a disable or
	// a demotion that commits first ends its session.
	out[scenarioKey{create, access.CodeSessionExpired}] = scenario{opts: vanishes, arrange: byRoot(create, missing, newUser("carol@home"))}
	out[scenarioKey{update, access.CodeSessionExpired}] = scenario{opts: vanishes, arrange: byRoot(update, aliceID, enable)}
	out[scenarioKey{del, access.CodeSessionExpired}] = scenario{opts: vanishes, arrange: deleting(aliceID, "")}
	out[scenarioKey{unlinkOIDC, access.CodeSessionExpired}] = scenario{opts: vanishes, arrange: byRoot(unlinkOIDC, aliceID, "")}
	out[scenarioKey{invite, access.CodeSessionExpired}] = scenario{opts: vanishes, arrange: byRoot(invite, missing, inviteBody("invitee@home", 0))}
	out[scenarioKey{withdraw, access.CodeSessionExpired}] = scenario{opts: vanishes, arrange: byRoot(withdraw, noInvite, "")}
	out[scenarioKey{owner, access.CodeSessionExpired}] = scenario{opts: vanishes, arrange: byRoot(owner, aliceID, makeOwner)}
	out[scenarioKey{revoke, access.CodeSessionExpired}] = scenario{opts: vanishes, arrange: byRoot(revoke, aliceKey, "")}
	return out
}
