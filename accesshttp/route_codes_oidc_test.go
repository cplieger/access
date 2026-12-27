package accesshttp

import (
	"encoding/json"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
)

// otherIdentity is an identity of testIssuer no default IdP signs in.
var otherIdentity = access.OIDCIdentity{Issuer: testIssuer, Subject: "other-subject"}

// signedInBrowser creates name and returns a browser holding a fresh
// password session of it.
func (e *env) signedInBrowser(t *testing.T, name string) *browser {
	t.Helper()
	e.createUser(t, name, userRights)
	return newBrowser(t, e.sessionCookie(t, name))
}

// linkCallback starts a link flow for alice back to /settings and returns
// its callback request with the browser's cookies, after between runs.
func (e *env) linkCallback(t *testing.T, between func(alice *access.User)) *http.Request {
	t.Helper()
	idp := e.useIdP(t, accesstest.IdPOptions{}, nil)
	b := e.signedInBrowser(t, "alice@home")
	cb := authorize(t, idp, e.startSession(t, b, "authOIDCStartLink", "/settings"))
	if between != nil {
		between(e.user(t, "alice@home"))
	}
	return b.with(cb)
}

// bareCallback is a callback request with a state and no flow cookie.
func (e *env) bareCallback(t *testing.T) *http.Request {
	t.Helper()
	return get(e.route(t, "authOIDCCallback"), "state=x&code=y")
}

// skewed is a Service clock a test moves forward mid-flow.
type skewed struct{ by atomic.Int64 }

func (s *skewed) now() time.Time { return time.Now().Add(time.Duration(s.by.Load())) }

func (s *skewed) opts() envOptions {
	return envOptions{edit: func(c *account.Config) { c.Now = s.now }}
}

func oidcScenarios() map[scenarioKey]scenario {
	out := map[scenarioKey]scenario{}
	addCallbackScenarios(out)
	addStartScenarios(out)
	addLinkScenarios(out)
	addCreatePendingScenarios(out)
	addAdminLinkScenarios(out)
	addInviteScenarios(out)
	return out
}

// staffOnly admits only a token whose groups claim holds "staff".
var staffOnly = envOptions{rules: func(r *account.Rules) {
	r.OIDCAdmission = account.OIDCAdmission{Claim: "groups", AllowedValues: []string{"staff"}}
}}

// provisioning turns account creation from an OIDC sign-in on.
var provisioning = envOptions{rules: func(r *account.Rules) { r.Provisioning = account.Provisioning{Enabled: true, Rights: userRights} }}

// staffIdP is an IdP whose default identity's groups claim holds "staff".
var staffIdP = accesstest.IdPOptions{Groups: []string{"staff"}}

// ruleShift is a scenario whose Rules move once arrange calls shift:
// base's edit, then before's until the shift and after's from it.
func ruleShift(base, before, after func(*account.Rules), arrange func(t *testing.T, e *env, shift func()) *http.Request) scenario {
	var shifted atomic.Bool
	edit := func(r *account.Rules) {
		if base != nil {
			base(r)
		}
		if shifted.Load() {
			after(r)
		} else if before != nil {
			before(r)
		}
	}
	return scenario{opts: envOptions{rules: edit}, arrange: func(t *testing.T, e *env) *http.Request {
		return arrange(t, e, func() { shifted.Store(true) })
	}}
}

// admitStaff admits a groups claim holding "staff".
func admitStaff(r *account.Rules) {
	r.OIDCAdmission = account.OIDCAdmission{Claim: "groups", AllowedValues: []string{"staff"}}
}

// admitContractors admits a groups claim holding "contractors" only.
func admitContractors(r *account.Rules) {
	r.OIDCAdmission = account.OIDCAdmission{Claim: "groups", AllowedValues: []string{"contractors"}}
}

// provisionOn turns provisioning on.
func provisionOn(r *account.Rules) {
	r.Provisioning = account.Provisioning{Enabled: true, Rights: userRights}
}

// mfaClaim names amr "mfa" as the provider's multi-factor evidence, which
// no test IdP sends.
func mfaClaim(r *account.Rules) {
	r.OIDCMultiFactor = account.OIDCAdmission{Claim: "amr", AllowedValues: []string{"mfa"}}
}

// secondFactorOn requires a second factor.
func secondFactorOn(r *account.Rules) { r.RequireSecondFactor = true }

// requireMFA requires a second factor, on mfaClaim's evidence.
func requireMFA(r *account.Rules) {
	mfaClaim(r)
	secondFactorOn(r)
}

func addCreatePendingScenarios(out map[scenarioKey]scenario) {
	const route = "authOIDCCreatePending"
	// offer is the pending cookie of a sign-in whose name an account holds,
	// which offers the creation under provisioning.
	offer := func(t *testing.T, e *env) *http.Cookie {
		e.useIdP(t, accesstest.IdPOptions{}, nil)
		e.createUser(t, accesstest.DefaultIdPEmail, userRights)
		return e.notLinkedCookie(t)
	}
	// create posts name with cookie, none when nil, with bob stored.
	create := func(t *testing.T, e *env, cookie *http.Cookie, name string) *http.Request {
		e.createUser(t, "bob@home", userRights)
		var cookies []*http.Cookie
		if cookie != nil {
			cookies = append(cookies, cookie)
		}
		body := PendingCreateRequest{Attempt: e.attemptOf(t, cookies...), Username: name}
		return request(e.route(t, route), jsonBody(t, body), cookies...)
	}
	out[scenarioKey{route, access.CodeForbidden}] = scenario{arrange: func(t *testing.T, e *env) *http.Request {
		return create(t, e, offer(t, e), "alice_2@home")
	}}
	out[scenarioKey{route, access.CodeRateLimited}] = scenario{opts: with(limited, provisioning), arrange: func(t *testing.T, e *env) *http.Request {
		r := create(t, e, offer(t, e), "alice_2@home")
		e.spendRequest(t)
		return r
	}}
	out[scenarioKey{route, access.CodeAccountsUnavailable}] = scenario{opts: provisioning, arrange: func(t *testing.T, e *env) *http.Request {
		r := create(t, e, offer(t, e), "alice_2@home")
		e.shutdown(t)
		return r
	}}
	out[scenarioKey{route, access.CodeUsernameInvalid}] = scenario{opts: provisioning, arrange: func(t *testing.T, e *env) *http.Request {
		return create(t, e, offer(t, e), "")
	}}
	out[scenarioKey{route, access.CodeUsernameTaken}] = scenario{opts: provisioning, arrange: func(t *testing.T, e *env) *http.Request {
		return create(t, e, offer(t, e), "bob@home")
	}}
	out[scenarioKey{route, access.CodeNotFound}] = scenario{opts: provisioning, arrange: func(t *testing.T, e *env) *http.Request {
		e.useIdP(t, accesstest.IdPOptions{}, nil)
		return create(t, e, nil, "alice_2@home")
	}}
	out[scenarioKey{route, access.CodeIdentityTaken}] = scenario{opts: provisioning, arrange: func(t *testing.T, e *env) *http.Request {
		r := create(t, e, offer(t, e), "alice_2@home")
		e.linkUser(t, "bob@home", idpIdentity(testIssuer))
		return r
	}}
	out[scenarioKey{route, access.CodeOIDCUnavailable}] = scenario{opts: provisioning, arrange: func(t *testing.T, e *env) *http.Request {
		return create(t, e, nil, "alice_2@home")
	}}
	out[scenarioKey{route, access.CodeOIDCFailed}] = ruleShift(provisionOn, nil, admitStaff, func(t *testing.T, e *env, shift func()) *http.Request {
		r := create(t, e, offer(t, e), "alice_2@home")
		shift()
		return r
	})
	out[scenarioKey{route, access.CodeSecondFactorRequired}] = ruleShift(func(r *account.Rules) { provisionOn(r); mfaClaim(r) }, nil, secondFactorOn, func(t *testing.T, e *env, shift func()) *http.Request {
		r := create(t, e, offer(t, e), "alice_2@home")
		shift()
		return r
	})
}

func addAdminLinkScenarios(out map[scenarioKey]scenario) {
	const route = "authOIDCLinkByAdmin"
	// link is alice's admin link with her temporary password under SSOOnly,
	// with the IdP on unless off.
	link := func(t *testing.T, e *env, off bool) *http.Request {
		secret := e.issueForAdminLink(t, !off)
		return e.adminLink(t, "alice@home", secret.Reveal(), !off)
	}
	out[scenarioKey{route, access.CodeRateLimited}] = scenario{opts: limited, arrange: func(t *testing.T, e *env) *http.Request {
		r := link(t, e, false)
		e.spendRequest(t)
		return r
	}}
	out[scenarioKey{route, access.CodeBusy}] = scenario{arrange: func(t *testing.T, e *env) *http.Request {
		r := link(t, e, false)
		e.holdBudget(t)
		return r
	}}
	out[scenarioKey{route, access.CodeAccountsUnavailable}] = scenario{arrange: func(t *testing.T, e *env) *http.Request {
		r := link(t, e, false)
		e.shutdown(t)
		return r
	}}
	out[scenarioKey{route, access.CodeInvalidCredentials}] = scenario{arrange: func(t *testing.T, e *env) *http.Request {
		e.issueForAdminLink(t, true)
		return e.adminLink(t, "alice@home", "AAAA-AAAA-AAAA-AAAA", true)
	}}
	out[scenarioKey{route, access.CodeAlreadyLinked}] = scenario{arrange: func(t *testing.T, e *env) *http.Request {
		r := link(t, e, false)
		e.linkUser(t, "alice@home", otherIdentity)
		return r
	}}
	out[scenarioKey{route, access.CodeIdentityTaken}] = scenario{arrange: func(t *testing.T, e *env) *http.Request {
		r := link(t, e, false)
		e.createUser(t, "bob@home", userRights)
		e.linkUser(t, "bob@home", idpIdentity(testIssuer))
		return r
	}}
	out[scenarioKey{route, access.CodeOIDCUnavailable}] = scenario{arrange: func(t *testing.T, e *env) *http.Request {
		return link(t, e, true)
	}}
	out[scenarioKey{route, access.CodeForbidden}] = ruleShift(nil, admitStaff, admitContractors, func(t *testing.T, e *env, shift func()) *http.Request {
		e.useIdP(t, staffIdP, nil)
		secret := e.issueForAdminLink(t, false)
		r := e.adminLink(t, "alice@home", secret.Reveal(), true)
		shift()
		return r
	})
	out[scenarioKey{route, access.CodeOIDCFailed}] = ruleShift(nil, nil, admitStaff, func(t *testing.T, e *env, shift func()) *http.Request {
		r := link(t, e, false)
		shift()
		return r
	})
	out[scenarioKey{route, access.CodeNotFound}] = scenario{arrange: func(t *testing.T, e *env) *http.Request {
		secret := e.issueForAdminLink(t, true)
		return e.adminLink(t, "alice@home", secret.Reveal(), false)
	}}
	out[scenarioKey{route, access.CodeSecondFactorRequired}] = ruleShift(mfaClaim, nil, secondFactorOn, func(t *testing.T, e *env, shift func()) *http.Request {
		r := link(t, e, false)
		shift()
		return r
	})
}

func addCallbackScenarios(out map[scenarioKey]scenario) {
	const route = "authOIDCCallback"
	recent := &skewed{}
	out[scenarioKey{route, access.CodeSessionExpired}] = scenario{arrange: func(t *testing.T, e *env) *http.Request {
		return e.linkCallback(t, func(alice *access.User) {
			if _, err := e.mem.DeleteUserSessions(t.Context(), alice.ID, ""); err != nil {
				t.Fatalf("DeleteUserSessions: %v", err)
			}
		})
	}}
	out[scenarioKey{route, access.CodePersonRequired}] = scenario{arrange: func(t *testing.T, e *env) *http.Request {
		idp := e.useIdP(t, accesstest.IdPOptions{}, nil)
		b := e.signedInBrowser(t, "alice@home")
		cb := authorize(t, idp, e.startSession(t, b, "authOIDCStartLink", "/settings"))
		e.createUser(t, "bob@home", userRights)
		b.jar.SetCookies(b.app, []*http.Cookie{e.sessionCookie(t, "bob@home")})
		return b.with(cb)
	}}
	out[scenarioKey{route, access.CodeInvalidCredentials}] = scenario{arrange: func(t *testing.T, e *env) *http.Request {
		idp := e.useIdP(t, accesstest.IdPOptions{}, nil)
		e.createUser(t, "alice@home", userRights)
		e.linkUser(t, "alice@home", idpIdentity(testIssuer))
		u := e.user(t, "alice@home")
		u.Enabled = false
		if err := e.mem.UpdateUser(t.Context(), u); err != nil {
			t.Fatalf("UpdateUser: %v", err)
		}
		b := newBrowser(t)
		return b.with(authorize(t, idp, e.startSignIn(t, b, "")))
	}}
	out[scenarioKey{route, access.CodeRecentAuthRequired}] = scenario{opts: recent.opts(), arrange: func(t *testing.T, e *env) *http.Request {
		return e.linkCallback(t, func(*access.User) { recent.by.Store(int64(11 * time.Minute)) })
	}}
	out[scenarioKey{route, access.CodeRateLimited}] = scenario{opts: limited, arrange: func(t *testing.T, e *env) *http.Request {
		e.useIdP(t, accesstest.IdPOptions{}, nil)
		e.spendRequest(t)
		return e.bareCallback(t)
	}}
	out[scenarioKey{route, access.CodeAccountsUnavailable}] = scenario{arrange: func(t *testing.T, e *env) *http.Request {
		e.useIdP(t, accesstest.IdPOptions{}, nil)
		e.shutdown(t)
		return e.bareCallback(t)
	}}
	out[scenarioKey{route, access.CodeIdentityTaken}] = scenario{arrange: func(t *testing.T, e *env) *http.Request {
		e.createUser(t, "bob@home", userRights)
		e.linkUser(t, "bob@home", idpIdentity(testIssuer))
		return e.linkCallback(t, nil)
	}}
	out[scenarioKey{route, access.CodeAlreadyLinked}] = scenario{arrange: func(t *testing.T, e *env) *http.Request {
		return e.linkCallback(t, func(*access.User) { e.linkUser(t, "alice@home", otherIdentity) })
	}}
	out[scenarioKey{route, access.CodeOIDCUnavailable}] = scenario{arrange: func(t *testing.T, e *env) *http.Request {
		return e.bareCallback(t)
	}}
	out[scenarioKey{route, access.CodeForbidden}] = scenario{opts: staffOnly, arrange: func(t *testing.T, e *env) *http.Request {
		idp := e.useIdP(t, accesstest.IdPOptions{}, nil)
		b := newBrowser(t)
		return b.with(authorize(t, idp, e.startSignIn(t, b, "")))
	}}
	out[scenarioKey{route, access.CodeSecondFactorRequired}] = scenario{opts: envOptions{rules: requireMFA}, arrange: func(t *testing.T, e *env) *http.Request {
		idp := e.useIdP(t, accesstest.IdPOptions{}, nil)
		b := newBrowser(t)
		return b.with(authorize(t, idp, e.startSignIn(t, b, "")))
	}}
	out[scenarioKey{route, access.CodeOIDCFailed}] = scenario{arrange: func(t *testing.T, e *env) *http.Request {
		idp := e.useIdP(t, accesstest.IdPOptions{}, nil)
		b := newBrowser(t)
		cb := authorize(t, idp, e.startSignIn(t, b, ""))
		q := cb.URL.Query()
		q.Set("state", "another-flow")
		return b.with(get(e.route(t, route), q.Encode()))
	}}
	out[scenarioKey{route, access.CodeOIDCStateLost}] = scenario{arrange: func(t *testing.T, e *env) *http.Request {
		e.useIdP(t, accesstest.IdPOptions{}, nil)
		return e.bareCallback(t)
	}}
	out[scenarioKey{route, access.CodeNotFound}] = scenario{arrange: func(t *testing.T, e *env) *http.Request {
		e.useIdP(t, accesstest.IdPOptions{}, nil)
		b := newBrowser(t, e.notLinkedCookie(t))
		rt := e.route(t, "authOIDCStartConfirm")
		var started OIDCStartResponse
		if w := b.send(rt, request(rt, attemptBody(t, b.attempt(t, e)))); w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &started) != nil {
			t.Fatalf("confirm start = %d %s, want 200", w.Code, w.Body.String())
		}
		cb := authorize(t, e.idp, started.URL)
		for _, c := range b.jar.Cookies(b.app) {
			if c.Name == e.flowCookieName() {
				cb.AddCookie(c)
			}
		}
		return cb
	}}
	out[scenarioKey{route, access.CodeTokenInvalid}] = scenario{arrange: func(t *testing.T, e *env) *http.Request {
		idp := e.useIdP(t, accesstest.IdPOptions{}, nil)
		token := e.invite(t)
		b := newBrowser(t)
		cb := authorize(t, idp, e.startInvite(t, b, token))
		e.revoke(t, storedHash(token))
		return b.with(cb)
	}}
}

// storedHash is the hash an invite's plaintext is stored under.
func storedHash(token access.Secret) string { return access.HexSHA256(token.Reveal()) }

// revoke deletes the invite stored under hash.
func (e *env) revoke(t *testing.T, hash string) {
	t.Helper()
	if _, found, err := e.mem.ConsumeOneTimeToken(t.Context(), access.NewHash(hash), time.Now()); err != nil || !found {
		t.Fatalf("ConsumeOneTimeToken = %t, %v", found, err)
	}
}

// startInvite serves the SSO invite start for token and returns its
// authorization URL.
func (e *env) startInvite(t testing.TB, b *browser, token access.Secret) string {
	t.Helper()
	rt := e.route(t, "authInviteAcceptOIDC")
	w := b.send(rt, request(rt, jsonBody(t, TokenRequest{Token: token.Reveal()})))
	if w.Code != http.StatusOK {
		t.Fatalf("invite start = %d %s, want 200", w.Code, w.Body.String())
	}
	var out OIDCStartResponse
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode the invite start: %v", err)
	}
	return out.URL
}

func addInviteScenarios(out map[scenarioKey]scenario) {
	const route = "authInviteAcceptOIDC"
	start := func(t *testing.T, e *env, token string) *http.Request {
		return request(e.route(t, route), jsonBody(t, TokenRequest{Token: token}))
	}
	out[scenarioKey{route, access.CodeRateLimited}] = scenario{opts: limited, arrange: func(t *testing.T, e *env) *http.Request {
		e.useIdP(t, accesstest.IdPOptions{}, nil)
		r := start(t, e, e.invite(t).Reveal())
		e.spendRequest(t)
		return r
	}}
	out[scenarioKey{route, access.CodeAccountsUnavailable}] = scenario{arrange: func(t *testing.T, e *env) *http.Request {
		e.useIdP(t, accesstest.IdPOptions{}, nil)
		r := start(t, e, e.invite(t).Reveal())
		e.shutdown(t)
		return r
	}}
	out[scenarioKey{route, access.CodeOIDCUnavailable}] = scenario{arrange: func(t *testing.T, e *env) *http.Request {
		return start(t, e, e.invite(t).Reveal())
	}}
	out[scenarioKey{route, access.CodeTokenInvalid}] = scenario{arrange: func(t *testing.T, e *env) *http.Request {
		e.useIdP(t, accesstest.IdPOptions{}, nil)
		return start(t, e, "not-an-invite")
	}}
	out[scenarioKey{route, access.CodeForbidden}] = scenario{opts: envOptions{edit: refuse(account.OpCreateUser)}, arrange: func(t *testing.T, e *env) *http.Request {
		e.useIdP(t, accesstest.IdPOptions{}, nil)
		return start(t, e, e.invite(t).Reveal())
	}}
}

func addStartScenarios(out map[scenarioKey]scenario) {
	const signIn = "authOIDCStartSignIn"
	signInPost := func(t *testing.T, e *env) *http.Request { return signInStart(t, e.route(t, signIn), "") }
	out[scenarioKey{signIn, access.CodeRateLimited}] = scenario{opts: limited, arrange: func(t *testing.T, e *env) *http.Request {
		e.useIdP(t, accesstest.IdPOptions{}, nil)
		e.spendRequest(t)
		return signInPost(t, e)
	}}
	out[scenarioKey{signIn, access.CodeAccountsUnavailable}] = scenario{arrange: func(t *testing.T, e *env) *http.Request {
		e.useIdP(t, accesstest.IdPOptions{}, nil)
		e.shutdown(t)
		return signInPost(t, e)
	}}
	out[scenarioKey{signIn, access.CodeOIDCUnavailable}] = scenario{arrange: signInPost}
	out[scenarioKey{signIn, access.CodeInvalidBody}] = scenario{arrange: func(t *testing.T, e *env) *http.Request {
		e.useIdP(t, accesstest.IdPOptions{}, nil)
		return signInStart(t, e.route(t, signIn), "/"+strings.Repeat("a", 512))
	}}
	const stepUp = "authOIDCStartStepUp"
	for _, route := range []string{"authOIDCStartLink", stepUp} {
		start := func(t *testing.T, e *env, body string) *http.Request {
			b := e.signedInBrowser(t, "alice@home")
			if route == stepUp {
				e.linkUser(t, "alice@home", idpIdentity(testIssuer))
			}
			return b.with(request(e.route(t, route), body))
		}
		out[scenarioKey{route, access.CodeInvalidBody}] = scenario{arrange: func(t *testing.T, e *env) *http.Request {
			e.useIdP(t, accesstest.IdPOptions{}, nil)
			return start(t, e, jsonBody(t, RedirectRequest{Redirect: "/" + strings.Repeat("a", 512)}))
		}}
		out[scenarioKey{route, access.CodeOIDCUnavailable}] = scenario{arrange: func(t *testing.T, e *env) *http.Request {
			return start(t, e, jsonBody(t, RedirectRequest{}))
		}}
		out[scenarioKey{route, access.CodeAccountsUnavailable}] = scenario{arrange: func(t *testing.T, e *env) *http.Request {
			e.useIdP(t, accesstest.IdPOptions{}, nil)
			r := start(t, e, jsonBody(t, RedirectRequest{}))
			e.shutdown(t)
			return r
		}}
		if route == stepUp {
			out[scenarioKey{route, access.CodeSessionExpired}] = scenario{opts: vanishes, arrange: func(t *testing.T, e *env) *http.Request {
				e.useIdP(t, accesstest.IdPOptions{}, nil)
				return start(t, e, jsonBody(t, RedirectRequest{}))
			}}
		}
	}
	out[scenarioKey{stepUp, access.CodeNotFound}] = scenario{arrange: func(t *testing.T, e *env) *http.Request {
		e.useIdP(t, accesstest.IdPOptions{}, nil)
		b := e.signedInBrowser(t, "alice@home")
		return b.with(request(e.route(t, stepUp), jsonBody(t, RedirectRequest{})))
	}}
	const confirm = "authOIDCStartConfirm"
	// confirmPost is the confirm start's post, holding the pending cookie
	// of a sign-in at e's IdP when withPending.
	confirmPost := func(t *testing.T, e *env, withPending bool) *http.Request {
		var cookies []*http.Cookie
		if withPending {
			cookies = append(cookies, e.notLinkedCookie(t))
		}
		return request(e.route(t, confirm), attemptBody(t, e.attemptOf(t, cookies...)), cookies...)
	}
	out[scenarioKey{confirm, access.CodeRateLimited}] = scenario{opts: limited, arrange: func(t *testing.T, e *env) *http.Request {
		e.useIdP(t, accesstest.IdPOptions{}, nil)
		r := confirmPost(t, e, true)
		e.spendRequest(t)
		return r
	}}
	out[scenarioKey{confirm, access.CodeAccountsUnavailable}] = scenario{arrange: func(t *testing.T, e *env) *http.Request {
		e.useIdP(t, accesstest.IdPOptions{}, nil)
		r := confirmPost(t, e, true)
		e.shutdown(t)
		return r
	}}
	out[scenarioKey{confirm, access.CodeOIDCUnavailable}] = scenario{arrange: func(t *testing.T, e *env) *http.Request {
		return confirmPost(t, e, false)
	}}
	out[scenarioKey{confirm, access.CodeNotFound}] = scenario{arrange: func(t *testing.T, e *env) *http.Request {
		e.useIdP(t, accesstest.IdPOptions{}, nil)
		return confirmPost(t, e, false)
	}}
	const recovery = "authOIDCStartRecover"
	recoveryPost := func(t *testing.T, e *env) *http.Request { return request(e.route(t, recovery), "") }
	out[scenarioKey{recovery, access.CodeRateLimited}] = scenario{opts: limited, arrange: func(t *testing.T, e *env) *http.Request {
		e.useIdP(t, accesstest.IdPOptions{}, nil)
		e.spendRequest(t)
		return recoveryPost(t, e)
	}}
	out[scenarioKey{recovery, access.CodeAccountsUnavailable}] = scenario{arrange: func(t *testing.T, e *env) *http.Request {
		e.useIdP(t, accesstest.IdPOptions{}, nil)
		e.shutdown(t)
		return recoveryPost(t, e)
	}}
	out[scenarioKey{recovery, access.CodeOIDCUnavailable}] = scenario{arrange: recoveryPost}
	const pending = "authOIDCPending"
	pendingGet := func(t *testing.T, e *env) *http.Request { return get(e.route(t, pending), "") }
	out[scenarioKey{pending, access.CodeRateLimited}] = scenario{opts: limited, arrange: func(t *testing.T, e *env) *http.Request {
		e.useIdP(t, accesstest.IdPOptions{}, nil)
		e.spendRequest(t)
		return pendingGet(t, e)
	}}
	out[scenarioKey{pending, access.CodeAccountsUnavailable}] = scenario{arrange: func(t *testing.T, e *env) *http.Request {
		e.useIdP(t, accesstest.IdPOptions{}, nil)
		e.shutdown(t)
		return pendingGet(t, e)
	}}
	out[scenarioKey{pending, access.CodeOIDCUnavailable}] = scenario{arrange: pendingGet}
	out[scenarioKey{pending, access.CodeNotFound}] = scenario{arrange: func(t *testing.T, e *env) *http.Request {
		e.useIdP(t, accesstest.IdPOptions{}, nil)
		return pendingGet(t, e)
	}}
}

func addLinkScenarios(out map[scenarioKey]scenario) {
	const linkRoute, unlinkRoute = "authOIDCLinkPending", "authOIDCUnlink"
	// link is alice's link of the pending identity of a sign-in at the IdP,
	// confirmed for a link from her session, sent without the pending
	// cookie unless withPending.
	link := func(t *testing.T, e *env, withPending bool) *http.Request {
		b := e.signedInBrowser(t, "alice@home")
		if withPending {
			e.linkConfirmedIn(t, b)
		}
		return b.with(request(e.route(t, linkRoute), attemptBody(t, b.attempt(t, e))))
	}
	withIdP := func(t *testing.T, e *env) { e.useIdP(t, accesstest.IdPOptions{}, nil) }
	out[scenarioKey{linkRoute, access.CodeSessionExpired}] = scenario{opts: vanishes, arrange: func(t *testing.T, e *env) *http.Request {
		withIdP(t, e)
		return link(t, e, true)
	}}
	out[scenarioKey{linkRoute, access.CodeAccountsUnavailable}] = scenario{arrange: func(t *testing.T, e *env) *http.Request {
		withIdP(t, e)
		r := link(t, e, true)
		e.shutdown(t)
		return r
	}}
	out[scenarioKey{linkRoute, access.CodeIdentityTaken}] = scenario{arrange: func(t *testing.T, e *env) *http.Request {
		withIdP(t, e)
		e.createUser(t, "bob@home", userRights)
		r := link(t, e, true)
		e.linkUser(t, "bob@home", idpIdentity(testIssuer))
		return r
	}}
	out[scenarioKey{linkRoute, access.CodeAlreadyLinked}] = scenario{arrange: func(t *testing.T, e *env) *http.Request {
		withIdP(t, e)
		r := link(t, e, true)
		e.linkUser(t, "alice@home", otherIdentity)
		return r
	}}
	out[scenarioKey{linkRoute, access.CodeOIDCUnavailable}] = scenario{arrange: func(t *testing.T, e *env) *http.Request {
		return link(t, e, false)
	}}
	out[scenarioKey{linkRoute, access.CodeNotFound}] = scenario{arrange: func(t *testing.T, e *env) *http.Request {
		withIdP(t, e)
		return link(t, e, false)
	}}
	out[scenarioKey{linkRoute, access.CodeForbidden}] = ruleShift(nil, admitStaff, admitContractors, func(t *testing.T, e *env, shift func()) *http.Request {
		e.useIdP(t, staffIdP, nil)
		r := link(t, e, true)
		shift()
		return r
	})
	out[scenarioKey{linkRoute, access.CodeOIDCFailed}] = ruleShift(nil, nil, admitStaff, func(t *testing.T, e *env, shift func()) *http.Request {
		withIdP(t, e)
		r := link(t, e, true)
		shift()
		return r
	})
	out[scenarioKey{linkRoute, access.CodeSecondFactorRequired}] = ruleShift(mfaClaim, nil, secondFactorOn, func(t *testing.T, e *env, shift func()) *http.Request {
		withIdP(t, e)
		r := link(t, e, true)
		e.provedTwoFactors(t, "alice@home")
		shift()
		return r
	})
	// unlink is alice's unlink of her identity.
	unlink := func(t *testing.T, e *env, linked bool) *http.Request {
		b := e.signedInBrowser(t, "alice@home")
		if linked {
			e.linkUser(t, "alice@home", idpIdentity(testIssuer))
		}
		return b.with(request(e.route(t, unlinkRoute), ""))
	}
	out[scenarioKey{unlinkRoute, access.CodeSessionExpired}] = scenario{opts: vanishes, arrange: func(t *testing.T, e *env) *http.Request {
		return unlink(t, e, true)
	}}
	out[scenarioKey{unlinkRoute, access.CodeAccountsUnavailable}] = scenario{arrange: func(t *testing.T, e *env) *http.Request {
		r := unlink(t, e, true)
		e.shutdown(t)
		return r
	}}
	out[scenarioKey{unlinkRoute, access.CodeLastMethod}] = scenario{opts: passwordUnusable, arrange: func(t *testing.T, e *env) *http.Request {
		return unlink(t, e, true)
	}}
	out[scenarioKey{unlinkRoute, access.CodeNotFound}] = scenario{arrange: func(t *testing.T, e *env) *http.Request {
		return unlink(t, e, false)
	}}
}

// TestOIDCRoutesUnwired: with Config.OIDC zero, every route that answers
// auth_oidc_unavailable for a provider that is off now still mounts and
// answers it, through account.
func TestOIDCRoutesUnwired(t *testing.T) {
	t.Parallel()
	routes := 0
	for k, sc := range operationScenarios() {
		if k.code != access.CodeOIDCUnavailable {
			continue
		}
		routes++
		edit := sc.opts.edit
		sc.opts.edit = func(c *account.Config) {
			if edit != nil {
				edit(c)
			}
			c.OIDC = account.OIDCMethod{}
		}
		t.Run(k.route, func(t *testing.T) {
			t.Parallel()
			runScenario(t, k.route, k.code, sc)
		})
	}
	if routes == 0 {
		t.Error("no route scenario answers auth_oidc_unavailable")
	}
}
