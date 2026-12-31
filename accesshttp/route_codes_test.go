package accesshttp

import (
	"context"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/ratelimit"
	"github.com/cplieger/go/core/errcode"
	"github.com/cplieger/go/core/masked"
)

// scenarioKey names one operation code of one route.
type scenarioKey struct {
	route string
	code  errcode.Code
}

// scenario drives its route to its code over the real Service: arrange
// shapes the env and returns the request that must answer it.
type scenario struct {
	arrange func(t *testing.T, e *env) *http.Request
	opts    envOptions
}

// operationScenarios is the operation part of the per-route code table:
// for every route, one scenario per code its account operation answers.
func operationScenarios() map[scenarioKey]scenario {
	out := map[scenarioKey]scenario{}
	maps.Copy(out, publicScenarios())
	maps.Copy(out, oidcScenarios())
	maps.Copy(out, selfScenarios())
	maps.Copy(out, adminScenarios())
	maps.Copy(out, ssoScenarios())
	maps.Copy(out, totpScenarios())
	maps.Copy(out, enrolScenarios())
	maps.Copy(out, setCredentialScenarios())
	maps.Copy(out, registerScenarios())
	maps.Copy(out, plainScenarios())
	return out
}

// plainScenarios reach auth_https_required on every route but authState:
// the census request over plain HTTP with a session of root's.
func plainScenarios() map[scenarioKey]scenario {
	out := map[scenarioKey]scenario{}
	for i := range specs {
		if specs[i].plainOK || specs[i].class == ClassKey { // the guard of a route for keys answers it
			continue
		}
		route := specs[i].name
		out[scenarioKey{route, access.CodeHTTPSRequired}] = scenario{arrange: func(t *testing.T, e *env) *http.Request {
			e.createUser(t, "root@home", adminRights)
			e.createUser(t, "alice@home", userRights)
			rt := e.route(t, route)
			path := strings.ReplaceAll(rt.Path, "{id}", censusPathValue(t, rt))
			return requestAt(plainOrigin, path, rt, censusBody(t, rt), e.signedInNow(t, "root@home"))
		}}
	}
	return out
}

// with merges envs: edits, authn edits, rules, limits and handler edits
// run in order, the last wrap, writer, store and mem win, and any passkeys,
// totp or owner sets it.
func with(opts ...envOptions) envOptions {
	var out envOptions
	for _, o := range opts {
		edit, authn, rules, limits := out.edit, out.authn, out.rules, out.limits
		if o.authn != nil {
			out.authn = func(e *env, c *access.Config) {
				if authn != nil {
					authn(e, c)
				}
				o.authn(e, c)
			}
		}
		if o.edit != nil {
			out.edit = func(c *account.Config) {
				if edit != nil {
					edit(c)
				}
				o.edit(c)
			}
		}
		if o.rules != nil {
			out.rules = func(r *account.Rules) {
				if rules != nil {
					rules(r)
				}
				o.rules(r)
			}
		}
		if o.limits != nil {
			out.limits = func(c *ratelimit.Config) {
				if limits != nil {
					limits(c)
				}
				o.limits(c)
			}
		}
		if o.handler != nil {
			handler := out.handler
			out.handler = func(c *Config) {
				if handler != nil {
					handler(c)
				}
				o.handler(c)
			}
		}
		if o.wrap != nil {
			out.wrap = o.wrap
		}
		if o.writer != nil {
			out.writer = o.writer
		}
		if o.store != nil {
			out.store = o.store
		}
		if o.mem != nil {
			out.mem = o.mem
		}
		out.passkeys = out.passkeys || o.passkeys
		out.totp = out.totp || o.totp
		out.owner = out.owner || o.owner
	}
	return out
}

var (
	passkeys      = envOptions{passkeys: true}
	totpOn        = envOptions{totp: true}
	limited       = envOptions{limits: ipLimit}
	puzzle        = envOptions{edit: func(c *account.Config) { c.Puzzle = true }}
	standingClock = envOptions{edit: func(c *account.Config) { c.Now = func() time.Time { return time.Unix(1e9, 0) } }}
	tokenRequired = envOptions{rules: func(r *account.Rules) { r.SetupTokenRequired = nil }}
	vanishes      = envOptions{wrap: vanish}
)

// laterToken is a setup rule that asks a token once asked is set, so a
// scenario begins a setup token-free and asks a token of its finish.
func laterToken(asked *atomic.Bool) envOptions {
	return envOptions{rules: func(r *account.Rules) {
		r.SetupTokenRequired = func(context.Context, account.Client) bool { return asked.Load() }
	}}
}

// post is a same-origin request for name with body.
func (e *env) post(t *testing.T, name, body string, cookies ...*http.Cookie) *http.Request {
	t.Helper()
	return request(e.route(t, name), body, cookies...)
}

// fromOrigin is r sent from origin.
func fromOrigin(r *http.Request, origin string) *http.Request {
	r.Header.Set("Origin", origin)
	return r
}

// atPage is r sent from a page at origin to that page's own host, so its
// page origin, account.Client.Origin, is origin.
func atPage(r *http.Request, origin string) *http.Request {
	u, err := url.Parse(origin)
	if err != nil {
		panic(err)
	}
	r.Host = u.Host
	return fromOrigin(r, origin)
}

const evilOrigin = "https://evil.example.com"

func setupPasswordBody(t *testing.T, token string) string {
	t.Helper()
	return jsonBody(t, SetupPasswordRequest{Token: token, Username: "owner@home", Password: testPassword})
}

func (e *env) setupToken(t *testing.T) string {
	t.Helper()
	tok, err := e.svc.IssueSetupToken(t.Context(), account.OutOfBand("test"), 0)
	if err != nil {
		t.Fatalf("IssueSetupToken: %v", err)
	}
	return tok.Reveal()
}

// loginFinish enrols alice's device and returns a passkey sign-in's finish
// request, after between runs.
func (e *env) loginFinish(t *testing.T, between func(dev *accesstest.PasskeyDevice)) *http.Request {
	t.Helper()
	e.createUser(t, "alice@home", userRights)
	dev := e.enrol(t, "alice@home")
	id, options := e.begin(t, "authLoginPasskeyBegin", "", "")
	body := dev.Assert(options)
	if between != nil {
		between(dev)
	}
	return finish(e.route(t, "authLoginPasskeyFinish"), id, body)
}

func publicScenarios() map[scenarioKey]scenario {
	shut := func(name, body string) scenario {
		return scenario{arrange: func(t *testing.T, e *env) *http.Request {
			r := e.post(t, name, body)
			e.shutdown(t)
			return r
		}}
	}
	return map[scenarioKey]scenario{
		{"authState", access.CodeAccountsUnavailable}:                     shut("authState", ""),
		{"authWellKnownPasskeyEndpoints", access.CodeAccountsUnavailable}: shut("authWellKnownPasskeyEndpoints", ""),
		{"authWellKnownChangePassword", access.CodeNotFound}: {arrange: func(t *testing.T, e *env) *http.Request {
			return e.post(t, "authWellKnownChangePassword", "")
		}},
		{"authWellKnownPasskeyEndpoints", access.CodeNotFound}: {arrange: func(t *testing.T, e *env) *http.Request {
			return e.post(t, "authWellKnownPasskeyEndpoints", "")
		}},
		{"authLogout", access.CodeAccountsUnavailable}: {arrange: func(t *testing.T, e *env) *http.Request {
			e.createUser(t, "alice@home", userRights)
			r := e.post(t, "authLogout", "", e.sessionCookie(t, "alice@home"))
			e.shutdown(t)
			return r
		}},

		{"authSetupPassword", access.CodeForbidden}: {opts: envOptions{edit: refuse(account.OpCreateUser)}, arrange: func(t *testing.T, e *env) *http.Request {
			return e.post(t, "authSetupPassword", setupPasswordBody(t, ""))
		}},
		{"authSetupPassword", access.CodeRateLimited}: {opts: limited, arrange: func(t *testing.T, e *env) *http.Request {
			e.spendAttempt(t)
			return e.post(t, "authSetupPassword", setupPasswordBody(t, ""))
		}},
		{"authSetupPassword", access.CodeBusy}: {arrange: func(t *testing.T, e *env) *http.Request {
			e.holdBudget(t)
			return e.post(t, "authSetupPassword", setupPasswordBody(t, ""))
		}},
		{"authSetupPassword", access.CodeAccountsUnavailable}: {arrange: func(t *testing.T, e *env) *http.Request {
			r := e.post(t, "authSetupPassword", setupPasswordBody(t, ""))
			e.shutdown(t)
			return r
		}},
		{"authSetupPassword", access.CodeUsernameInvalid}: {arrange: func(t *testing.T, e *env) *http.Request {
			return e.post(t, "authSetupPassword", jsonBody(t, SetupPasswordRequest{Username: "", Password: testPassword}))
		}},
		{"authSetupPassword", access.CodePasswordRejected}: {arrange: func(t *testing.T, e *env) *http.Request {
			return e.post(t, "authSetupPassword", jsonBody(t, SetupPasswordRequest{Username: "owner@home", Password: "short"}))
		}},
		{"authSetupPassword", access.CodeBreachCheckUnavailable}: {opts: breachDown, arrange: func(t *testing.T, e *env) *http.Request {
			return e.post(t, "authSetupPassword", setupPasswordBody(t, ""))
		}},
		{"authSetupPassword", access.CodeSetupComplete}: {arrange: func(t *testing.T, e *env) *http.Request {
			e.createUser(t, "first@home", adminRights)
			return e.post(t, "authSetupPassword", setupPasswordBody(t, ""))
		}},
		{"authSetupPassword", access.CodeSetupTokenRequired}: {opts: tokenRequired, arrange: func(t *testing.T, e *env) *http.Request {
			return e.post(t, "authSetupPassword", setupPasswordBody(t, ""))
		}},
		{"authSetupPassword", access.CodeTokenInvalid}: {opts: tokenRequired, arrange: func(t *testing.T, e *env) *http.Request {
			return e.post(t, "authSetupPassword", setupPasswordBody(t, "not-a-setup-token"))
		}},

		{"authLoginTask", access.CodeNotFound}: {arrange: func(t *testing.T, e *env) *http.Request {
			return e.post(t, "authLoginTask", "")
		}},
		{"authLoginTask", access.CodeRateLimited}: {opts: puzzle, arrange: func(t *testing.T, e *env) *http.Request {
			r := e.post(t, "authLoginTask", "")
			for range 60 {
				e.requireStatus(t, do(e.route(t, "authLoginTask"), e.post(t, "authLoginTask", "")), http.StatusOK)
			}
			return r
		}},
		{"authLoginTask", access.CodeAccountsUnavailable}: closing(puzzle, func(t *testing.T, e *env) *http.Request {
			return e.post(t, "authLoginTask", "")
		}),
		{"authLoginTask", access.CodeBusy}: {opts: with(puzzle, standingClock), arrange: func(t *testing.T, e *env) *http.Request {
			for i := range 2000 {
				c := account.Client{Secure: true, Peer: netip.AddrFrom4([4]byte{198, 51, byte(i >> 8), byte(i)}), Direct: true}
				if _, err := e.svc.SignInTask(t.Context(), c); err != nil {
					t.Fatalf("task %d of a second = %v", i+1, err)
				}
			}
			return e.post(t, "authLoginTask", "")
		}},
		{"authLoginPassword", access.CodeTaskRequired}: {opts: puzzle, arrange: func(t *testing.T, e *env) *http.Request {
			e.createUser(t, "alice@home", userRights)
			for range 3 {
				res := do(e.route(t, "authLoginPassword"), e.post(t, "authLoginPassword", jsonBody(t, LoginRequest{Username: "alice@home", Password: newPassword})))
				e.requireStatus(t, res, http.StatusUnauthorized)
			}
			return e.post(t, "authLoginPassword", signInBody(t, "alice@home"))
		}},
		{"authLoginPassword", access.CodeInvalidCredentials}: {arrange: func(t *testing.T, e *env) *http.Request {
			e.createUser(t, "alice@home", userRights)
			return e.post(t, "authLoginPassword", jsonBody(t, LoginRequest{Username: "alice@home", Password: "wrong-horse-battery-staple-9"})) // gitleaks:allow (test fixture password)
		}},
		{"authLoginPassword", access.CodeRateLimited}: {opts: limited, arrange: func(t *testing.T, e *env) *http.Request {
			e.createUser(t, "alice@home", userRights)
			e.spendAttempt(t)
			return e.post(t, "authLoginPassword", signInBody(t, "alice@home"))
		}},
		{"authLoginPassword", access.CodeBusy}: {arrange: func(t *testing.T, e *env) *http.Request {
			e.createUser(t, "alice@home", userRights)
			e.holdBudget(t)
			return e.post(t, "authLoginPassword", signInBody(t, "alice@home"))
		}},
		{"authLoginPassword", access.CodeAccountsUnavailable}: {arrange: func(t *testing.T, e *env) *http.Request {
			r := e.post(t, "authLoginPassword", signInBody(t, "alice@home"))
			e.shutdown(t)
			return r
		}},
		{"authLoginPassword", access.CodeUsernameInvalid}: {arrange: func(t *testing.T, e *env) *http.Request {
			return e.post(t, "authLoginPassword", signInBody(t, ""))
		}},
		{"authLoginPassword", access.CodeForbidden}: {opts: with(requireRule, envOptions{rules: refusePasskeys}), arrange: func(t *testing.T, e *env) *http.Request {
			e.createUser(t, "alice@home", userRights)
			return e.post(t, "authLoginPassword", signInBody(t, "alice@home"))
		}},
		{"authLoginPassword", access.CodeSecondFactorRequired}: {opts: requireRule, arrange: func(t *testing.T, e *env) *http.Request {
			e.createUser(t, "alice@home", userRights)
			return e.post(t, "authLoginPassword", signInBody(t, "alice@home"))
		}},

		{"authLoginPasskeyBegin", access.CodeRateLimited}: {opts: with(passkeys, limited), arrange: func(t *testing.T, e *env) *http.Request {
			e.spendRequest(t)
			return e.post(t, "authLoginPasskeyBegin", "")
		}},
		{"authLoginPasskeyBegin", access.CodeAccountsUnavailable}: {opts: passkeys, arrange: func(t *testing.T, e *env) *http.Request {
			r := e.post(t, "authLoginPasskeyBegin", "")
			e.shutdown(t)
			return r
		}},
		{"authLoginPasskeyBegin", access.CodePasskeysUnavailable}: {arrange: func(t *testing.T, e *env) *http.Request {
			return e.post(t, "authLoginPasskeyBegin", "")
		}},
		{"authLoginPasskeyBegin", access.CodeOriginRefused}: {opts: passkeys, arrange: func(t *testing.T, e *env) *http.Request {
			return atPage(e.post(t, "authLoginPasskeyBegin", ""), evilOrigin)
		}},

		{"authLoginPasskeyFinish", access.CodeInvalidCredentials}: {opts: passkeys, arrange: func(t *testing.T, e *env) *http.Request {
			return e.loginFinish(t, func(*accesstest.PasskeyDevice) {
				u := e.user(t, "alice@home")
				u.Enabled = false
				if err := e.mem.UpdateUser(t.Context(), u); err != nil {
					t.Fatalf("UpdateUser: %v", err)
				}
			})
		}},
		{"authLoginPasskeyFinish", access.CodeRateLimited}: {opts: with(passkeys, limited), arrange: func(t *testing.T, e *env) *http.Request {
			return e.loginFinish(t, nil) // its begin spends the one request ipLimit allows
		}},
		{"authLoginPasskeyFinish", access.CodeAccountsUnavailable}: {opts: passkeys, arrange: func(t *testing.T, e *env) *http.Request {
			return e.loginFinish(t, func(*accesstest.PasskeyDevice) { e.shutdown(t) })
		}},
		{"authLoginPasskeyFinish", access.CodePasskeysUnavailable}: {opts: passkeys, arrange: func(t *testing.T, e *env) *http.Request {
			return e.loginFinish(t, func(*accesstest.PasskeyDevice) { e.rp.Store(nil) })
		}},
		{"authLoginPasskeyFinish", access.CodeCeremonyInvalid}: {opts: passkeys, arrange: func(t *testing.T, e *env) *http.Request {
			r := e.loginFinish(t, nil)
			r.Header.Set(CeremonyHeader, "not-a-ceremony")
			return r
		}},
		{"authLoginPasskeyFinish", access.CodeUnknownCredential}: {opts: passkeys, arrange: func(t *testing.T, e *env) *http.Request {
			return e.loginFinish(t, func(*accesstest.PasskeyDevice) {
				u := e.user(t, "alice@home")
				creds, err := e.mem.PasskeysByUserID(t.Context(), u.ID)
				if err != nil || len(creds) != 1 {
					t.Fatalf("PasskeysByUserID = %d, %v", len(creds), err)
				}
				if err := e.mem.DeletePasskey(t.Context(), access.PasskeyRef{ID: creds[0].ID, UserID: u.ID}); err != nil {
					t.Fatalf("DeletePasskey: %v", err)
				}
			})
		}},
		{"authLoginPasskeyFinish", access.CodeAssertionFailed}: {opts: passkeys, arrange: func(t *testing.T, e *env) *http.Request {
			r := e.loginFinish(t, nil)
			return finish(e.route(t, "authLoginPasskeyFinish"), r.Header.Get(CeremonyHeader), []byte(`{}`))
		}},

		{"authInviteAcceptPassword", access.CodeForbidden}: {opts: envOptions{edit: refuse(account.OpCreateUser)}, arrange: func(t *testing.T, e *env) *http.Request {
			return e.post(t, "authInviteAcceptPassword", inviteBody(t, e.invite(t), testPassword))
		}},
		{"authInviteAcceptPassword", access.CodePasswordOwnerOnly}: {opts: ownerPasswords, arrange: func(t *testing.T, e *env) *http.Request {
			return e.post(t, "authInviteAcceptPassword", inviteBody(t, e.invite(t), testPassword))
		}},
		{"authInviteAcceptPassword", access.CodeSSOOnly}: {arrange: func(t *testing.T, e *env) *http.Request {
			body := inviteBody(t, e.invite(t), testPassword)
			if err := e.mem.SetSSOMode(t.Context(), account.SSOOnly); err != nil {
				t.Fatalf("SetSSOMode: %v", err)
			}
			return e.post(t, "authInviteAcceptPassword", body)
		}},
		{"authInviteAcceptPassword", access.CodeRateLimited}: {opts: limited, arrange: func(t *testing.T, e *env) *http.Request {
			body := inviteBody(t, e.invite(t), testPassword)
			e.spendAttempt(t)
			return e.post(t, "authInviteAcceptPassword", body)
		}},
		{"authInviteAcceptPassword", access.CodeBusy}: {arrange: func(t *testing.T, e *env) *http.Request {
			body := inviteBody(t, e.invite(t), testPassword)
			e.holdBudget(t)
			return e.post(t, "authInviteAcceptPassword", body)
		}},
		{"authInviteAcceptPassword", access.CodeAccountsUnavailable}: {arrange: func(t *testing.T, e *env) *http.Request {
			r := e.post(t, "authInviteAcceptPassword", inviteBody(t, e.invite(t), testPassword))
			e.shutdown(t)
			return r
		}},
		{"authInviteAcceptPassword", access.CodePasswordRejected}: {arrange: func(t *testing.T, e *env) *http.Request {
			return e.post(t, "authInviteAcceptPassword", inviteBody(t, e.invite(t), "short"))
		}},
		{"authInviteAcceptPassword", access.CodeBreachCheckUnavailable}: {opts: breachDown, arrange: func(t *testing.T, e *env) *http.Request {
			return e.post(t, "authInviteAcceptPassword", inviteBody(t, e.invite(t), testPassword))
		}},
		{"authInviteAcceptPassword", access.CodeTokenInvalid}: {arrange: func(t *testing.T, e *env) *http.Request {
			return e.post(t, "authInviteAcceptPassword", inviteBody(t, masked.NewSecret("not-an-invite"), testPassword))
		}},
	}
}

func inviteBody(t *testing.T, token masked.Secret, password string) string {
	t.Helper()
	return jsonBody(t, InviteAcceptRequest{Token: token.Reveal(), Password: password})
}

// redirectedCode is the auth_error a redirect answer carries.
func redirectedCode(t *testing.T, w *httptest.ResponseRecorder) errcode.Code {
	t.Helper()
	loc, err := url.Parse(w.Header().Get("Location"))
	if err != nil {
		t.Fatalf("Location %q: %v", w.Header().Get("Location"), err)
	}
	return errcode.Code(loc.Query().Get(markerError))
}

// TestPasskeyFinishCorruptStoredKey pins that a stored passkey key that no
// longer parses answers 503 accounts_unavailable, the backend fault it is,
// with no contract-break log.
func TestPasskeyFinishCorruptStoredKey(t *testing.T) {
	t.Parallel()
	e := newEnv(t, passkeys)
	r := e.loginFinish(t, func(*accesstest.PasskeyDevice) {
		u := e.user(t, "alice@home")
		creds, err := e.mem.PasskeysByUserID(t.Context(), u.ID)
		if err != nil || len(creds) != 1 {
			t.Fatalf("PasskeysByUserID = %d, %v", len(creds), err)
		}
		c := creds[0]
		if err := e.mem.DeletePasskey(t.Context(), access.PasskeyRef{ID: c.ID, UserID: u.ID}); err != nil {
			t.Fatalf("DeletePasskey: %v", err)
		}
		c.ID, c.PublicKey = 0, []byte{0xa0} // an empty COSE map: no kty
		if err := e.mem.CreatePasskey(t.Context(), &c); err != nil {
			t.Fatalf("CreatePasskey: %v", err)
		}
	})
	if got, breaks := e.answer(t, e.route(t, "authLoginPasskeyFinish"), r); got != access.CodeAccountsUnavailable || breaks != 0 {
		t.Errorf("a corrupt stored key answered %s with %d contract-break logs, want %s and none", got, breaks, access.CodeAccountsUnavailable)
	}
}
