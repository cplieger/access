package accesshttp

import (
	"context"
	"net/http"
	"strconv"
	"sync/atomic"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/ratelimit"
	"github.com/cplieger/go/core/urlform"
)

// newPassword is a password the rules accept that no fixture user holds.
const newPassword = "another-horse-battery-staple-7"

// otherSessionID is a well-formed session ID no session has.
const otherSessionID = "00000000000000000000000000000000"

// aliceSession stores a plain user alice and returns her full password session.
func (e *env) aliceSession(t testing.TB) *http.Cookie {
	t.Helper()
	e.createUser(t, "alice@home", userRights)
	return e.sessionCookie(t, "alice@home")
}

// at is a same-origin request for name with id as its {id}.
func (e *env) at(t testing.TB, name, id, body string, cookies ...*http.Cookie) *http.Request {
	t.Helper()
	return requestFor(e.route(t, name), id, body, cookies...)
}

// testOriginOf is testOrigin as webauthn parses it.
func testOriginOf(t testing.TB) urlform.Origin {
	t.Helper()
	origin, err := urlform.ParseOrigin(testOrigin)
	if err != nil {
		t.Fatalf("ParseOrigin: %v", err)
	}
	return origin
}

// passkeyID is the ID of name's only passkey.
func (e *env) passkeyID(t testing.TB, name string) int64 {
	t.Helper()
	creds, err := e.mem.PasskeysByUserID(t.Context(), e.user(t, name).ID)
	if err != nil || len(creds) != 1 {
		t.Fatalf("PasskeysByUserID(%s) = %d, %v; want one", name, len(creds), err)
	}
	return creds[0].ID
}

// sessionIDOf is the ID of the session cookie names.
func (e *env) sessionIDOf(t testing.TB, cookie *http.Cookie) string {
	t.Helper()
	return e.principal(t, cookie).SessionID
}

// spendAccount fails one new browser's attempt on name's user and one of a second step,
// the whole budget of either under trustLimits.
func (e *env) spendAccount(t testing.TB, name string) {
	t.Helper()
	u, found, err := e.mem.UserByUsername(t.Context(), name)
	if err != nil || !found {
		t.Fatalf("UserByUsername(%q) = %v, %v", name, found, err)
	}
	for _, key := range []ratelimit.Account{ratelimit.UserKey(u.ID), ratelimit.StepKey(u.ID)} {
		res, err := e.limiter.Attempt(ratelimit.Attempt{OmitIP: true, Account: key})
		if err != nil {
			t.Fatalf("Attempt: %v", err)
		}
		res.Fail()
	}
}

// stepUpFinish begins a passkey step-up for cookie's session through the
// Service and returns its finish request with dev's assertion, edited,
// after between runs.
func (e *env) stepUpFinish(t testing.TB, cookie *http.Cookie, dev *accesstest.PasskeyDevice, edit func([]byte) []byte, between func()) *http.Request {
	t.Helper()
	pc, err := e.svc.StepUpPasskeyBegin(t.Context(), account.Client{Secure: true, Host: testRPID, Origin: testOriginOf(t)}, e.principal(t, cookie))
	if err != nil {
		t.Fatalf("StepUpPasskeyBegin: %v", err)
	}
	body := dev.Assert(pc.Options)
	if edit != nil {
		body = edit(body)
	}
	if between != nil {
		between()
	}
	return finish(e.route(t, "authStepUpPasskeyFinish"), pc.ID, body, cookie)
}

// registerFinish begins a passkey enrolment for cookie's session through
// the Service and returns its finish request with dev's registration (a
// fresh device when nil), edited, after between runs.
func (e *env) registerFinish(t testing.TB, cookie *http.Cookie, dev *accesstest.PasskeyDevice, edit func([]byte) []byte, between func()) *http.Request {
	t.Helper()
	pc, err := e.svc.PasskeyRegisterBegin(t.Context(), account.Client{Secure: true, Host: testRPID, Origin: testOriginOf(t)}, e.principal(t, cookie), account.SecondFactorProof{})
	if err != nil {
		t.Fatalf("PasskeyRegisterBegin: %v", err)
	}
	if dev == nil {
		dev = accesstest.NewPasskeyDevice(t)
	}
	body := dev.Register(pc.Options)
	if edit != nil {
		body = edit(body)
	}
	if between != nil {
		between()
	}
	return finish(e.route(t, "authPasskeyRegisterFinish"), pc.ID, body, cookie)
}

// closing is a scenario whose request is built, then the Service closes.
func closing(opts envOptions, build func(t *testing.T, e *env) *http.Request) scenario {
	return scenario{opts: opts, arrange: func(t *testing.T, e *env) *http.Request {
		r := build(t, e)
		e.shutdown(t)
		return r
	}}
}

// keepDormant links name and stores SSOForLinked, which keeps a linked
// non-owner's local methods dormant.
func (e *env) keepDormant(t testing.TB, name string) {
	t.Helper()
	e.linkUser(t, name, idpIdentity(testIssuer))
	if err := e.mem.SetSSOMode(t.Context(), account.SSOForLinked); err != nil {
		t.Fatalf("SetSSOMode: %v", err)
	}
}

// passwordUnusable makes MethodUsable answer false for the password.
var passwordUnusable = envOptions{rules: func(r *account.Rules) {
	r.MethodUsable = func(_ context.Context, _ account.Tx, _ *access.User, m access.Method) bool {
		return m != access.MethodPassword
	}
}}

func selfScenarios() map[scenarioKey]scenario {
	out := map[scenarioKey]scenario{}
	addAccountScenarios(out)
	addPasswordScenarios(out)
	addAddressScenarios(out)
	addPasskeyScenarios(out)
	addSessionScenarios(out)
	addKeyScenarios(out)
	return out
}

func addAccountScenarios(out map[scenarioKey]scenario) {
	profile := func(t *testing.T, name string) string {
		t.Helper()
		return jsonBody(t, ProfileRequest{DisplayName: name})
	}
	out[scenarioKey{"authMe", access.CodeSessionExpired}] = scenario{opts: vanishes, arrange: func(t *testing.T, e *env) *http.Request {
		return e.post(t, "authMe", "", e.aliceSession(t))
	}}
	out[scenarioKey{"authMe", access.CodeAccountsUnavailable}] = closing(envOptions{}, func(t *testing.T, e *env) *http.Request {
		return e.post(t, "authMe", "", e.aliceSession(t))
	})

	out[scenarioKey{"authProfile", access.CodeSessionExpired}] = scenario{opts: vanishes, arrange: func(t *testing.T, e *env) *http.Request {
		return e.post(t, "authProfile", profile(t, "Alice"), e.aliceSession(t))
	}}
	out[scenarioKey{"authProfile", access.CodeAccountsUnavailable}] = closing(envOptions{}, func(t *testing.T, e *env) *http.Request {
		return e.post(t, "authProfile", profile(t, "Alice"), e.aliceSession(t))
	})
	out[scenarioKey{"authProfile", access.CodeInvalidBody}] = scenario{arrange: func(t *testing.T, e *env) *http.Request {
		return e.post(t, "authProfile", profile(t, "two\nlines"), e.aliceSession(t))
	}}

	const stepUp = "authStepUpPassword"
	stepUpBody := func(t *testing.T, password string) string {
		t.Helper()
		return jsonBody(t, PasswordRequest{Password: password})
	}
	out[scenarioKey{stepUp, access.CodeInvalidCredentials}] = scenario{arrange: func(t *testing.T, e *env) *http.Request {
		return e.post(t, stepUp, stepUpBody(t, "not-"+testPassword), e.aliceSession(t))
	}}
	out[scenarioKey{stepUp, access.CodeRateLimited}] = scenario{opts: trustLimits, arrange: func(t *testing.T, e *env) *http.Request {
		r := e.post(t, stepUp, stepUpBody(t, testPassword), e.aliceSession(t))
		e.spendAccount(t, "alice@home")
		return r
	}}
	out[scenarioKey{stepUp, access.CodeBusy}] = scenario{arrange: func(t *testing.T, e *env) *http.Request {
		r := e.post(t, stepUp, stepUpBody(t, testPassword), e.aliceSession(t))
		e.holdBudget(t)
		return r
	}}
	rests := &atomic.Bool{}
	out[scenarioKey{stepUp, access.CodePasswordOwnerOnly}] = scenario{opts: flag(rests, ownerPasswords.rules), arrange: func(t *testing.T, e *env) *http.Request {
		r := e.post(t, stepUp, stepUpBody(t, testPassword), e.aliceSession(t))
		rests.Store(true)
		return r
	}}
	out[scenarioKey{stepUp, access.CodeSSOOnly}] = scenario{arrange: func(t *testing.T, e *env) *http.Request {
		r := e.post(t, stepUp, stepUpBody(t, testPassword), e.aliceSession(t))
		e.keepDormant(t, "alice@home")
		return r
	}}
	out[scenarioKey{stepUp, access.CodeAccountsUnavailable}] = closing(envOptions{}, func(t *testing.T, e *env) *http.Request {
		return e.post(t, stepUp, stepUpBody(t, testPassword), e.aliceSession(t))
	})
	out[scenarioKey{stepUp, access.CodeSessionExpired}] = scenario{opts: ends, arrange: func(t *testing.T, e *env) *http.Request {
		return e.post(t, stepUp, stepUpBody(t, testPassword), e.aliceSession(t))
	}}
}

func passwordSetBody(t testing.TB, current, password string) string {
	t.Helper()
	return jsonBody(t, PasswordChangeRequest{CurrentPassword: current, Password: password})
}

func passwordRemoveBody(t testing.TB, current string) string {
	t.Helper()
	return jsonBody(t, PasswordRemoveRequest{CurrentPassword: current})
}

// ownerPasswords leaves passwords to the owners.
var ownerPasswords = envOptions{rules: func(r *account.Rules) { r.OwnerPasswordsOnly = true }}

func addPasswordScenarios(out map[scenarioKey]scenario) {
	const set = "authPasswordSet"
	change := func(t *testing.T, e *env) *http.Request {
		return e.post(t, set, passwordSetBody(t, testPassword, newPassword), e.aliceSession(t))
	}
	out[scenarioKey{set, access.CodeInvalidCredentials}] = scenario{arrange: func(t *testing.T, e *env) *http.Request {
		return e.post(t, set, passwordSetBody(t, "not-"+testPassword, newPassword), e.aliceSession(t))
	}}
	rests := &atomic.Bool{}
	out[scenarioKey{set, access.CodePasswordOwnerOnly}] = scenario{opts: flag(rests, ownerPasswords.rules), arrange: func(t *testing.T, e *env) *http.Request {
		r := change(t, e)
		rests.Store(true)
		return r
	}}
	out[scenarioKey{set, access.CodeSSOOnly}] = scenario{arrange: func(t *testing.T, e *env) *http.Request {
		r := change(t, e)
		e.keepDormant(t, "alice@home")
		return r
	}}
	out[scenarioKey{set, access.CodeRateLimited}] = scenario{opts: trustLimits, arrange: func(t *testing.T, e *env) *http.Request {
		r := change(t, e)
		e.spendAccount(t, "alice@home")
		return r
	}}
	out[scenarioKey{set, access.CodeBusy}] = scenario{arrange: func(t *testing.T, e *env) *http.Request {
		r := change(t, e)
		e.holdBudget(t)
		return r
	}}
	out[scenarioKey{set, access.CodeAccountsUnavailable}] = closing(envOptions{}, change)
	out[scenarioKey{set, access.CodeInvalidBody}] = scenario{arrange: func(t *testing.T, e *env) *http.Request {
		return e.post(t, set, passwordSetBody(t, "", newPassword), e.aliceSession(t))
	}}
	out[scenarioKey{set, access.CodePasswordRejected}] = scenario{arrange: func(t *testing.T, e *env) *http.Request {
		return e.post(t, set, passwordSetBody(t, testPassword, "short"), e.aliceSession(t))
	}}
	out[scenarioKey{set, access.CodeBreachCheckUnavailable}] = scenario{opts: breachDown, arrange: change}
	out[scenarioKey{set, access.CodeSessionExpired}] = scenario{opts: vanishes, arrange: change}

	const remove = "authPasswordRemove"
	// withPasskey is alice's removal with a passkey left to sign in with.
	withPasskey := func(t *testing.T, e *env, current string) *http.Request {
		cookie := e.aliceSession(t)
		e.enrol(t, "alice@home")
		return e.post(t, remove, passwordRemoveBody(t, current), cookie)
	}
	right := func(t *testing.T, e *env) *http.Request { return withPasskey(t, e, testPassword) }
	out[scenarioKey{remove, access.CodeInvalidCredentials}] = scenario{opts: passkeys, arrange: func(t *testing.T, e *env) *http.Request {
		return withPasskey(t, e, "not-"+testPassword)
	}}
	out[scenarioKey{remove, access.CodeRateLimited}] = scenario{opts: with(passkeys, trustLimits), arrange: func(t *testing.T, e *env) *http.Request {
		r := right(t, e)
		e.spendAccount(t, "alice@home")
		return r
	}}
	out[scenarioKey{remove, access.CodeBusy}] = scenario{opts: passkeys, arrange: func(t *testing.T, e *env) *http.Request {
		r := right(t, e)
		e.holdBudget(t)
		return r
	}}
	out[scenarioKey{remove, access.CodeAccountsUnavailable}] = closing(passkeys, right)
	out[scenarioKey{remove, access.CodeLastMethod}] = scenario{arrange: func(t *testing.T, e *env) *http.Request {
		return e.post(t, remove, passwordRemoveBody(t, testPassword), e.aliceSession(t))
	}}
	out[scenarioKey{remove, access.CodeNotFound}] = scenario{opts: passkeys, arrange: func(t *testing.T, e *env) *http.Request {
		r := right(t, e)
		u := e.user(t, "alice@home")
		u.PasswordHash = access.Hash{}
		if err := e.mem.UpdateUser(t.Context(), u); err != nil {
			t.Fatalf("UpdateUser: %v", err)
		}
		return r
	}}
	out[scenarioKey{remove, access.CodeSessionExpired}] = scenario{opts: with(passkeys, vanishes), arrange: right}
}

// oneCeremony holds one ceremony in each ceremony list.
var oneCeremony = envOptions{edit: func(c *account.Config) { c.MaxPending = 1 }}

func addPasskeyScenarios(out map[scenarioKey]scenario) {
	const stepUpBegin, stepUpFinish = "authStepUpPasskeyBegin", "authStepUpPasskeyFinish"
	// enrolled is alice's password session with a passkey enrolled.
	enrolled := func(t *testing.T, e *env) (*http.Cookie, *accesstest.PasskeyDevice) {
		cookie := e.aliceSession(t)
		return cookie, e.enrol(t, "alice@home")
	}
	beginWith := func(t *testing.T, e *env) *http.Request {
		cookie, _ := enrolled(t, e)
		return e.post(t, stepUpBegin, "", cookie)
	}
	out[scenarioKey{stepUpBegin, access.CodeSessionExpired}] = scenario{opts: with(passkeys, vanishes), arrange: beginWith}
	out[scenarioKey{stepUpBegin, access.CodeAccountsUnavailable}] = closing(passkeys, beginWith)
	out[scenarioKey{stepUpBegin, access.CodeRateLimited}] = scenario{opts: with(passkeys, oneCeremony), arrange: func(t *testing.T, e *env) *http.Request {
		r := beginWith(t, e)
		e.createUser(t, "bob@home", userRights)
		e.enrol(t, "bob@home")
		bob := e.sessionCookie(t, "bob@home")
		if _, err := e.svc.StepUpPasskeyBegin(t.Context(), account.Client{Secure: true, Host: testRPID, Origin: testOriginOf(t)}, e.principal(t, bob)); err != nil {
			t.Fatalf("bob's StepUpPasskeyBegin: %v", err)
		}
		return r
	}}
	out[scenarioKey{stepUpBegin, access.CodePasskeysUnavailable}] = scenario{arrange: func(t *testing.T, e *env) *http.Request {
		return e.post(t, stepUpBegin, "", e.aliceSession(t))
	}}
	out[scenarioKey{stepUpBegin, access.CodeOriginRefused}] = scenario{opts: passkeys, arrange: func(t *testing.T, e *env) *http.Request {
		return atPage(beginWith(t, e), evilOrigin)
	}}
	out[scenarioKey{stepUpBegin, access.CodeSSOOnly}] = scenario{opts: passkeys, arrange: func(t *testing.T, e *env) *http.Request {
		r := beginWith(t, e)
		e.keepDormant(t, "alice@home")
		return r
	}}
	out[scenarioKey{stepUpFinish, access.CodeSSOOnly}] = scenario{opts: passkeys, arrange: func(t *testing.T, e *env) *http.Request {
		cookie, dev := enrolled(t, e)
		return e.stepUpFinish(t, cookie, dev, nil, func() { e.keepDormant(t, "alice@home") })
	}}
	out[scenarioKey{stepUpBegin, access.CodeNotFound}] = scenario{opts: passkeys, arrange: func(t *testing.T, e *env) *http.Request {
		return e.post(t, stepUpBegin, "", e.aliceSession(t))
	}}

	finishWith := func(edit func([]byte) []byte, between func(t *testing.T, e *env)) func(t *testing.T, e *env) *http.Request {
		return func(t *testing.T, e *env) *http.Request {
			cookie, dev := enrolled(t, e)
			return e.stepUpFinish(t, cookie, dev, edit, func() {
				if between != nil {
					between(t, e)
				}
			})
		}
	}
	out[scenarioKey{stepUpFinish, access.CodeSessionExpired}] = scenario{opts: with(passkeys, vanishes), arrange: finishWith(nil, nil)}
	out[scenarioKey{stepUpFinish, access.CodeAccountsUnavailable}] = scenario{opts: passkeys, arrange: finishWith(nil, func(t *testing.T, e *env) { e.shutdown(t) })}
	out[scenarioKey{stepUpFinish, access.CodePasskeysUnavailable}] = scenario{opts: passkeys, arrange: finishWith(nil, func(_ *testing.T, e *env) { e.rp.Store(nil) })}
	out[scenarioKey{stepUpFinish, access.CodeCeremonyInvalid}] = scenario{opts: passkeys, arrange: func(t *testing.T, e *env) *http.Request {
		r := finishWith(nil, nil)(t, e)
		r.Header.Set(CeremonyHeader, "not-a-ceremony")
		return r
	}}
	out[scenarioKey{stepUpFinish, access.CodeUnknownCredential}] = scenario{opts: passkeys, arrange: finishWith(nil, func(t *testing.T, e *env) {
		u := e.user(t, "alice@home")
		if err := e.mem.DeletePasskey(t.Context(), access.PasskeyRef{ID: e.passkeyID(t, "alice@home"), UserID: u.ID}); err != nil {
			t.Fatalf("DeletePasskey: %v", err)
		}
	})}
	out[scenarioKey{stepUpFinish, access.CodeAssertionFailed}] = scenario{opts: passkeys, arrange: finishWith(func([]byte) []byte { return []byte(`{}`) }, nil)}

	addEnrolmentScenarios(out)

	const rename, removeKey, signals = "authPasskeyRename", "authPasskeyRemove", "authWebAuthnSignals"
	nameBody := func(t *testing.T, name string) string {
		t.Helper()
		return jsonBody(t, NameRequest{Name: name})
	}
	renameOwn := func(t *testing.T, e *env, name string) *http.Request {
		cookie, _ := enrolled(t, e)
		return e.at(t, rename, strconv.FormatInt(e.passkeyID(t, "alice@home"), 10), nameBody(t, name), cookie)
	}
	out[scenarioKey{rename, access.CodeAccountsUnavailable}] = closing(passkeys, func(t *testing.T, e *env) *http.Request { return renameOwn(t, e, "laptop") })
	out[scenarioKey{rename, access.CodeInvalidBody}] = scenario{opts: passkeys, arrange: func(t *testing.T, e *env) *http.Request { return renameOwn(t, e, "two\nlines") }}
	out[scenarioKey{rename, access.CodeNotFound}] = scenario{arrange: func(t *testing.T, e *env) *http.Request {
		return e.at(t, rename, "1", nameBody(t, "laptop"), e.aliceSession(t))
	}}

	out[scenarioKey{rename, access.CodeSessionExpired}] = scenario{opts: vanishes, arrange: func(t *testing.T, e *env) *http.Request {
		return e.at(t, rename, "1", nameBody(t, "laptop"), e.aliceSession(t))
	}}

	removeOwn := func(t *testing.T, e *env) *http.Request {
		cookie, _ := enrolled(t, e)
		return e.at(t, removeKey, strconv.FormatInt(e.passkeyID(t, "alice@home"), 10), "", cookie)
	}
	out[scenarioKey{removeKey, access.CodeSessionExpired}] = scenario{opts: with(passkeys, vanishes), arrange: removeOwn}
	out[scenarioKey{removeKey, access.CodeAccountsUnavailable}] = closing(passkeys, removeOwn)
	out[scenarioKey{removeKey, access.CodeLastMethod}] = scenario{opts: with(passkeys, passwordUnusable), arrange: removeOwn}
	out[scenarioKey{removeKey, access.CodeNotFound}] = scenario{arrange: func(t *testing.T, e *env) *http.Request {
		return e.at(t, removeKey, "1", "", e.aliceSession(t))
	}}

	signalsOf := func(t *testing.T, e *env) *http.Request { return e.post(t, signals, "", e.aliceSession(t)) }
	out[scenarioKey{signals, access.CodeSessionExpired}] = scenario{opts: with(passkeys, vanishes), arrange: signalsOf}
	out[scenarioKey{signals, access.CodeAccountsUnavailable}] = closing(passkeys, signalsOf)
	out[scenarioKey{signals, access.CodePasskeysUnavailable}] = scenario{arrange: signalsOf}

	out[scenarioKey{"authPasskeys", access.CodeAccountsUnavailable}] = closing(envOptions{}, func(t *testing.T, e *env) *http.Request {
		return e.post(t, "authPasskeys", "", e.aliceSession(t))
	})
}

func addEnrolmentScenarios(out map[scenarioKey]scenario) {
	const begin, finishRoute = "authPasskeyRegisterBegin", "authPasskeyRegisterFinish"
	beginOwn := func(t *testing.T, e *env) *http.Request { return e.post(t, begin, "", e.aliceSession(t)) }
	out[scenarioKey{begin, access.CodeSessionExpired}] = scenario{opts: with(passkeys, vanishes), arrange: beginOwn}
	out[scenarioKey{begin, access.CodeSSOOnly}] = scenario{opts: passkeys, arrange: func(t *testing.T, e *env) *http.Request {
		r := beginOwn(t, e)
		e.keepDormant(t, "alice@home")
		return r
	}}
	out[scenarioKey{begin, access.CodeAccountsUnavailable}] = closing(passkeys, beginOwn)
	out[scenarioKey{begin, access.CodePasskeysUnavailable}] = scenario{arrange: beginOwn}
	out[scenarioKey{begin, access.CodeOriginRefused}] = scenario{opts: passkeys, arrange: func(t *testing.T, e *env) *http.Request {
		return atPage(beginOwn(t, e), evilOrigin)
	}}

	finishOwn := func(dev func(t *testing.T, e *env) *accesstest.PasskeyDevice, edit func(t *testing.T, b []byte) []byte, between func(t *testing.T, e *env)) func(t *testing.T, e *env) *http.Request {
		return func(t *testing.T, e *env) *http.Request {
			cookie := e.aliceSession(t)
			var d *accesstest.PasskeyDevice
			if dev != nil {
				d = dev(t, e)
			}
			var ed func([]byte) []byte
			if edit != nil {
				ed = func(b []byte) []byte { return edit(t, b) }
			}
			return e.registerFinish(t, cookie, d, ed, func() {
				if between != nil {
					between(t, e)
				}
			})
		}
	}
	out[scenarioKey{finishRoute, access.CodeSessionExpired}] = scenario{opts: with(passkeys, vanishes), arrange: finishOwn(nil, nil, nil)}
	out[scenarioKey{finishRoute, access.CodeSSOOnly}] = scenario{opts: passkeys, arrange: finishOwn(nil, nil, func(t *testing.T, e *env) {
		e.keepDormant(t, "alice@home")
	})}
	out[scenarioKey{finishRoute, access.CodeAccountsUnavailable}] = scenario{opts: passkeys, arrange: finishOwn(nil, nil, func(t *testing.T, e *env) { e.shutdown(t) })}
	// A password user's first passkey under the rule issues a
	// recovery code, whose hash a full budget refuses. The rule goes on once
	// alice is signed in, which it would hold at enrol_needs_known_device.
	rule := &atomic.Bool{}
	out[scenarioKey{finishRoute, access.CodeBusy}] = scenario{opts: with(passkeys, flag(rule, func(r *account.Rules) { r.RequireSecondFactor, r.HTTPSOrigin = true, testOrigin })), arrange: finishOwn(nil, nil, func(t *testing.T, e *env) {
		e.provedTwoFactors(t, "alice@home")
		rule.Store(true)
		e.holdBudget(t)
	})}
	// A factor bound since a begin that took no proof leaves the add
	// without the second factor's proof it now needs.
	out[scenarioKey{finishRoute, access.CodeInvalidBody}] = scenario{opts: with(passkeys, totpOn), arrange: finishOwn(nil, nil, func(t *testing.T, e *env) {
		e.giveTOTP(t, "alice@home", e.sealer)
	})}
	out[scenarioKey{finishRoute, access.CodeDuplicateCredential}] = scenario{opts: passkeys, arrange: finishOwn(func(t *testing.T, e *env) *accesstest.PasskeyDevice {
		e.createUser(t, "root@home", adminRights)
		return e.enrol(t, "root@home")
	}, nil, nil)}
	out[scenarioKey{finishRoute, access.CodePasskeysUnavailable}] = scenario{opts: passkeys, arrange: finishOwn(nil, nil, func(_ *testing.T, e *env) { e.rp.Store(nil) })}
	out[scenarioKey{finishRoute, access.CodeCeremonyInvalid}] = scenario{opts: passkeys, arrange: func(t *testing.T, e *env) *http.Request {
		r := finishOwn(nil, nil, nil)(t, e)
		r.Header.Set(CeremonyHeader, "not-a-ceremony")
		return r
	}}
	out[scenarioKey{finishRoute, access.CodeNotDiscoverable}] = scenario{opts: passkeys, arrange: finishOwn(nil, func(t *testing.T, b []byte) []byte { return notDiscoverable(t, b) }, nil)}
	out[scenarioKey{finishRoute, access.CodeRegistrationFailed}] = scenario{opts: passkeys, arrange: finishOwn(nil, func(*testing.T, []byte) []byte { return []byte(`{}`) }, nil)}
}

func addSessionScenarios(out map[scenarioKey]scenario) {
	const rename, revoke = "authSessionRename", "authSessionRevoke"
	nameOwn := func(t *testing.T, e *env, label string) *http.Request {
		cookie := e.aliceSession(t)
		return e.at(t, rename, e.sessionIDOf(t, cookie), jsonBody(t, NameRequest{Name: label}), cookie)
	}
	out[scenarioKey{rename, access.CodeAccountsUnavailable}] = closing(envOptions{}, func(t *testing.T, e *env) *http.Request { return nameOwn(t, e, "laptop") })
	out[scenarioKey{rename, access.CodeInvalidBody}] = scenario{arrange: func(t *testing.T, e *env) *http.Request { return nameOwn(t, e, "two\nlines") }}
	out[scenarioKey{rename, access.CodeSessionExpired}] = scenario{opts: vanishes, arrange: func(t *testing.T, e *env) *http.Request { return nameOwn(t, e, "laptop") }}
	out[scenarioKey{rename, access.CodeNotFound}] = scenario{arrange: func(t *testing.T, e *env) *http.Request {
		return e.at(t, rename, otherSessionID, jsonBody(t, NameRequest{Name: "laptop"}), e.aliceSession(t))
	}}
	revokeOwn := func(t *testing.T, e *env) *http.Request {
		cookie := e.aliceSession(t)
		return e.at(t, revoke, e.sessionIDOf(t, cookie), "", cookie)
	}
	out[scenarioKey{revoke, access.CodeAccountsUnavailable}] = closing(envOptions{}, revokeOwn)
	out[scenarioKey{revoke, access.CodeSessionExpired}] = scenario{opts: vanishes, arrange: revokeOwn}
	out[scenarioKey{revoke, access.CodeNotFound}] = scenario{arrange: func(t *testing.T, e *env) *http.Request {
		return e.at(t, revoke, otherSessionID, "", e.aliceSession(t))
	}}
	out[scenarioKey{"authSessions", access.CodeAccountsUnavailable}] = closing(envOptions{}, func(t *testing.T, e *env) *http.Request {
		return e.post(t, "authSessions", "", e.aliceSession(t))
	})
	renew := func(t *testing.T, e *env) *http.Request { return e.post(t, "authSessionRenew", "", e.aliceSession(t)) }
	present := func(t *testing.T, e *env) *http.Request {
		return e.post(t, "authSessionPresent", "", e.aliceSession(t))
	}
	out[scenarioKey{"authSessionPresent", access.CodeAccountsUnavailable}] = closing(envOptions{}, present)
	out[scenarioKey{"authSessionPresent", access.CodeSessionExpired}] = scenario{opts: vanishes, arrange: present}
	out[scenarioKey{"authSessionRenew", access.CodeAccountsUnavailable}] = closing(envOptions{}, renew)
	out[scenarioKey{"authSessionRenew", access.CodeSessionExpired}] = scenario{opts: vanishes, arrange: renew}
	out[scenarioKey{"authActivity", access.CodeAccountsUnavailable}] = closing(envOptions{}, func(t *testing.T, e *env) *http.Request {
		return e.post(t, "authActivity", "", e.aliceSession(t))
	})
	out[scenarioKey{"authActivity", access.CodeBadQuery}] = scenario{arrange: func(t *testing.T, e *env) *http.Request {
		r := e.post(t, "authActivity", "", e.aliceSession(t))
		r.URL.RawQuery = "limit=501"
		return r
	}}
	const forget = "authBrowserForget"
	forgetOwn := func(t *testing.T, e *env) *http.Request {
		cookie := e.aliceSession(t)
		return e.at(t, forget, e.browserIDOf(t, cookie), "", cookie)
	}
	out[scenarioKey{forget, access.CodeAccountsUnavailable}] = closing(envOptions{}, forgetOwn)
	out[scenarioKey{forget, access.CodeSessionExpired}] = scenario{opts: vanishes, arrange: forgetOwn}
	out[scenarioKey{forget, access.CodeNotFound}] = scenario{arrange: func(t *testing.T, e *env) *http.Request {
		return e.at(t, forget, otherSessionID, "", e.aliceSession(t))
	}}
	out[scenarioKey{"authBrowsers", access.CodeAccountsUnavailable}] = closing(envOptions{}, func(t *testing.T, e *env) *http.Request {
		return e.post(t, "authBrowsers", "", e.aliceSession(t))
	})
	forgetOthers := func(t *testing.T, e *env) *http.Request {
		return e.post(t, "authBrowsersForgetOthers", "", e.aliceSession(t))
	}
	out[scenarioKey{"authBrowsersForgetOthers", access.CodeAccountsUnavailable}] = closing(envOptions{}, forgetOthers)
	out[scenarioKey{"authBrowsersForgetOthers", access.CodeSessionExpired}] = scenario{opts: vanishes, arrange: forgetOthers}
	revokeOthers := func(t *testing.T, e *env) *http.Request {
		return e.post(t, "authSessionsRevokeOthers", "", e.aliceSession(t))
	}
	out[scenarioKey{"authSessionsRevokeOthers", access.CodeAccountsUnavailable}] = closing(envOptions{}, revokeOthers)
	out[scenarioKey{"authSessionsRevokeOthers", access.CodeSessionExpired}] = scenario{opts: vanishes, arrange: revokeOthers}
}

func keyBody(t testing.TB, label string, rights ...string) string {
	t.Helper()
	return jsonBody(t, NewKeyRequest{Label: label, Rights: append([]string{}, rights...)})
}

func addKeyScenarios(out map[scenarioKey]scenario) {
	const create, rename, rotate, revoke = "authKeyCreate", "authKeyRename", "authKeyRotate", "authKeyRevoke"
	mint := func(t *testing.T, e *env) *http.Request {
		return e.post(t, create, keyBody(t, "ci", "read"), e.aliceSession(t))
	}
	out[scenarioKey{create, access.CodeSessionExpired}] = scenario{opts: ends, arrange: mint}
	out[scenarioKey{create, access.CodeForbidden}] = scenario{opts: envOptions{edit: refuse(account.OpCreateOwnKey)}, arrange: mint}
	out[scenarioKey{create, access.CodeAccountsUnavailable}] = closing(envOptions{}, mint)
	// bob may use the app and makes no keys.
	bob := func(t *testing.T, e *env) *http.Cookie {
		e.createUser(t, "bob@home", plainRights)
		return e.sessionCookie(t, "bob@home")
	}
	out[scenarioKey{create, access.CodeRightRequired}] = scenario{arrange: func(t *testing.T, e *env) *http.Request {
		return e.post(t, create, keyBody(t, "ci", "read"), bob(t, e))
	}}
	out[scenarioKey{rotate, access.CodeRightRequired}] = scenario{arrange: func(t *testing.T, e *env) *http.Request {
		cookie := bob(t, e)
		k := e.mintKey(t, "bob@home", account.NewKey{Label: "ci", Rights: []string{"read"}})
		return e.at(t, rotate, strconv.FormatInt(k.Key.ID, 10), "", cookie)
	}}
	out[scenarioKey{create, access.CodeInvalidBody}] = scenario{arrange: func(t *testing.T, e *env) *http.Request {
		return e.post(t, create, keyBody(t, "two\nlines", "read"), e.aliceSession(t))
	}}
	out[scenarioKey{create, access.CodeKeyLabelTaken}] = scenario{arrange: func(t *testing.T, e *env) *http.Request {
		cookie := e.aliceSession(t)
		e.mintKey(t, "alice@home", account.NewKey{Label: "ci", Rights: []string{"read"}})
		return e.post(t, create, keyBody(t, "CI", "read"), cookie)
	}}
	out[scenarioKey{create, access.CodeUnknownRight}] = scenario{arrange: func(t *testing.T, e *env) *http.Request {
		return e.post(t, create, keyBody(t, "ci", "unlisted"), e.aliceSession(t))
	}}
	out[scenarioKey{create, access.CodeRecentAuthRequired}] = scenario{arrange: func(t *testing.T, e *env) *http.Request {
		e.aliceSession(t)
		return e.post(t, create, keyBody(t, "ci", "read"), e.codeSteppedUp(t, "alice@home"))
	}}
	renameOwn := func(name string) func(t *testing.T, e *env) *http.Request {
		return func(t *testing.T, e *env) *http.Request {
			cookie := e.aliceSession(t)
			e.mintKey(t, "alice@home", account.NewKey{Label: "Agent", Rights: []string{"read"}})
			k := e.mintKey(t, "alice@home", account.NewKey{Label: "ci", Rights: []string{"read"}})
			return e.at(t, rename, strconv.FormatInt(k.Key.ID, 10), jsonBody(t, NameRequest{Name: name}), cookie)
		}
	}
	out[scenarioKey{rename, access.CodeAccountsUnavailable}] = closing(envOptions{}, renameOwn("deploy"))
	out[scenarioKey{rename, access.CodeSessionExpired}] = scenario{opts: vanishes, arrange: renameOwn("deploy")}
	out[scenarioKey{rename, access.CodeInvalidBody}] = scenario{arrange: renameOwn("two\nlines")}
	out[scenarioKey{rename, access.CodeKeyLabelTaken}] = scenario{arrange: renameOwn("agent")}
	out[scenarioKey{rename, access.CodeNotFound}] = scenario{arrange: func(t *testing.T, e *env) *http.Request {
		return e.at(t, rename, "1", jsonBody(t, NameRequest{Name: "deploy"}), e.aliceSession(t))
	}}
	rotateOwn := func(t *testing.T, e *env) *http.Request {
		cookie := e.aliceSession(t)
		k := e.mintKey(t, "alice@home", account.NewKey{Label: "ci", Rights: []string{"read"}})
		return e.at(t, rotate, strconv.FormatInt(k.Key.ID, 10), "", cookie)
	}
	out[scenarioKey{rotate, access.CodeSessionExpired}] = scenario{opts: ends, arrange: rotateOwn}
	out[scenarioKey{rotate, access.CodeRecentAuthRequired}] = scenario{arrange: func(t *testing.T, e *env) *http.Request {
		e.aliceSession(t)
		k := e.mintKey(t, "alice@home", account.NewKey{Label: "ci", Rights: []string{"read"}})
		return e.at(t, rotate, strconv.FormatInt(k.Key.ID, 10), "", e.codeSteppedUp(t, "alice@home"))
	}}
	out[scenarioKey{rotate, access.CodeForbidden}] = scenario{opts: envOptions{edit: refuse(account.OpRotateKey)}, arrange: rotateOwn}
	out[scenarioKey{rotate, access.CodeAccountsUnavailable}] = closing(envOptions{}, rotateOwn)
	out[scenarioKey{rotate, access.CodeNotFound}] = scenario{arrange: func(t *testing.T, e *env) *http.Request {
		return e.at(t, rotate, "1", "", e.aliceSession(t))
	}}
	const rights, pause, resume = "authKeyRights", "authKeyPause", "authKeyResume"
	useOwn := func(route, body string) func(t *testing.T, e *env) *http.Request {
		return func(t *testing.T, e *env) *http.Request {
			cookie := e.aliceSession(t)
			k := e.mintKey(t, "alice@home", account.NewKey{Label: "ci", Rights: []string{"read"}})
			return e.at(t, route, strconv.FormatInt(k.Key.ID, 10), body, cookie)
		}
	}
	for route, body := range map[string]string{rights: `{"rights":["read"]}`, pause: "", resume: ""} {
		out[scenarioKey{route, access.CodeSessionExpired}] = scenario{opts: vanishes, arrange: useOwn(route, body)}
		out[scenarioKey{route, access.CodeAccountsUnavailable}] = closing(envOptions{}, useOwn(route, body))
		out[scenarioKey{route, access.CodeNotFound}] = scenario{arrange: func(t *testing.T, e *env) *http.Request {
			return e.at(t, route, "1", body, e.aliceSession(t))
		}}
		if route == pause {
			continue
		}
		op := account.OpRotateKey
		if route == "authKeyRights" { // rights are given as to a new key
			op = account.OpCreateOwnKey
		}
		out[scenarioKey{route, access.CodeForbidden}] = scenario{opts: envOptions{edit: refuse(op)}, arrange: useOwn(route, body)}
		out[scenarioKey{route, access.CodeRightRequired}] = scenario{arrange: func(t *testing.T, e *env) *http.Request {
			cookie := bob(t, e)
			k := e.mintKey(t, "bob@home", account.NewKey{Label: "ci", Rights: []string{"read"}})
			return e.at(t, route, strconv.FormatInt(k.Key.ID, 10), body, cookie)
		}}
		out[scenarioKey{route, access.CodeRecentAuthRequired}] = scenario{arrange: func(t *testing.T, e *env) *http.Request {
			e.aliceSession(t)
			k := e.mintKey(t, "alice@home", account.NewKey{Label: "ci", Rights: []string{"read"}})
			return e.at(t, route, strconv.FormatInt(k.Key.ID, 10), body, e.codeSteppedUp(t, "alice@home"))
		}}
	}
	out[scenarioKey{rights, access.CodeInvalidBody}] = scenario{arrange: useOwn(rights, `{"rights":[]}`)}
	out[scenarioKey{rights, access.CodeUnknownRight}] = scenario{arrange: useOwn(rights, `{"rights":["unlisted"]}`)}
	revokeNone := func(t *testing.T, e *env) *http.Request {
		return e.at(t, revoke, "1", "", e.aliceSession(t))
	}
	out[scenarioKey{revoke, access.CodeAccountsUnavailable}] = closing(envOptions{}, revokeNone)
	out[scenarioKey{revoke, access.CodeNotFound}] = scenario{arrange: revokeNone}
	out[scenarioKey{revoke, access.CodeSessionExpired}] = scenario{opts: vanishes, arrange: revokeNone}
	out[scenarioKey{"authKeys", access.CodeAccountsUnavailable}] = closing(envOptions{}, func(t *testing.T, e *env) *http.Request {
		return e.post(t, "authKeys", "", e.aliceSession(t))
	})
	self := func(t *testing.T, e *env) *http.Request {
		e.rootSession(t)
		k := e.mintKey(t, "root@home", account.NewKey{Label: "ci", Rights: []string{"read"}})
		return withBearer(e.at(t, "authKeySelf", "", ""), k.Plaintext)
	}
	out[scenarioKey{"authKeySelf", access.CodeAccountsUnavailable}] = closing(envOptions{}, self)
	out[scenarioKey{"authKeySelf", access.CodeNotFound}] = scenario{opts: vanishes, arrange: self}
	out[scenarioKey{"authKeySelf", access.CodeKeyRequired}] = scenario{arrange: func(t *testing.T, e *env) *http.Request {
		return e.post(t, "authKeySelf", "", e.aliceSession(t))
	}}
	// A key acting on its own keys meets the Policy's
	// create_own_key, which a session never asks.
	refused := envOptions{edit: refuse(account.OpCreateOwnKey)}
	byKey := func(name, body string) scenario {
		return scenario{opts: refused, arrange: func(t *testing.T, e *env) *http.Request {
			e.rootSession(t)
			k := e.mintKey(t, "root@home", account.NewKey{Label: "ci", Rights: []string{access.RightAPIKeys}})
			return withBearer(e.at(t, name, strconv.FormatInt(k.Key.ID, 10), body), k.Plaintext)
		}}
	}
	out[scenarioKey{"authKeys", access.CodeForbidden}] = byKey("authKeys", "")
	out[scenarioKey{rename, access.CodeForbidden}] = byKey(rename, `{"name":"deploy"}`)
	out[scenarioKey{revoke, access.CodeForbidden}] = byKey(revoke, "")
}
