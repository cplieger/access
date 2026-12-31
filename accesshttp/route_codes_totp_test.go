package accesshttp

import (
	"cmp"
	"encoding/base32"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/totp"
	"github.com/cplieger/access/webauthn"
	"github.com/cplieger/go/core/errcode"
	"github.com/cplieger/go/core/masked"
	"github.com/cplieger/go/core/sealed"
	"github.com/cplieger/go/core/urlform"
)

// giveTOTP stores a TOTP record for name, its secret sealed under sealer
// with the at-rest purpose "access/totp:" + the user's ID, and returns the secret.
func (e *env) giveTOTP(t testing.TB, name string, sealer *sealed.Sealer) []byte {
	t.Helper()
	u := e.user(t, name)
	secret := totp.NewSecret()
	value, err := sealer.SealAtRest(sealed.Purpose("access/totp:"+strconv.FormatInt(u.ID, 10)), secret)
	if err != nil {
		t.Fatalf("SealAtRest: %v", err)
	}
	created := time.Now().Add(-time.Minute) // before any enrolment the test then begins
	if err := e.mem.SetTOTP(t.Context(), access.TOTP{UserID: u.ID, Sealed: value, CreatedAt: created}); err != nil {
		t.Fatalf("SetTOTP: %v", err)
	}
	return secret
}

// fillEnrolments fills the 10,000-entry list of TOTP enrolments with one
// begun by each of as many other users, written in one Update under one
// password hash.
func (e *env) fillEnrolments(t testing.TB) {
	t.Helper()
	hash := seedHash(t, e.hasher, testPassword)
	now := time.Now()
	tokens := make([]masked.Secret, 10000)
	err := e.mem.Update(t.Context(), func(tx account.Tx) error {
		for i := range tokens {
			u := &access.User{Username: "filler@home" + strconv.Itoa(i), PasswordHash: hash, Rights: userRights, Enabled: true, WebAuthnHandle: access.GenerateWebAuthnHandle(), CreatedAt: now, UpdatedAt: now}
			if err := tx.CreateUser(t.Context(), u); err != nil {
				return err
			}
			var tokenHash access.Hash
			tokens[i], tokenHash = access.GenerateSessionToken()
			sess := &access.Session{ID: fmt.Sprintf("%032x", i+1), TokenHash: tokenHash, UserID: u.ID, AuthMethod: access.MethodPassword, CreatedAt: now, LastActivity: now, AuthTime: now}
			if err := tx.CreateSession(t.Context(), sess); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("writing the fillers: %v", err)
	}
	cfg := e.authn.Cookie()
	for i, token := range tokens {
		// A passive read writes no session activity, each write being a
		// copy of the whole MemStore.
		r := httptest.NewRequestWithContext(access.Passive(t.Context()), http.MethodGet, testOrigin+"/", http.NoBody)
		r.AddCookie(&http.Cookie{Name: cfg.CookieName(), Value: token.Reveal()})
		p, err := e.authn.Authenticate(r)
		if err != nil {
			t.Fatalf("Authenticate %d: %v", i, err)
		}
		if _, err := e.svc.BeginTOTP(t.Context(), account.Client{}, p); err != nil {
			t.Fatalf("BeginTOTP %d: %v", i, err)
		}
	}
}

// giveRecoveryCode stores a recovery code record for name; nothing here
// opens it.
func (e *env) giveRecoveryCode(t testing.TB, name string) {
	t.Helper()
	if err := e.mem.SetRecoveryCode(t.Context(), access.RecoveryCode{UserID: e.user(t, name).ID, Hash: access.NewHash("recovery"), CreatedAt: time.Now()}); err != nil {
		t.Fatalf("SetRecoveryCode: %v", err)
	}
}

// unpaddedBase32 is RFC 4648 §6 base32 with no padding, the otpauth
// secret's encoding.
var unpaddedBase32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// codeNow is secret's code for the current RFC 6238 step.
func codeNow(secret []byte) string { return totp.Code(secret, totp.Step(time.Now())) }

// wrongCode is a well-formed code of secret far outside the window.
func wrongCode(secret []byte) string {
	return totp.Code(secret, totp.Step(time.Now().Add(-20*totp.Period)))
}

// pendingTicket is name's pending sign-in after a correct password, which
// a TOTP record or the rule makes pend.
func (e *env) pendingTicket(t testing.TB, name string) string {
	t.Helper()
	out, err := e.svc.PasswordLogin(t.Context(), account.Client{Secure: true, Host: testRPID, Origin: testOriginOf(t)}, account.Credentials{Username: name, Password: masked.NewSecret(testPassword)})
	if err != nil || out.Pending == nil {
		t.Fatalf("PasswordLogin(%s) = %v, want a pending sign-in", name, err)
	}
	return out.Pending.Ticket.Reveal()
}

// setUser edits name as stored.
func (e *env) setUser(t testing.TB, name string, edit func(*access.User)) {
	t.Helper()
	u := e.user(t, name)
	edit(u)
	if err := e.mem.UpdateUser(t.Context(), u); err != nil {
		t.Fatalf("UpdateUser: %v", err)
	}
}

// proofBody is a SecondFactorProof body.
func proofBody(t testing.TB, p SecondFactorProof) string {
	t.Helper()
	return jsonBody(t, p)
}

// assertionProof begins a passkey step-up for cookie's session and answers
// the proof body dev's assertion makes for it.
func (e *env) assertionProof(t testing.TB, cookie *http.Cookie, dev *accesstest.PasskeyDevice) string {
	t.Helper()
	pc, err := e.svc.StepUpPasskeyBegin(t.Context(), account.Client{Secure: true, Host: testRPID, Origin: testOriginOf(t)}, e.principal(t, cookie))
	if err != nil {
		t.Fatalf("StepUpPasskeyBegin: %v", err)
	}
	return proofBody(t, SecondFactorProof{Ceremony: pc.ID, Assertion: json.RawMessage(dev.Assert(pc.Options))})
}

// recentSession stores name, a user without users, with a password session signed in
// now, which no sign-in rule can turn into a pending sign-in.
func (e *env) recentSession(t testing.TB, name string) *http.Cookie {
	t.Helper()
	e.createUser(t, name, userRights)
	return e.storedSession(t, name, 0, 0)
}

// flag is a rules edit that turns on when its atomic does.
func flag(f *atomic.Bool, set func(*account.Rules)) envOptions {
	return envOptions{rules: func(r *account.Rules) {
		if f.Load() {
			set(r)
		}
	}}
}

func totpScenarios() map[scenarioKey]scenario {
	out := map[scenarioKey]scenario{}
	addCodeStepScenarios(out)
	addSecondPasskeyScenarios(out)
	addStepUpCodeScenarios(out)
	addStepUpBothScenarios(out)
	addTOTPEnrolScenarios(out)
	addTOTPRemoveScenarios(out)
	addRecoveryCodeScenarios(out)
	addProofScenarios(out)
	out[scenarioKey{"authStepUpPassword", access.CodeSecondFactorRequired}] = scenario{opts: totpOn, arrange: func(t *testing.T, e *env) *http.Request {
		cookie := e.aliceSession(t)
		e.giveTOTP(t, "alice@home", e.sealer)
		return e.post(t, "authStepUpPassword", jsonBody(t, PasswordRequest{Password: testPassword}), cookie)
	}}
	out[scenarioKey{"authPasskeys", access.CodeSessionExpired}] = scenario{opts: vanishes, arrange: func(t *testing.T, e *env) *http.Request {
		return e.post(t, "authPasskeys", "", e.aliceSession(t))
	}}
	return out
}

func addCodeStepScenarios(out map[scenarioKey]scenario) {
	const route = "authLoginCode"
	type made struct {
		ticket string
		secret []byte
	}
	ready := func(t *testing.T, e *env) made {
		e.createUser(t, "alice@home", userRights)
		secret := e.giveTOTP(t, "alice@home", e.sealer)
		return made{ticket: e.pendingTicket(t, "alice@home"), secret: secret}
	}
	post := func(t *testing.T, e *env, ticket, code string) *http.Request {
		return e.post(t, route, jsonBody(t, CodeRequest{Ticket: ticket, Code: code}))
	}
	out[scenarioKey{route, access.CodeRateLimited}] = scenario{opts: with(totpOn, trustLimits), arrange: func(t *testing.T, e *env) *http.Request {
		m := ready(t, e)
		e.spendAccount(t, "alice@home")
		return post(t, e, m.ticket, codeNow(m.secret))
	}}
	out[scenarioKey{route, access.CodeAccountsUnavailable}] = closing(totpOn, func(t *testing.T, e *env) *http.Request {
		m := ready(t, e)
		return post(t, e, m.ticket, codeNow(m.secret))
	})
	out[scenarioKey{route, access.CodeInvalidBody}] = scenario{opts: totpOn, arrange: func(t *testing.T, e *env) *http.Request {
		return post(t, e, ready(t, e).ticket, "12 34")
	}}
	out[scenarioKey{route, access.CodeTokenInvalid}] = scenario{opts: totpOn, arrange: func(t *testing.T, e *env) *http.Request {
		return post(t, e, "not-a-ticket", "123456")
	}}
	out[scenarioKey{route, access.CodeCodeInvalid}] = scenario{opts: totpOn, arrange: func(t *testing.T, e *env) *http.Request {
		m := ready(t, e)
		return post(t, e, m.ticket, wrongCode(m.secret))
	}}
	out[scenarioKey{route, access.CodeSecondFactorUnavailable}] = scenario{opts: totpOn, arrange: func(t *testing.T, e *env) *http.Request {
		e.createUser(t, "alice@home", userRights)
		secret := e.giveTOTP(t, "alice@home", sealed.NewEphemeral())
		return post(t, e, e.pendingTicket(t, "alice@home"), codeNow(secret))
	}}
	off := &atomic.Bool{}
	out[scenarioKey{route, access.CodeTOTPDisabled}] = scenario{opts: with(totpOn, flag(off, func(r *account.Rules) { r.DisableTOTP = true })), arrange: func(t *testing.T, e *env) *http.Request {
		m := ready(t, e)
		off.Store(true)
		return post(t, e, m.ticket, codeNow(m.secret))
	}}
}

func addSecondPasskeyScenarios(out map[scenarioKey]scenario) {
	const begin, finishRoute = "authLoginSecondPasskeyBegin", "authLoginSecondPasskeyFinish"
	// ready is alice's ticket listing passkey, with her device.
	ready := func(t *testing.T, e *env) (string, *accesstest.PasskeyDevice) {
		e.createUser(t, "alice@home", userRights)
		dev := e.enrol(t, "alice@home")
		e.giveTOTP(t, "alice@home", e.sealer)
		return e.pendingTicket(t, "alice@home"), dev
	}
	beginOf := func(t *testing.T, e *env, ticket string) *http.Request {
		return e.post(t, begin, jsonBody(t, TicketRequest{Ticket: ticket}))
	}
	opts := with(passkeys, totpOn)
	out[scenarioKey{begin, access.CodeRateLimited}] = scenario{opts: with(opts, limited), arrange: func(t *testing.T, e *env) *http.Request {
		ticket, _ := ready(t, e)
		e.spendRequest(t)
		return beginOf(t, e, ticket)
	}}
	out[scenarioKey{begin, access.CodeAccountsUnavailable}] = closing(opts, func(t *testing.T, e *env) *http.Request {
		ticket, _ := ready(t, e)
		return beginOf(t, e, ticket)
	})
	out[scenarioKey{begin, access.CodeTokenInvalid}] = scenario{opts: opts, arrange: func(t *testing.T, e *env) *http.Request {
		return beginOf(t, e, "not-a-ticket")
	}}
	out[scenarioKey{begin, access.CodePasskeysUnavailable}] = scenario{opts: opts, arrange: func(t *testing.T, e *env) *http.Request {
		ticket, _ := ready(t, e)
		e.rp.Store(nil)
		return beginOf(t, e, ticket)
	}}
	out[scenarioKey{begin, access.CodeOriginRefused}] = scenario{opts: opts, arrange: func(t *testing.T, e *env) *http.Request {
		ticket, _ := ready(t, e)
		return atPage(beginOf(t, e, ticket), evilOrigin)
	}}

	// finishWith begins alice's second step through the Service, then runs
	// between and answers the finish request with her assertion, edited.
	finishWith := func(edit func([]byte) []byte, between func(t *testing.T, e *env)) func(t *testing.T, e *env) *http.Request {
		return func(t *testing.T, e *env) *http.Request {
			ticket, dev := ready(t, e)
			pc, err := e.svc.SecondFactorPasskeyBegin(t.Context(), account.Client{Secure: true, Host: testRPID, Origin: testOriginOf(t)}, masked.NewSecret(ticket))
			if err != nil {
				t.Fatalf("SecondFactorPasskeyBegin: %v", err)
			}
			body := dev.Assert(pc.Options)
			if edit != nil {
				body = edit(body)
			}
			if between != nil {
				between(t, e)
			}
			return finish(e.route(t, finishRoute), pc.ID, body)
		}
	}
	out[scenarioKey{finishRoute, access.CodeRateLimited}] = scenario{opts: with(opts, trustLimits), arrange: finishWith(nil, func(t *testing.T, e *env) { e.spendAccount(t, "alice@home") })}
	out[scenarioKey{finishRoute, access.CodeAccountsUnavailable}] = scenario{opts: opts, arrange: finishWith(nil, func(t *testing.T, e *env) { e.shutdown(t) })}
	out[scenarioKey{finishRoute, access.CodeTokenInvalid}] = scenario{opts: opts, arrange: finishWith(nil, func(t *testing.T, e *env) {
		e.setUser(t, "alice@home", func(u *access.User) { u.Enabled = false })
	})}
	out[scenarioKey{finishRoute, access.CodePasskeysUnavailable}] = scenario{opts: opts, arrange: finishWith(nil, func(_ *testing.T, e *env) { e.rp.Store(nil) })}
	out[scenarioKey{finishRoute, access.CodeCeremonyInvalid}] = scenario{opts: opts, arrange: func(t *testing.T, e *env) *http.Request {
		r := finishWith(nil, nil)(t, e)
		r.Header.Set(CeremonyHeader, "not-a-ceremony")
		return r
	}}
	out[scenarioKey{finishRoute, access.CodeUnknownCredential}] = scenario{opts: opts, arrange: finishWith(nil, func(t *testing.T, e *env) {
		if err := e.mem.DeletePasskey(t.Context(), access.PasskeyRef{ID: e.passkeyID(t, "alice@home"), UserID: e.user(t, "alice@home").ID}); err != nil {
			t.Fatalf("DeletePasskey: %v", err)
		}
	})}
	out[scenarioKey{finishRoute, access.CodeAssertionFailed}] = scenario{opts: opts, arrange: finishWith(func([]byte) []byte { return []byte(`{}`) }, nil)}
	// The relying party drops the page the sign-in began on and keeps its ID, so
	// a passkey still proves the second step, and nothing can be enrolled there.
	ruled := &atomic.Bool{}
	passkeyOnly := flag(ruled, func(r *account.Rules) { r.RequireSecondFactor, r.HTTPSOrigin, r.DisableTOTP = true, testOrigin, true })
	out[scenarioKey{finishRoute, access.CodeForbidden}] = scenario{opts: with(passkeys, passkeyOnly), arrange: func(t *testing.T, e *env) *http.Request {
		const dropped = testOrigin + ":8443"
		accepting := func(origins ...string) {
			rp, err := webauthn.New(webauthn.RPConfig{ID: testRPID, DisplayName: "Example", Origins: origins})
			if err != nil {
				t.Fatalf("webauthn.New: %v", err)
			}
			e.rp.Store(rp)
		}
		accepting(testOrigin, dropped)
		e.createUser(t, "alice@home", userRights)
		dev := e.enrol(t, "alice@home")
		ruled.Store(true)
		temporary, err := e.svc.SetTemporaryPassword(t.Context(), account.OutOfBand("cli"), e.user(t, "alice@home").ID, account.TemporaryPasswordOptions{})
		if err != nil {
			t.Fatalf("SetTemporaryPassword: %v", err)
		}
		page, err := urlform.ParseOrigin(dropped)
		if err != nil {
			t.Fatalf("ParseOrigin: %v", err)
		}
		begun, err := e.svc.PasswordLogin(t.Context(), account.Client{Secure: true, Host: testRPID + ":8443", Origin: page}, account.Credentials{Username: "alice@home", Password: temporary.Password})
		if err != nil || begun.Pending == nil {
			t.Fatalf("PasswordLogin with the temporary password = %+v, %v; want a second step", begun, err)
		}
		accepting(testOrigin)
		pc, err := e.svc.SecondFactorPasskeyBegin(t.Context(), account.Client{Secure: true, Host: testRPID, Origin: testOriginOf(t)}, begun.Pending.Ticket)
		if err != nil {
			t.Fatalf("SecondFactorPasskeyBegin: %v", err)
		}
		return finish(e.route(t, finishRoute), pc.ID, dev.Assert(pc.Options))
	}}
}

// addStepUpBothScenarios are what the code beside a password adds to authStepUpPassword.
func addStepUpBothScenarios(out map[scenarioKey]scenario) {
	const route = "authStepUpPassword"
	send := func(sealer *sealed.Sealer, code func(secret []byte) string) func(t *testing.T, e *env) *http.Request {
		return func(t *testing.T, e *env) *http.Request {
			cookie := e.aliceSession(t)
			with := sealer
			if with == nil {
				with = e.sealer
			}
			secret := e.giveTOTP(t, "alice@home", with)
			return e.post(t, route, jsonBody(t, PasswordRequest{Password: testPassword, Code: code(secret)}), cookie)
		}
	}
	out[scenarioKey{route, access.CodeCodeInvalid}] = scenario{opts: totpOn, arrange: send(nil, wrongCode)}
	out[scenarioKey{route, access.CodeInvalidBody}] = scenario{opts: totpOn, arrange: send(nil, func([]byte) string { return "1234567" })}
	out[scenarioKey{route, access.CodeSecondFactorUnavailable}] = scenario{opts: totpOn, arrange: send(sealed.NewEphemeral(), codeNow)}
	out[scenarioKey{route, access.CodeTOTPDisabled}] = scenario{arrange: func(t *testing.T, e *env) *http.Request {
		return e.post(t, route, jsonBody(t, PasswordRequest{Password: testPassword, Code: "123456"}), e.aliceSession(t))
	}}
}

func addStepUpCodeScenarios(out map[scenarioKey]scenario) {
	const route = "authStepUpCode"
	// ready is alice's session with a TOTP record sealed under sealer.
	ready := func(t *testing.T, e *env, sealer *sealed.Sealer) (*http.Cookie, []byte) {
		cookie := e.aliceSession(t)
		if sealer == nil {
			sealer = e.sealer
		}
		return cookie, e.giveTOTP(t, "alice@home", sealer)
	}
	post := func(t *testing.T, e *env, cookie *http.Cookie, code string) *http.Request {
		return e.post(t, route, jsonBody(t, StepUpCodeRequest{Code: code}), cookie)
	}
	right := func(t *testing.T, e *env) *http.Request {
		cookie, secret := ready(t, e, nil)
		return post(t, e, cookie, codeNow(secret))
	}
	out[scenarioKey{route, access.CodeSessionExpired}] = scenario{opts: with(totpOn, vanishes), arrange: right}
	out[scenarioKey{route, access.CodeRateLimited}] = scenario{opts: with(totpOn, trustLimits), arrange: func(t *testing.T, e *env) *http.Request {
		r := right(t, e)
		e.spendAccount(t, "alice@home")
		return r
	}}
	out[scenarioKey{route, access.CodeAccountsUnavailable}] = closing(totpOn, right)
	out[scenarioKey{route, access.CodeInvalidBody}] = scenario{opts: totpOn, arrange: func(t *testing.T, e *env) *http.Request {
		cookie, _ := ready(t, e, nil)
		return post(t, e, cookie, "1234567")
	}}
	out[scenarioKey{route, access.CodeCodeInvalid}] = scenario{opts: totpOn, arrange: func(t *testing.T, e *env) *http.Request {
		cookie, secret := ready(t, e, nil)
		return post(t, e, cookie, wrongCode(secret))
	}}
	out[scenarioKey{route, access.CodeSecondFactorUnavailable}] = scenario{opts: totpOn, arrange: func(t *testing.T, e *env) *http.Request {
		cookie, secret := ready(t, e, sealed.NewEphemeral())
		return post(t, e, cookie, codeNow(secret))
	}}
	out[scenarioKey{route, access.CodeTOTPDisabled}] = scenario{arrange: func(t *testing.T, e *env) *http.Request {
		return post(t, e, e.aliceSession(t), "123456")
	}}
	out[scenarioKey{route, access.CodeSSOOnly}] = scenario{opts: totpOn, arrange: func(t *testing.T, e *env) *http.Request {
		r := right(t, e)
		e.keepDormant(t, "alice@home")
		return r
	}}
}

func addTOTPEnrolScenarios(out map[scenarioKey]scenario) {
	const begin, finishRoute = "authTOTPBegin", "authTOTPFinish"
	beginOwn := func(t *testing.T, e *env) *http.Request { return e.post(t, begin, "", e.aliceSession(t)) }
	noPassword := func(t *testing.T, e *env) {
		e.setUser(t, "alice@home", func(u *access.User) { u.PasswordHash = access.Hash{} })
	}
	out[scenarioKey{begin, access.CodeSessionExpired}] = scenario{opts: with(totpOn, vanishes), arrange: beginOwn}
	out[scenarioKey{begin, access.CodeForbidden}] = scenario{opts: totpOn, arrange: func(t *testing.T, e *env) *http.Request {
		r := beginOwn(t, e)
		noPassword(t, e)
		return r
	}}
	out[scenarioKey{begin, access.CodeAccountsUnavailable}] = closing(totpOn, beginOwn)
	out[scenarioKey{begin, access.CodeRateLimited}] = scenario{opts: totpOn, arrange: func(t *testing.T, e *env) *http.Request {
		r := beginOwn(t, e)
		e.fillEnrolments(t)
		return r
	}}
	out[scenarioKey{begin, access.CodeTOTPDisabled}] = scenario{arrange: beginOwn}
	out[scenarioKey{begin, access.CodeSSOOnly}] = scenario{opts: totpOn, arrange: func(t *testing.T, e *env) *http.Request {
		r := beginOwn(t, e)
		e.keepDormant(t, "alice@home")
		return r
	}}

	// enrolment begins alice's enrolment through the Service, under a
	// session with an old record sealed under old when it is set.
	type enrolment struct {
		cookie       *http.Cookie
		ticket       string
		secret, prev []byte
	}
	enrolOf := func(t *testing.T, e *env, old *sealed.Sealer) enrolment {
		cookie := e.aliceSession(t)
		var prev []byte
		if old != nil {
			prev = e.giveTOTP(t, "alice@home", old)
		}
		en, err := e.svc.BeginTOTP(t.Context(), account.Client{}, e.principal(t, cookie))
		if err != nil {
			t.Fatalf("BeginTOTP: %v", err)
		}
		u, err := url.Parse(en.URI.Reveal())
		if err != nil {
			t.Fatalf("the enrolment URI does not parse: %v", err)
		}
		secret, err := unpaddedBase32.DecodeString(u.Query().Get("secret"))
		if err != nil {
			t.Fatalf("the URI's secret is not RFC 4648 base32: %v", err)
		}
		return enrolment{cookie: cookie, ticket: en.Ticket.Reveal(), secret: secret, prev: prev}
	}
	post := func(t *testing.T, e *env, en enrolment, in TOTPFinishRequest) *http.Request {
		in.Ticket = cmp.Or(in.Ticket, en.ticket)
		return e.post(t, finishRoute, jsonBody(t, in), en.cookie)
	}
	right := func(t *testing.T, e *env) *http.Request {
		en := enrolOf(t, e, nil)
		return post(t, e, en, TOTPFinishRequest{Code: codeNow(en.secret)})
	}
	out[scenarioKey{finishRoute, access.CodeSessionExpired}] = scenario{opts: with(totpOn, vanishes), arrange: right}
	out[scenarioKey{finishRoute, access.CodeForbidden}] = scenario{opts: totpOn, arrange: func(t *testing.T, e *env) *http.Request {
		r := right(t, e)
		noPassword(t, e)
		return r
	}}
	out[scenarioKey{finishRoute, access.CodeRateLimited}] = scenario{opts: with(totpOn, trustLimits), arrange: func(t *testing.T, e *env) *http.Request {
		en := enrolOf(t, e, e.sealer)
		e.spendAccount(t, "alice@home")
		return post(t, e, en, TOTPFinishRequest{Code: codeNow(en.secret), CurrentCode: codeNow(en.prev)})
	}}
	out[scenarioKey{finishRoute, access.CodeBusy}] = scenario{opts: totpOn, arrange: func(t *testing.T, e *env) *http.Request {
		r := right(t, e)
		e.holdBudget(t)
		return r
	}}
	out[scenarioKey{finishRoute, access.CodeAccountsUnavailable}] = closing(totpOn, right)
	out[scenarioKey{finishRoute, access.CodeInvalidBody}] = scenario{opts: totpOn, arrange: func(t *testing.T, e *env) *http.Request {
		return post(t, e, enrolOf(t, e, nil), TOTPFinishRequest{Code: "abc"})
	}}
	out[scenarioKey{finishRoute, access.CodeTokenInvalid}] = scenario{opts: totpOn, arrange: func(t *testing.T, e *env) *http.Request {
		return post(t, e, enrolOf(t, e, nil), TOTPFinishRequest{Ticket: "not-a-ticket", Code: "123456"})
	}}
	out[scenarioKey{finishRoute, access.CodeCodeInvalid}] = scenario{opts: totpOn, arrange: func(t *testing.T, e *env) *http.Request {
		en := enrolOf(t, e, nil)
		return post(t, e, en, TOTPFinishRequest{Code: wrongCode(en.secret)})
	}}
	out[scenarioKey{finishRoute, access.CodeSecondFactorUnavailable}] = scenario{opts: totpOn, arrange: func(t *testing.T, e *env) *http.Request {
		en := enrolOf(t, e, sealed.NewEphemeral())
		return post(t, e, en, TOTPFinishRequest{Code: codeNow(en.secret), CurrentCode: codeNow(en.prev)})
	}}
	off := &atomic.Bool{}
	out[scenarioKey{finishRoute, access.CodeTOTPDisabled}] = scenario{opts: with(totpOn, flag(off, func(r *account.Rules) { r.DisableTOTP = true })), arrange: func(t *testing.T, e *env) *http.Request {
		r := right(t, e)
		off.Store(true)
		return r
	}}
	out[scenarioKey{finishRoute, access.CodeSSOOnly}] = scenario{opts: totpOn, arrange: func(t *testing.T, e *env) *http.Request {
		r := right(t, e)
		e.keepDormant(t, "alice@home")
		return r
	}}
}

func addTOTPRemoveScenarios(out map[scenarioKey]scenario) {
	const route = "authTOTPRemove"
	removeWith := func(t *testing.T, e *env, body string) *http.Request {
		cookie := e.aliceSession(t)
		e.giveTOTP(t, "alice@home", e.sealer)
		return e.post(t, route, body, cookie)
	}
	byCode := func(t *testing.T, e *env) *http.Request {
		cookie := e.recentSession(t, "alice@home")
		secret := e.giveTOTP(t, "alice@home", e.sealer)
		return e.post(t, route, proofBody(t, SecondFactorProof{Code: codeNow(secret)}), cookie)
	}
	out[scenarioKey{route, access.CodeSessionExpired}] = scenario{opts: with(totpOn, vanishes), arrange: byCode}
	out[scenarioKey{route, access.CodeRecentAuthRequired}] = scenario{opts: with(totpOn, envOptions{rules: func(r *account.Rules) { r.DisableTOTP = true }}), arrange: func(t *testing.T, e *env) *http.Request {
		e.createUser(t, "alice@home", userRights)
		e.giveTOTP(t, "alice@home", e.sealer)
		return e.post(t, route, "", e.staleSession(t, "alice@home"))
	}}
	out[scenarioKey{route, access.CodeAccountsUnavailable}] = closing(totpOn, byCode)
	out[scenarioKey{route, access.CodeLastMethod}] = scenario{opts: with(totpOn, envOptions{rules: func(r *account.Rules) { r.RequireSecondFactor, r.HTTPSOrigin = true, testOrigin }}), arrange: byCode}
	out[scenarioKey{route, access.CodeNotFound}] = scenario{opts: totpOn, arrange: func(t *testing.T, e *env) *http.Request {
		return e.post(t, route, proofBody(t, SecondFactorProof{Code: "123456"}), e.aliceSession(t))
	}}
	out[scenarioKey{route, access.CodeInvalidBody}] = scenario{opts: totpOn, arrange: func(t *testing.T, e *env) *http.Request {
		return removeWith(t, e, "{}")
	}}
}

// addRecoveryCodeScenarios reach authRecoveryCodeRegenerate's own codes;
// addProofScenarios reaches its proof's.
func addRecoveryCodeScenarios(out map[scenarioKey]scenario) {
	const route = "authRecoveryCodeRegenerate"
	byCode := func(t *testing.T, e *env) *http.Request {
		cookie := e.recentSession(t, "alice@home")
		secret := e.giveTOTP(t, "alice@home", e.sealer)
		e.giveRecoveryCode(t, "alice@home")
		return e.post(t, route, proofBody(t, SecondFactorProof{Code: codeNow(secret)}), cookie)
	}
	out[scenarioKey{route, access.CodeSessionExpired}] = scenario{opts: with(totpOn, vanishes), arrange: byCode}
	out[scenarioKey{route, access.CodeSSOOnly}] = scenario{opts: totpOn, arrange: func(t *testing.T, e *env) *http.Request {
		r := byCode(t, e)
		e.keepDormant(t, "alice@home")
		return r
	}}
	out[scenarioKey{route, access.CodeBusy}] = scenario{opts: totpOn, arrange: func(t *testing.T, e *env) *http.Request {
		r := byCode(t, e)
		e.holdBudget(t)
		return r
	}}
	out[scenarioKey{route, access.CodeAccountsUnavailable}] = closing(totpOn, byCode)
	out[scenarioKey{route, access.CodeNotFound}] = scenario{opts: totpOn, arrange: func(t *testing.T, e *env) *http.Request {
		cookie := e.recentSession(t, "alice@home")
		secret := e.giveTOTP(t, "alice@home", e.sealer)
		return e.post(t, route, proofBody(t, SecondFactorProof{Code: codeNow(secret)}), cookie)
	}}
}

// addProofScenarios reach the proof verifier's codes on each route that
// takes a SecondFactorProof, each where its other scenarios
// do not already.
func addProofScenarios(out map[scenarioKey]scenario) {
	type held struct {
		cookie *http.Cookie
		dev    *accesstest.PasskeyDevice
		target int64 // a passkey of alice's other than dev's
		secret []byte
	}
	// hold is alice's recent session holding a passkey on dev, a spare
	// passkey, and a TOTP record sealed under sealer (e.sealer when nil).
	hold := func(t *testing.T, e *env, sealer *sealed.Sealer) held {
		dev := e.enrolFrom(t, e.recentSession(t, "alice@home"))
		cookie := e.storedSession(t, "alice@home", 0, 0) // the registration rotated the first
		devID := e.passkeyID(t, "alice@home")
		e.addPasskeyFor(t, "alice@home")
		var target int64
		creds, err := e.mem.PasskeysByUserID(t.Context(), e.user(t, "alice@home").ID)
		if err != nil {
			t.Fatalf("PasskeysByUserID: %v", err)
		}
		for i := range creds {
			if creds[i].ID != devID {
				target = creds[i].ID
			}
		}
		if sealer == nil {
			sealer = e.sealer
		}
		return held{cookie: cookie, dev: dev, target: target, secret: e.giveTOTP(t, "alice@home", sealer)}
	}
	routes := map[string]func(t *testing.T, e *env, h held, body string) *http.Request{
		"authTOTPRemove": func(t *testing.T, e *env, h held, body string) *http.Request {
			return e.post(t, "authTOTPRemove", body, h.cookie)
		},
		"authPasskeyRegisterBegin": func(t *testing.T, e *env, h held, body string) *http.Request {
			return e.post(t, "authPasskeyRegisterBegin", body, h.cookie)
		},
		"authPasskeyRemove": func(t *testing.T, e *env, h held, body string) *http.Request {
			return e.at(t, "authPasskeyRemove", strconv.FormatInt(h.target, 10), body, h.cookie)
		},
		"authRecoveryCodeRegenerate": func(t *testing.T, e *env, h held, body string) *http.Request {
			e.giveRecoveryCode(t, "alice@home")
			return e.post(t, "authRecoveryCodeRegenerate", body, h.cookie)
		},
	}
	base := with(passkeys, totpOn)
	cases := []struct {
		build  func(t *testing.T, e *env, h held) string // the proof body
		after  func(t *testing.T, e *env)                // runs once the body is built
		opts   envOptions
		sealer func() *sealed.Sealer
		code   errcode.Code
	}{
		{
			code: access.CodeRateLimited, opts: trustLimits,
			build: func(t *testing.T, _ *env, h held) string {
				return proofBody(t, SecondFactorProof{Code: codeNow(h.secret)})
			},
			after: func(t *testing.T, e *env) { e.spendAccount(t, "alice@home") },
		},
		{code: access.CodeInvalidBody, build: func(*testing.T, *env, held) string { return "{}" }},
		{code: access.CodeCodeInvalid, build: func(t *testing.T, _ *env, h held) string {
			return proofBody(t, SecondFactorProof{Code: wrongCode(h.secret)})
		}},
		{
			code: access.CodeSecondFactorUnavailable, sealer: sealed.NewEphemeral,
			build: func(t *testing.T, _ *env, h held) string {
				return proofBody(t, SecondFactorProof{Code: codeNow(h.secret)})
			},
		},
		{
			code: access.CodeTOTPDisabled, opts: envOptions{rules: func(r *account.Rules) { r.RequireSecondFactor, r.DisableTOTP, r.HTTPSOrigin = true, true, testOrigin }},
			build: func(t *testing.T, _ *env, h held) string {
				return proofBody(t, SecondFactorProof{Code: codeNow(h.secret)})
			},
		},
		{code: access.CodeCeremonyInvalid, build: func(t *testing.T, _ *env, _ held) string {
			return proofBody(t, SecondFactorProof{Ceremony: "not-a-ceremony", Assertion: json.RawMessage(`{}`)})
		}},
		{code: access.CodeAssertionFailed, build: func(t *testing.T, e *env, h held) string {
			pc, err := e.svc.StepUpPasskeyBegin(t.Context(), account.Client{Secure: true, Host: testRPID, Origin: testOriginOf(t)}, e.principal(t, h.cookie))
			if err != nil {
				t.Fatalf("StepUpPasskeyBegin: %v", err)
			}
			return proofBody(t, SecondFactorProof{Ceremony: pc.ID, Assertion: json.RawMessage(`{}`)})
		}},
		{code: access.CodeUnknownCredential, build: func(t *testing.T, e *env, h held) string {
			body := e.assertionProof(t, h.cookie, h.dev)
			creds, err := e.mem.PasskeysByUserID(t.Context(), e.user(t, "alice@home").ID)
			if err != nil {
				t.Fatalf("PasskeysByUserID: %v", err)
			}
			for i := range creds {
				if creds[i].ID != h.target {
					if err := e.mem.DeletePasskey(t.Context(), access.PasskeyRef{ID: creds[i].ID, UserID: creds[i].UserID}); err != nil {
						t.Fatalf("DeletePasskey: %v", err)
					}
				}
			}
			return body
		}},
		{
			code: access.CodePasskeysUnavailable, build: func(t *testing.T, e *env, h held) string { return e.assertionProof(t, h.cookie, h.dev) },
			after: func(_ *testing.T, e *env) { e.rp.Store(nil) },
		},
	}
	for route, request := range routes {
		for _, tc := range cases {
			key := scenarioKey{route, tc.code}
			if _, written := out[key]; written || route == "authTOTPRemove" && tc.code == access.CodeTOTPDisabled {
				continue
			}
			out[key] = scenario{opts: with(base, tc.opts), arrange: func(t *testing.T, e *env) *http.Request {
				var sealer *sealed.Sealer
				if tc.sealer != nil {
					sealer = tc.sealer()
				}
				h := hold(t, e, sealer)
				r := request(t, e, h, tc.build(t, e, h))
				if tc.after != nil {
					tc.after(t, e)
				}
				return r
			}}
		}
	}
}

// TestSetupCookie: the begin gives the browser a cookie of its own, which no
// script reads and no other site sends, and a page opened anew with it shows the
// same code. A copy of the session's cookie alone does not.
func TestSetupCookie(t *testing.T) {
	t.Parallel()
	e := newEnv(t, totpOn)
	session := e.aliceSession(t)
	begin := func(cookies ...*http.Cookie) (TOTPBeginResponse, []*http.Cookie) {
		t.Helper()
		w := do(e.route(t, "authTOTPBegin"), e.post(t, "authTOTPBegin", "", cookies...))
		var got TOTPBeginResponse
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &got) != nil {
			t.Fatalf("authTOTPBegin = %d %s", w.Code, w.Body)
		}
		return got, w.Result().Cookies()
	}
	first, set := begin(session)
	base := e.authn.Cookie()
	if len(set) != 1 {
		t.Fatalf("the begin set %d cookies, want the set-up cookie alone: %v", len(set), set)
	}
	setup := set[0]
	if setup.Name != base.CookieName()+"_setup" || !setup.HttpOnly || !setup.Secure || setup.SameSite != http.SameSiteStrictMode || setup.MaxAge != 600 || setup.Path != "/" || setup.Value == first.Ticket {
		t.Errorf("the set-up cookie = %+v, want __Host-, HttpOnly, Secure, Strict, ten minutes, and not the ticket", setup)
	}
	if !slices.Contains(base.Names(), setup.Name) {
		t.Errorf("Names() = %v, without %s", base.Names(), setup.Name)
	}
	if again, more := begin(session, &http.Cookie{Name: setup.Name, Value: setup.Value}); again.Text != first.Text || again.URI != first.URI || len(more) != 0 {
		t.Errorf("a page opened anew shows the same code: %t, and sets %d cookies; want the same and none", again.Text == first.Text, len(more))
	}
	if other, _ := begin(session); other.Text == first.Text {
		t.Error("the session's cookie alone is shown the code")
	}
	for name, cookie := range map[string]*http.Cookie{
		"authPendingTOTPBegin": cookieNamed(do(e.route(t, "authPendingTOTPBegin"), e.post(t, "authPendingTOTPBegin", jsonBody(t, TicketRequest{Ticket: e.recoveredTicket(t, "bob@home")}))), setup.Name),
		"authTOTPBegin":        cookieNamed(do(e.route(t, "authTOTPBegin"), e.post(t, "authTOTPBegin", "", session)), setup.Name),
	} {
		if cookie == nil || cookie.Value == "" || cookie.MaxAge != 600 {
			t.Errorf("%s sets %v, want the set-up cookie for ten minutes", name, cookie)
		}
	}
	// Without a session, as after one that ended before: account has nobody to
	// forget for, and the browser drops the name itself.
	if gone := cookieNamed(do(e.route(t, "authLogout"), e.post(t, "authLogout", "")), setup.Name); gone == nil || gone.MaxAge >= 0 || gone.Value != "" {
		t.Errorf("a sign-out sets %v, want the set-up cookie cleared", gone)
	}
}
