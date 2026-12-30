package accesshttp

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
	"github.com/cplieger/go/core/errcode"
)

// secureState is want as a secure request reads it: Secure, nothing HTTPS
// would add, registration off and the password bounds.
func secureState(want StateResponse) StateResponse {
	want.Secure, want.HTTPSRequired, want.SSO = true, []account.HTTPSFeature{}, account.SSONameAlongside
	want.Registration, want.PasswordLength = account.RegistrationNameOff, passwordBounds
	return want
}

// passwordBounds is the length every password route enforces, which every
// state answer publishes whatever the posture or transport.
var passwordBounds = PasswordLengthView{Min: access.PasswordMinLength, Max: access.PasswordMaxLength}

// TestStatePasswordLength: the state publishes the bounds a form checks
// early. They are read from the rule itself: the shortest and longest
// passwords it accepts (NIST SP 800-63B-4 §3.1.1.2 counts each Unicode code
// point as one character), so a state that drifted from the check is caught.
func TestStatePasswordLength(t *testing.T) {
	for _, plain := range []bool{false, true} {
		e := newEnv(t, envOptions{})
		origin := testOrigin
		if plain {
			origin = plainOrigin
		}
		rt := e.route(t, "authState")
		w := do(rt, requestAt(origin, rt.Path, rt, ""))
		var got StateResponse
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &got) != nil {
			t.Fatalf("plain %v: status %d body %q, want 200 StateResponse", plain, w.Code, w.Body.String())
		}
		b := got.PasswordLength
		if b.Min < 1 || b.Max < b.Min {
			t.Fatalf("plain %v: password_length %+v, want 1 <= min <= max", plain, b)
		}
		for _, tc := range []struct {
			runes int
			want  access.PasswordRejection
		}{{int(b.Min) - 1, access.PasswordTooShort}, {int(b.Min), ""}, {int(b.Max), ""}, {int(b.Max) + 1, access.PasswordTooLong}} {
			err := access.ValidatePasswordLength(strings.Repeat("é", tc.runes))
			pe, _ := errors.AsType[*access.PasswordError](err)
			if (tc.want == "") != (err == nil) || (pe != nil && pe.Reason != tc.want) {
				t.Errorf("plain %v: %d code points against password_length %+v = %v, want rejection %q", plain, tc.runes, b, err, tc.want)
			}
		}
	}
}

func TestRouteAuthState(t *testing.T) {
	read := func(t *testing.T, e *env) StateResponse {
		t.Helper()
		w := do(e.route(t, "authState"), e.post(t, "authState", ""))
		var got StateResponse
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &got) != nil {
			t.Fatalf("status %d body %q, want 200 StateResponse", w.Code, w.Body.String())
		}
		return got
	}
	t.Run("defaults", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		if got := read(t, e); !reflect.DeepEqual(got, secureState(StateResponse{SetupRequired: true})) {
			t.Errorf("state %+v, want setup required alone", got)
		}
		e.createUser(t, "alice@home", adminRights)
		if got := read(t, e); got.SetupRequired {
			t.Errorf("state %+v after the first user, want setup_required false", got)
		}
	})
	t.Run("setup_token", func(t *testing.T) {
		e := newEnv(t, envOptions{rules: func(r *account.Rules) { r.SetupTokenRequired = nil }})
		if got := read(t, e); !reflect.DeepEqual(got, secureState(StateResponse{SetupRequired: true, SetupTokenRequired: true})) {
			t.Errorf("state %+v, want the setup token asked", got)
		}
	})
	t.Run("configured", func(t *testing.T) {
		e := newEnv(t, passkeys)
		if got := read(t, e); !reflect.DeepEqual(got, secureState(StateResponse{SetupRequired: true, Passkeys: true})) {
			t.Errorf("state %+v, want passkeys on", got)
		}
	})
	t.Run("oidc_provider", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		e.useIdP(t, accesstest.IdPOptions{}, nil)
		if got := read(t, e); !reflect.DeepEqual(got, secureState(StateResponse{SetupRequired: true, OIDCProvider: "Authelia"})) {
			t.Errorf("state %+v, want the provider named", got)
		}
	})
}

func TestRouteAuthSetupPassword(t *testing.T) {
	t.Run("success", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		e.requireLoggedIn(t, do(e.route(t, "authSetupPassword"), e.post(t, "authSetupPassword", setupPasswordBody(t, ""))), "owner@home")
		if u := e.user(t, "owner@home"); !u.May(access.RightUsers) {
			t.Errorf("rights %s, want admin", u.Rights)
		}
	})
	t.Run("with_token", func(t *testing.T) {
		e := newEnv(t, tokenRequired)
		e.requireLoggedIn(t, do(e.route(t, "authSetupPassword"), e.post(t, "authSetupPassword", setupPasswordBody(t, e.setupToken(t)))), "owner@home")
	})
}

func TestRouteAuthLoginPassword(t *testing.T) {
	t.Run("success", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		e.createUser(t, "alice@home", userRights)
		e.requireLoggedIn(t, do(e.route(t, "authLoginPassword"), e.post(t, "authLoginPassword", signInBody(t, "alice@home"))), "alice@home")
	})
}

func TestRouteAuthLoginPasskeyBegin(t *testing.T) {
	t.Run("success", func(t *testing.T) {
		e := newEnv(t, passkeys)
		id, options := e.begin(t, "authLoginPasskeyBegin", "", "")
		var opts struct {
			RPID string `json:"rpId"`
		}
		if id == "" || json.Unmarshal(options, &opts) != nil || opts.RPID != testRPID {
			t.Errorf("ceremony %q options %s, want an ID and request options for %s", id, options, testRPID)
		}
	})
}

func TestRouteAuthLoginPasskeyFinish(t *testing.T) {
	t.Run("success", func(t *testing.T) {
		e := newEnv(t, passkeys)
		session := e.requireSignedIn(t, do(e.route(t, "authLoginPasskeyFinish"), e.loginFinish(t, nil)), "alice@home")
		if p := e.principal(t, session); p.Method != access.MethodPasskey {
			t.Errorf("principal method %s, want passkey", p.Method)
		}
	})
	t.Run("clone_warning", func(t *testing.T) {
		e := newEnv(t, passkeys)
		rt := e.route(t, "authLoginPasskeyFinish")
		var dev *accesstest.PasskeyDevice
		e.requireSignedIn(t, do(rt, e.loginFinish(t, func(d *accesstest.PasskeyDevice) { dev = d })), "alice@home")
		dev.SignCount = 0
		id, options := e.begin(t, "authLoginPasskeyBegin", "", "")
		w := do(rt, finish(rt, id, dev.Assert(options)))
		var resp PasskeySignedInResponse
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &resp) != nil || !resp.CloneWarning {
			t.Errorf("status %d body %q, want 200 with clone_warning for a regressed sign count", w.Code, w.Body.String())
		}
	})
}

func TestRouteAuthLogout(t *testing.T) {
	t.Run("success", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		e.createUser(t, "alice@home", userRights)
		session := e.sessionCookie(t, "alice@home")
		w := do(e.route(t, "authLogout"), e.post(t, "authLogout", "", session))
		if w.Code != http.StatusNoContent {
			t.Fatalf("status %d, want 204", w.Code)
		}
		e.requireCleared(t, w)
		if _, found, err := e.mem.SessionByHash(t.Context(), access.SessionHash(session.Value)); err != nil || found {
			t.Errorf("session still stored (%v, %v)", found, err)
		}
	})
	t.Run("no_cookie", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		w := do(e.route(t, "authLogout"), e.post(t, "authLogout", ""))
		if w.Code != http.StatusNoContent {
			t.Fatalf("status %d, want 204", w.Code)
		}
		e.requireCleared(t, w)
	})
	t.Run("refused_keeps_cookie", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		e.createUser(t, "alice@home", userRights)
		r := e.post(t, "authLogout", "", e.sessionCookie(t, "alice@home"))
		e.shutdown(t)
		if w := do(e.route(t, "authLogout"), r); w.Code != http.StatusServiceUnavailable || len(w.Result().Cookies()) != 0 {
			t.Errorf("status %d cookies %v, want 503 and no Set-Cookie", w.Code, w.Result().Cookies())
		}
	})
}

func TestRouteAuthInviteAcceptPassword(t *testing.T) {
	t.Run("success", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		e.requireLoggedIn(t, do(e.route(t, "authInviteAcceptPassword"), e.post(t, "authInviteAcceptPassword", inviteBody(t, e.invite(t), testPassword))), "invitee@home")
		if u := e.user(t, "invitee@home"); u.May(access.RightUsers) {
			t.Errorf("rights %s, want the invite's user", u.Rights)
		}
	})
	t.Run("single_owner", func(t *testing.T) {
		e := newEnv(t, envOptions{edit: func(c *account.Config) { c.Policy = account.SingleOwnerPolicy{} }})
		token, hash := access.GenerateOpaqueToken()
		if err := e.mem.CreateOneTimeToken(t.Context(), access.OneTimeToken{ID: "1a0e0000000000000000000000000001", Hash: hash, Purpose: access.PurposeInvite, Rights: userRights, Username: "invitee@home", CreatedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
			t.Fatalf("CreateOneTimeToken: %v", err)
		}
		w := do(e.route(t, "authInviteAcceptPassword"), e.post(t, "authInviteAcceptPassword", inviteBody(t, token, testPassword)))
		if errs := e.errs.all(); w.Code != http.StatusForbidden || len(errs) != 1 || errs[0].Code != access.CodeForbidden {
			t.Errorf("status %d errors %+v, want 403 auth_forbidden", w.Code, errs)
		}
	})
}

// finishCounting counts the WebAuthn finish calls that reach account.
type finishCounting struct {
	accountAPI
	calls atomic.Int32
}

func (f *finishCounting) PasskeyLoginFinish(ctx context.Context, c account.Client, id string, body io.Reader) (account.SignedIn, error) {
	f.calls.Add(1)
	return f.accountAPI.PasskeyLoginFinish(ctx, c, id, body)
}

func TestFinishBodyTooLarge(t *testing.T) {
	counting := &finishCounting{}
	e := newEnv(t, with(passkeys, envOptions{wrap: func(_ *env, s *account.Service) accountAPI { counting.accountAPI = s; return counting }}))
	e.createUser(t, "alice@home", userRights)
	tooLarge := []byte(longBody(access.MaxPasskeyResponseBytes + 1))
	for _, name := range []string{"authLoginPasskeyFinish"} {
		t.Run(name, func(t *testing.T) {
			before, calls := len(e.errs.all()), counting.calls.Load()
			w := do(e.route(t, name), finish(e.route(t, name), "any", tooLarge))
			errs := e.errs.all()[before:]
			if w.Code != http.StatusRequestEntityTooLarge || len(errs) != 1 || errs[0].Code != access.CodeBodyTooLarge {
				t.Errorf("status %d errors %+v, want 413 body_too_large", w.Code, errs)
			}
			if n := counting.calls.Load() - calls; n != 0 {
				t.Errorf("%d account calls, want none", n)
			}
		})
	}
	t.Run("ceremony_kept", func(t *testing.T) {
		dev := e.enrol(t, "alice@home")
		id, options := e.begin(t, "authLoginPasskeyBegin", "", "")
		rt := e.route(t, "authLoginPasskeyFinish")
		if w := do(rt, finish(rt, id, tooLarge)); w.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("overlong finish: status %d, want 413", w.Code)
		}
		e.requireSignedIn(t, do(rt, finish(rt, id, dev.Assert(options))), "alice@home")
	})
	t.Run("at_cap_reaches_account", func(t *testing.T) {
		calls := counting.calls.Load()
		rt := e.route(t, "authLoginPasskeyFinish")
		do(rt, finish(rt, "any", []byte(longObject(access.MaxPasskeyResponseBytes))))
		if n := counting.calls.Load() - calls; n != 1 {
			t.Errorf("%d account calls for a body at the cap, want one", n)
		}
	})
}

// tokenCounting counts the token-route calls that reach account.
type tokenCounting struct {
	accountAPI
	calls atomic.Int32
}

func (c *tokenCounting) SetupWithPassword(ctx context.Context, cl account.Client, in account.SetupPassword) (account.LoginResult, error) {
	c.calls.Add(1)
	return c.accountAPI.SetupWithPassword(ctx, cl, in)
}

func (c *tokenCounting) AcceptInvitePassword(ctx context.Context, cl account.Client, in account.AcceptInvite) (account.LoginResult, error) {
	c.calls.Add(1)
	return c.accountAPI.AcceptInvitePassword(ctx, cl, in)
}

func (c *tokenCounting) AcceptInvitePasskeyBegin(ctx context.Context, cl account.Client, token access.Secret) (account.PendingCeremony, error) {
	c.calls.Add(1)
	return c.accountAPI.AcceptInvitePasskeyBegin(ctx, cl, token)
}

func (c *tokenCounting) AcceptInviteOIDCBegin(ctx context.Context, cl account.Client, w http.ResponseWriter, r *http.Request, token access.Secret) (string, error) {
	c.calls.Add(1)
	return c.accountAPI.AcceptInviteOIDCBegin(ctx, cl, w, r, token)
}

func TestTokenOnlyInBody(t *testing.T) {
	counting := &tokenCounting{}
	e := newEnv(t, with(passkeys, tokenRequired, envOptions{wrap: func(_ *env, s *account.Service) accountAPI { counting.accountAPI = s; return counting }}))
	setupToken := e.setupToken(t)
	inviteToken := e.invite(t)
	bodies := map[string]string{
		"authSetupPassword":            setupPasswordBody(t, setupToken),
		"authInviteAcceptPassword":     inviteBody(t, inviteToken, testPassword),
		"authInviteAcceptPasskeyBegin": jsonBody(t, TokenRequest{Token: inviteToken.Reveal()}),
		"authInviteAcceptOIDC":         jsonBody(t, TokenRequest{Token: inviteToken.Reveal()}),
	}
	for _, rt := range e.h.Routes() {
		if !specNamed(t, rt.Name).tokenBody {
			continue
		}
		t.Run(rt.Name, func(t *testing.T) {
			body, ok := bodies[rt.Name]
			if !ok {
				t.Fatalf("no body for token route %s", rt.Name)
			}
			r := request(rt, body)
			r.URL.RawQuery = "token=" + setupToken
			before, calls := len(e.errs.all()), counting.calls.Load()
			w := do(rt, r)
			errs := e.errs.all()[before:]
			if w.Code != http.StatusBadRequest || len(errs) != 1 || errs[0].Code != access.CodeBadQuery || errs[0].Reason != "token_in_query" {
				t.Errorf("status %d errors %+v, want 400 bad_query token_in_query", w.Code, errs)
			}
			if n := counting.calls.Load() - calls; n != 0 {
				t.Errorf("%d account calls, want none", n)
			}
		})
	}
	t.Run("body_accepted", func(t *testing.T) {
		rt := e.route(t, "authInviteAcceptPassword")
		e.requireLoggedIn(t, do(rt, request(rt, bodies["authInviteAcceptPassword"])), "invitee@home")
	})
}

func TestRefusedAdmissionHashesNothing(t *testing.T) {
	// With the whole hash budget held, any hash or verify answers
	// auth_busy (the login_admitted row), so a refusal answered as itself
	// hashed nothing.
	cases := []struct {
		name    string
		opts    envOptions
		route   string
		body    func(t *testing.T, e *env) string
		refused bool
		want    errcode.Code
	}{
		{"login_rate_limited", limited, "authLoginPassword", func(t *testing.T, e *env) string { e.spendAttempt(t); return signInBody(t, "alice@home") }, true, access.CodeRateLimited},
		{"login_admitted", limited, "authLoginPassword", func(t *testing.T, _ *env) string { return signInBody(t, "alice@home") }, false, access.CodeBusy},
		{"setup_token_missing", tokenRequired, "authSetupPassword", func(t *testing.T, _ *env) string { return setupPasswordBody(t, "") }, true, access.CodeSetupTokenRequired},
		{"setup_rate_limited", limited, "authSetupPassword", func(t *testing.T, e *env) string { e.spendAttempt(t); return setupPasswordBody(t, "") }, true, access.CodeRateLimited},
		{"invite_token_invalid", envOptions{}, "authInviteAcceptPassword", func(t *testing.T, _ *env) string {
			return inviteBody(t, access.NewSecret("not-an-invite"), testPassword)
		}, true, access.CodeTokenInvalid},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, tc.opts)
			if tc.route == "authLoginPassword" {
				e.createUser(t, "alice@home", userRights)
			}
			body := tc.body(t, e)
			e.holdBudget(t)
			w := do(e.route(t, tc.route), e.post(t, tc.route, body))
			if errs := e.errs.all(); len(errs) != 1 || errs[0].Code != tc.want || w.Code != access.NewError(tc.want, "", nil).Status {
				t.Errorf("status %d errors %+v, want %s (refused: %t)", w.Code, errs, tc.want, tc.refused)
			}
		})
	}
}

func TestPasswordSignInSetsDeviceCookie(t *testing.T) {
	e := newEnv(t, trustLimits)
	e.createUser(t, "alice@home", userRights)
	rt := e.route(t, "authLoginPassword")
	w := do(rt, e.post(t, "authLoginPassword", signInBody(t, "alice@home")))
	e.requireLoggedIn(t, w, "alice@home")
	_, deviceName := e.names()
	device := cookieNamed(w, deviceName)
	if days180 := 180 * 24 * 60 * 60; device.MaxAge != days180 || !device.HttpOnly || device.SameSite != http.SameSiteLaxMode {
		t.Errorf("device cookie %+v, want HttpOnly, Lax, Max-Age %d", device, days180)
	}
	e.requireKnownBrowser(t, "alice@home", device)
}

func TestGoClientBodyRoundTrips(t *testing.T) {
	e := newEnv(t, envOptions{})
	e.createUser(t, "alice@home", userRights)
	body, err := json.Marshal(LoginRequest{Username: "alice@home", Password: testPassword})
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	e.requireLoggedIn(t, do(e.route(t, "authLoginPassword"), e.post(t, "authLoginPassword", string(body))), "alice@home")
}

// TestCredentialBodyContentType refuses a finish body that is not JSON
// before account reads it.
func TestCredentialBodyContentType(t *testing.T) {
	counting := &finishCounting{}
	e := newEnv(t, with(passkeys, envOptions{wrap: func(_ *env, s *account.Service) accountAPI { counting.accountAPI = s; return counting }}))
	rt := e.route(t, "authLoginPasskeyFinish")
	r := finish(rt, "any", []byte(`{}`))
	r.Header.Set("Content-Type", "text/plain")
	w := do(rt, r)
	if errs := e.errs.all(); w.Code != http.StatusUnsupportedMediaType || len(errs) != 1 || errs[0].Reason != "content_type" || counting.calls.Load() != 0 {
		t.Errorf("status %d errors %+v calls %d, want 415 content_type and no account call", w.Code, errs, counting.calls.Load())
	}
}
