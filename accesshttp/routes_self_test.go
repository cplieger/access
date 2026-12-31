package accesshttp

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
	"github.com/cplieger/go/core/errcode"
	"github.com/cplieger/go/core/masked"
)

// decoded checks that w answered status and decodes its body as T.
func decoded[T any](t testing.TB, e *env, w *httptest.ResponseRecorder, status int) T {
	t.Helper()
	var v T
	if w.Code != status {
		t.Fatalf("status %d, errors %+v, want %d", w.Code, e.errs.all(), status)
	}
	if err := json.Unmarshal(w.Body.Bytes(), &v); err != nil {
		t.Fatalf("decode %q: %v", w.Body.String(), err)
	}
	return v
}

// requireStatus checks that w answered status.
func (e *env) requireStatus(t testing.TB, w *httptest.ResponseRecorder, status int) {
	t.Helper()
	if w.Code != status {
		t.Fatalf("status %d, errors %+v, want %d", w.Code, e.errs.all(), status)
	}
}

// requireRefused checks that w answered exactly one code.
func (e *env) requireRefused(t testing.TB, w *httptest.ResponseRecorder, code errcode.Code) access.Error {
	t.Helper()
	errs := e.errs.all()
	if len(errs) == 0 || errs[len(errs)-1].Code != code || w.Code != access.NewError(code, "", nil).Status {
		t.Fatalf("status %d, errors %+v, want %s", w.Code, errs, code)
	}
	return errs[len(errs)-1]
}

// authenticates reports whether cookie still authenticates a session.
func (e *env) authenticates(t testing.TB, cookie *http.Cookie) bool {
	t.Helper()
	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, testOrigin+"/", http.NoBody)
	r.AddCookie(&http.Cookie{Name: cookie.Name, Value: cookie.Value})
	_, err := e.authn.Authenticate(r)
	return err == nil
}

// requireRotated checks that w set a new session cookie for before's
// session, whose old cookie no longer authenticates, signed in by method
// when method is set, and a device cookie exactly when device is set.
func (e *env) requireRotated(t testing.TB, w *httptest.ResponseRecorder, old *http.Cookie, before access.Principal, method access.Method, device bool) {
	t.Helper()
	sessionName, deviceName := e.names()
	sc := cookieNamed(w, sessionName)
	if sc == nil || sc.Value == "" || sc.Value == old.Value {
		t.Fatalf("Set-Cookie %v, want a rotated session cookie", w.Result().Cookies())
	}
	p := e.principal(t, sc)
	if p.SessionID != before.SessionID || p.User.ID != before.User.ID || !p.IsSession() {
		t.Errorf("rotated cookie authenticates %+v, want session %s of user %d", p, before.SessionID, before.User.ID)
	}
	if method != "" && p.Method != method {
		t.Errorf("rotated session method %s, want %s", p.Method, method)
	}
	if e.authenticates(t, old) {
		t.Error("the cookie before the rotation still authenticates")
	}
	if d := cookieNamed(w, deviceName); (d != nil && d.Value != "") != device {
		t.Errorf("device Set-Cookie %v, want one: %v", d, device)
	}
}

func TestRouteAuthMe(t *testing.T) {
	t.Run("success", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		cookie := e.aliceSession(t)
		p := e.principal(t, cookie)
		me := decoded[MeResponse](t, e, do(e.route(t, "authMe"), e.post(t, "authMe", "", cookie)), http.StatusOK)
		want := CurrentSessionView{ID: p.SessionID, Method: access.MethodPassword, AuthTime: p.AuthTime, IdleDeadline: p.IdleDeadline, AbsoluteDeadline: p.AbsoluteDeadline}
		if !sameSessionView(me.Session, want) || me.User.Username != "alice@home" || !me.Methods.Password || me.CanLinkOIDC {
			t.Errorf("me %+v, want alice's password session %+v", me, want)
		}
	})
}

func sameSessionView(a, b CurrentSessionView) bool {
	return a.ID == b.ID && a.Method == b.Method && a.AuthTime.Equal(b.AuthTime) &&
		a.IdleDeadline.Equal(b.IdleDeadline) && a.AbsoluteDeadline.Equal(b.AbsoluteDeadline)
}

func TestRouteAuthProfile(t *testing.T) {
	t.Run("success", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		cookie := e.aliceSession(t)
		me := decoded[MeResponse](t, e, do(e.route(t, "authProfile"), e.post(t, "authProfile", jsonBody(t, ProfileRequest{DisplayName: "Alice A."}), cookie)), http.StatusOK)
		if me.User.DisplayName != "Alice A." || me.User.Username != "alice@home" || !me.Methods.Password {
			t.Errorf("me %+v, want alice named Alice A.", me)
		}
		if got := e.user(t, "alice@home").DisplayName; got != "Alice A." {
			t.Errorf("stored display name %q", got)
		}
	})
}

// passkeyReadFails fails every passkey read an Update's transaction makes.
type passkeyReadFails struct{ account.Store }

func (s passkeyReadFails) Update(ctx context.Context, fn func(account.Tx) error) error {
	return s.Store.Update(ctx, func(tx account.Tx) error { return fn(passkeyReadFailsTx{tx}) })
}

type passkeyReadFailsTx struct{ account.Tx }

func (passkeyReadFailsTx) PasskeysByUserID(context.Context, int64) ([]access.PasskeyCredential, error) {
	return nil, errors.New("passkey read failed")
}

// TestProfileViewReadFails: authProfile's view is read in the Update that
// sets the name, so a failed read answers 503 and leaves the name unset.
func TestProfileViewReadFails(t *testing.T) {
	e := newEnv(t, envOptions{edit: func(c *account.Config) { c.Store = passkeyReadFails{c.Store} }})
	cookie := e.aliceSession(t)
	w := do(e.route(t, "authProfile"), e.post(t, "authProfile", jsonBody(t, ProfileRequest{DisplayName: "Alice A."}), cookie))
	e.requireRefused(t, w, access.CodeAccountsUnavailable)
	if got := e.user(t, "alice@home").DisplayName; got != "" {
		t.Errorf("stored display name %q after the failed update, want it unchanged", got)
	}
}

// failureNames remembers the failure-record name account reads in a View,
// the HMAC a test cannot derive itself.
type failureNames struct {
	account.Store
	name string
	mu   sync.Mutex
}

func (s *failureNames) View(ctx context.Context, fn func(account.Tx) error) error {
	return s.Store.View(ctx, func(tx account.Tx) error { return fn(failureNamesTx{tx, s}) })
}

type failureNamesTx struct {
	account.Tx
	s *failureNames
}

func (t failureNamesTx) AuthFailure(ctx context.Context, ref account.FailureRef) (account.FailureCount, bool, error) {
	t.s.mu.Lock()
	t.s.name = ref.Name
	t.s.mu.Unlock()
	return t.Tx.AuthFailure(ctx, ref)
}

func (s *failureNames) last() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.name
}

// TestMethodReenableNotMounted: NIST SP 800-63B-4 sec. 3.2.2, a locked
// authenticator is usable again only once it is bound again, so no route
// unlocks one.
func TestMethodReenableNotMounted(t *testing.T) {
	e := newEnv(t, envOptions{})
	for _, rt := range e.h.Routes() {
		if strings.Contains(rt.Path, "/methods/") || strings.HasSuffix(rt.Path, "/reenable") {
			t.Errorf("route %s %s %s is mounted, want no route that unlocks a method", rt.Name, rt.Method, rt.Path)
		}
	}
}

// TestRebindEndsLockMounted: NIST SP 800-63B-4 sec. 3.2.2. authMe lists a
// lock until the method is bound again: a password change on a browser signed in
// already, which the lock does not reach, ends it.
func TestRebindEndsLockMounted(t *testing.T) {
	spy := &failureNames{}
	e := newEnv(t, envOptions{edit: func(c *account.Config) { spy.Store = c.Store; c.Store = spy }})
	e.createUser(t, "alice@home", userRights)
	b, login := newBrowser(t), e.route(t, "authLoginPassword")
	e.requireStatus(t, b.send(login, b.request(login, signInBody(t, "alice@home"))), http.StatusOK)
	e.meOf(t, b)
	lock := account.FailureCount{Count: account.FailureCap, Locked: true, LockedAt: time.Now().Add(-time.Hour)}
	lock.Name, lock.Method = spy.last(), access.MethodPassword
	if err := e.mem.PutAuthFailure(t.Context(), lock); err != nil {
		t.Fatalf("PutAuthFailure: %v", err)
	}
	if got := e.meOf(t, b).Methods.Locks; !slices.Equal(got, []access.Method{access.MethodPassword}) {
		t.Fatalf("locks %v before the change, want the seeded password lock", got)
	}
	set := e.route(t, "authPasswordSet")
	e.requireStatus(t, b.send(set, b.request(set, passwordSetBody(t, testPassword, newPassword))), http.StatusOK)
	if got := e.meOf(t, b).Methods.Locks; len(got) != 0 {
		t.Errorf("locks %v after the change, want none", got)
	}
}

func TestRouteAuthStepUpPassword(t *testing.T) {
	t.Run("success", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		cookie := e.aliceSession(t)
		w := do(e.route(t, "authStepUpPassword"), e.post(t, "authStepUpPassword", jsonBody(t, PasswordRequest{Password: testPassword}), cookie))
		e.requireStatus(t, w, http.StatusNoContent)
		if w.Body.Len() != 0 {
			t.Errorf("body %q, want none", w.Body.String())
		}
	})
}

func TestRouteAuthStepUpPasskeyBegin(t *testing.T) {
	t.Run("success", func(t *testing.T) {
		e := newEnv(t, passkeys)
		cookie := e.aliceSession(t)
		e.enrol(t, "alice@home")
		id, options := e.begin(t, "authStepUpPasskeyBegin", "", "", cookie)
		var opts struct {
			RPID  string            `json:"rpId"`
			Allow []json.RawMessage `json:"allowCredentials"`
		}
		if id == "" || json.Unmarshal(options, &opts) != nil || opts.RPID != testRPID || len(opts.Allow) != 1 {
			t.Errorf("ceremony %q options %s, want request options for %s allowing alice's one passkey", id, options, testRPID)
		}
	})
}

func TestRouteAuthStepUpPasskeyFinish(t *testing.T) {
	t.Run("success", func(t *testing.T) {
		e := newEnv(t, passkeys)
		cookie := e.aliceSession(t)
		w := do(e.route(t, "authStepUpPasskeyFinish"), e.stepUpFinish(t, cookie, e.enrol(t, "alice@home"), nil, nil))
		e.requireStatus(t, w, http.StatusNoContent)
	})
}

// TestStepUpCeremonyBoundMounted: a passkey step-up begun on one session
// cannot be finished on another session of the same user, so the
// challenge is bound to the operation that requested it (WebAuthn Level 3
// sec. 13.4.3). The other session is refused auth_ceremony_invalid and is
// not rotated.
func TestStepUpCeremonyBoundMounted(t *testing.T) {
	e := newEnv(t, passkeys)
	begun := e.aliceSession(t)
	other := e.sessionCookie(t, "alice@home")
	dev := e.enrol(t, "alice@home")
	id, options := e.begin(t, "authStepUpPasskeyBegin", "", "", begun)
	w := do(e.route(t, "authStepUpPasskeyFinish"), finish(e.route(t, "authStepUpPasskeyFinish"), id, dev.Assert(options), other))
	e.requireRefused(t, w, access.CodeCeremonyInvalid)
	if cookies := w.Result().Cookies(); len(cookies) != 0 {
		t.Errorf("Set-Cookie %v, want none", cookies)
	}
	if !e.authenticates(t, other) {
		t.Error("the other session no longer authenticates, want it untouched")
	}
}

// signsIn reports whether name signs in with password.
func (e *env) signsIn(t testing.TB, name, password string) bool {
	t.Helper()
	_, err := completed(e.svc.PasswordLogin(t.Context(), account.Client{Secure: true, Host: testRPID, Origin: testOriginOf(t)}, account.Credentials{Username: name, Password: masked.NewSecret(password)}))
	return err == nil
}

func TestRouteAuthPasswordSet(t *testing.T) {
	t.Run("success", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		cookie := e.aliceSession(t)
		// A change that issues no recovery code answers none.
		got := decoded[RecoveryCodeIssuedResponse](t, e, do(e.route(t, "authPasswordSet"), e.post(t, "authPasswordSet", passwordSetBody(t, testPassword, newPassword), cookie)), http.StatusOK)
		if got.RecoveryCode != "" {
			t.Errorf("recovery_code %q, want none for a changed password", got.RecoveryCode)
		}
		if !e.signsIn(t, "alice@home", newPassword) || e.signsIn(t, "alice@home", testPassword) {
			t.Error("after the change, want the new password to sign in and the old one refused")
		}
	})
}

// TestPasswordSetCurrentHTTP checks the current password through authPasswordSet.
func TestPasswordSetCurrentHTTP(t *testing.T) {
	send := func(e *env, cookie *http.Cookie, current string) *httptest.ResponseRecorder {
		return do(e.route(t, "authPasswordSet"), e.post(t, "authPasswordSet", passwordSetBody(t, current, newPassword), cookie))
	}
	t.Run("missing", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		cookie := e.aliceSession(t)
		before := e.user(t, "alice@home").PasswordHash
		if got := e.requireRefused(t, send(e, cookie, ""), access.CodeInvalidBody); got.Reason != ReasonCurrentPasswordRequired {
			t.Errorf("reason %q, want %s", got.Reason, ReasonCurrentPasswordRequired)
		}
		if !e.user(t, "alice@home").PasswordHash.Equal(before) {
			t.Error("the stored hash changed")
		}
	})
	t.Run("wrong", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		cookie := e.aliceSession(t)
		w := send(e, cookie, "not-"+testPassword)
		e.requireRefused(t, w, access.CodeInvalidCredentials)
		if len(w.Result().Cookies()) != 0 || !e.authenticates(t, cookie) || !e.signsIn(t, "alice@home", testPassword) {
			t.Errorf("cookies %v, want none, the session kept and the password unchanged", w.Result().Cookies())
		}
	})
	t.Run("right", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		cookie := e.aliceSession(t)
		before := e.principal(t, cookie)
		w := send(e, cookie, testPassword)
		e.requireStatus(t, w, http.StatusOK)
		e.requireRotated(t, w, cookie, before, "", true)
	})
	t.Run("first_password", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		cookie := e.aliceSession(t)
		u := e.user(t, "alice@home")
		u.PasswordHash = access.Hash{}
		if err := e.mem.UpdateUser(t.Context(), u); err != nil {
			t.Fatalf("UpdateUser: %v", err)
		}
		e.requireStatus(t, send(e, cookie, ""), http.StatusOK)
		if !e.signsIn(t, "alice@home", newPassword) {
			t.Error("the first password does not sign in")
		}
	})
}

func TestRouteAuthPasswordRemove(t *testing.T) {
	t.Run("success", func(t *testing.T) {
		e := newEnv(t, passkeys)
		cookie := e.aliceSession(t)
		e.enrol(t, "alice@home")
		e.requireStatus(t, do(e.route(t, "authPasswordRemove"), e.post(t, "authPasswordRemove", passwordRemoveBody(t, testPassword), cookie)), http.StatusNoContent)
		if !e.user(t, "alice@home").PasswordHash.IsZero() {
			t.Error("the password is still stored")
		}
	})
}

// TestPasswordRemoveCurrentHTTP checks the current password through
// authPasswordRemove, on a user holding a password and a passkey.
func TestPasswordRemoveCurrentHTTP(t *testing.T) {
	setup := func(t *testing.T) (*env, *http.Cookie) {
		e := newEnv(t, passkeys)
		cookie := e.aliceSession(t)
		e.enrol(t, "alice@home")
		return e, cookie
	}
	remove := func(t *testing.T, e *env, cookie *http.Cookie, current string) *httptest.ResponseRecorder {
		return do(e.route(t, "authPasswordRemove"), e.post(t, "authPasswordRemove", passwordRemoveBody(t, current), cookie))
	}
	t.Run("missing", func(t *testing.T) {
		e, cookie := setup(t)
		if got := e.requireRefused(t, remove(t, e, cookie, ""), access.CodeInvalidBody); fieldsText(got) != "current_password:required" {
			t.Errorf("fields %q, want current_password:required", fieldsText(got))
		}
		if e.user(t, "alice@home").PasswordHash.IsZero() {
			t.Fatal("the password was removed")
		}
		w := do(e.route(t, "authPasswordSet"), e.post(t, "authPasswordSet", passwordSetBody(t, "", newPassword), cookie))
		if got := e.requireRefused(t, w, access.CodeInvalidBody); got.Reason != ReasonCurrentPasswordRequired {
			t.Errorf("set after the refused removal: reason %q, want %s", got.Reason, ReasonCurrentPasswordRequired)
		}
	})
	t.Run("wrong", func(t *testing.T) {
		e, cookie := setup(t)
		e.requireRefused(t, remove(t, e, cookie, "not-"+testPassword), access.CodeInvalidCredentials)
		if !e.signsIn(t, "alice@home", testPassword) {
			t.Error("the password no longer signs in")
		}
	})
	t.Run("right", func(t *testing.T) {
		e, cookie := setup(t)
		before := e.principal(t, cookie)
		w := remove(t, e, cookie, testPassword)
		e.requireStatus(t, w, http.StatusNoContent)
		e.requireRotated(t, w, cookie, before, "", true)
		if e.signsIn(t, "alice@home", testPassword) {
			t.Error("the removed password still signs in")
		}
	})
}

func TestRouteAuthPasskeys(t *testing.T) {
	t.Run("success", func(t *testing.T) {
		e := newEnv(t, passkeys)
		cookie := e.aliceSession(t)
		e.enrol(t, "alice@home")
		stored, err := e.mem.PasskeysByUserID(t.Context(), e.user(t, "alice@home").ID)
		if err != nil || len(stored) != 1 {
			t.Fatalf("PasskeysByUserID = %d, %v", len(stored), err)
		}
		views := decoded[[]PasskeyView](t, e, do(e.route(t, "authPasskeys"), e.post(t, "authPasskeys", "", cookie)), http.StatusOK)
		if want := passkeyView(&account.Passkey{Credential: stored[0]}); len(views) != 1 || views[0].ID != want.ID || views[0].Name != want.Name || views[0].RPID != testRPID || !views[0].CreatedAt.Equal(want.CreatedAt) {
			t.Errorf("passkeys %+v, want alice's one %+v", views, want)
		}
	})
}

// TestPasskeyViewRPID: each listed passkey carries the RP ID it was
// registered against, a stale one's included.
func TestPasskeyViewRPID(t *testing.T) {
	e := newEnv(t, passkeys)
	cookie := e.aliceSession(t)
	e.enrol(t, "alice@home")
	stale := &access.PasskeyCredential{
		UserID: e.user(t, "alice@home").ID, CredentialID: []byte("stale-credential"), PublicKey: []byte("key"),
		RPID: "old.example.com", Name: "old", CreatedAt: time.Now(),
	}
	if err := e.mem.CreatePasskey(t.Context(), stale); err != nil {
		t.Fatalf("CreatePasskey: %v", err)
	}
	views := decoded[[]PasskeyView](t, e, do(e.route(t, "authPasskeys"), e.post(t, "authPasskeys", "", cookie)), http.StatusOK)
	var enrolledRP, staleRP string
	for _, v := range views {
		if v.Name == "old" {
			staleRP = v.RPID
		} else {
			enrolledRP = v.RPID
		}
	}
	if len(views) != 2 || enrolledRP != testRPID || staleRP != "old.example.com" {
		t.Errorf("passkeys %+v, want the enrolled one under %s and the stale one under old.example.com", views, testRPID)
	}
}

func TestRouteAuthPasskeyRegisterBegin(t *testing.T) {
	t.Run("success", func(t *testing.T) {
		e := newEnv(t, passkeys)
		id, options := e.begin(t, "authPasskeyRegisterBegin", "", "", e.aliceSession(t))
		var opts struct {
			RP struct{ ID string } `json:"rp"`
		}
		if id == "" || json.Unmarshal(options, &opts) != nil || opts.RP.ID != testRPID {
			t.Errorf("ceremony %q options %s, want creation options for %s", id, options, testRPID)
		}
	})
}

func TestRouteAuthPasskeyRegisterFinish(t *testing.T) {
	t.Run("success", func(t *testing.T) {
		e := newEnv(t, passkeys)
		cookie := e.aliceSession(t)
		got := decoded[PasskeyRegisteredResponse](t, e, do(e.route(t, "authPasskeyRegisterFinish"), e.registerFinish(t, cookie, nil, nil, nil)), http.StatusOK)
		view := got.Passkey
		if got.RecoveryCode != "" {
			t.Errorf("recovery_code %q, want none: alice holds no second factor", got.RecoveryCode)
		}
		if id := e.passkeyID(t, "alice@home"); view.ID != Number(id) || view.RPID != testRPID || view.Name == "" {
			t.Errorf("view %+v, want the stored passkey %d under %s", view, id, testRPID)
		}
	})
}

func TestRouteAuthPasskeyRename(t *testing.T) {
	t.Run("success", func(t *testing.T) {
		e := newEnv(t, passkeys)
		cookie := e.aliceSession(t)
		e.enrol(t, "alice@home")
		id := e.passkeyID(t, "alice@home")
		e.requireStatus(t, do(e.route(t, "authPasskeyRename"), e.at(t, "authPasskeyRename", strconv.FormatInt(id, 10), jsonBody(t, NameRequest{Name: "laptop"}), cookie)), http.StatusNoContent)
		creds, err := e.mem.PasskeysByUserID(t.Context(), e.user(t, "alice@home").ID)
		if err != nil || len(creds) != 1 || creds[0].Name != "laptop" {
			t.Errorf("stored passkeys %+v, %v; want one named laptop", creds, err)
		}
	})
}

func TestRouteAuthPasskeyRemove(t *testing.T) {
	t.Run("success", func(t *testing.T) {
		e := newEnv(t, passkeys)
		cookie := e.aliceSession(t)
		e.enrol(t, "alice@home")
		id := e.passkeyID(t, "alice@home")
		e.requireStatus(t, do(e.route(t, "authPasskeyRemove"), e.at(t, "authPasskeyRemove", strconv.FormatInt(id, 10), "", cookie)), http.StatusNoContent)
		if creds, err := e.mem.PasskeysByUserID(t.Context(), e.user(t, "alice@home").ID); err != nil || len(creds) != 0 {
			t.Errorf("stored passkeys %+v, %v; want none", creds, err)
		}
	})
}

// signalsBody is the Signal API payloads in their member names: WebAuthn
// L3 §5.1.10.3 AllAcceptedCredentialsOptions and WebAuthn L3 §5.1.10.4
// CurrentUserDetailsOptions.
type signalsBody struct {
	CurrentUserDetails struct {
		RPID string `json:"rpId"`
		Name string `json:"name"`
	} `json:"currentUserDetails"`
	AllAcceptedCredentials struct {
		RPID string   `json:"rpId"`
		IDs  []string `json:"allAcceptedCredentialIds"`
	} `json:"allAcceptedCredentials"`
}

// signalsOf answers body as every user's signals.
type signalsOf struct {
	accountAPI
	body json.RawMessage
}

func (s signalsOf) WebAuthnSignals(context.Context, access.Principal) (json.RawMessage, error) {
	return s.body, nil
}

func TestRouteAuthWebAuthnSignals(t *testing.T) {
	t.Run("success", func(t *testing.T) {
		e := newEnv(t, passkeys)
		cookie := e.aliceSession(t)
		e.enrol(t, "alice@home")
		sig := decoded[signalsBody](t, e, do(e.route(t, "authWebAuthnSignals"), e.post(t, "authWebAuthnSignals", "", cookie)), http.StatusOK)
		if sig.CurrentUserDetails.RPID != testRPID || sig.CurrentUserDetails.Name != "alice@home" || sig.AllAcceptedCredentials.RPID != testRPID || len(sig.AllAcceptedCredentials.IDs) != 1 {
			t.Errorf("signals %+v, want alice's details and her one credential under %s", sig, testRPID)
		}
	})
	// The payloads are the passkey engine's encoding: the route sends its
	// bytes as they are, members in the engine's order.
	t.Run("the_engine_bytes_unchanged", func(t *testing.T) {
		body := json.RawMessage(`{"allAcceptedCredentials":{"rpId":"app.example.com","userId":"aGFuZGxl","allAcceptedCredentialIds":[]},"currentUserDetails":{"rpId":"app.example.com","userId":"aGFuZGxl","name":"alice","displayName":"Alice \u0026 Bob"}}`)
		e := newEnv(t, envOptions{wrap: func(_ *env, s *account.Service) accountAPI { return signalsOf{accountAPI: s, body: body} }})
		cookie := e.aliceSession(t)
		w := do(e.route(t, "authWebAuthnSignals"), e.post(t, "authWebAuthnSignals", "", cookie))
		if got := w.Body.String(); w.Code != http.StatusOK || got != string(body)+"\n" {
			t.Errorf("answer %d %s, want 200 and the engine's bytes %s", w.Code, got, body)
		}
	})
}

func TestRouteAuthSessions(t *testing.T) {
	t.Run("success", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		cookie := e.aliceSession(t)
		other := e.sessionCookie(t, "alice@home")
		views := decoded[[]SessionView](t, e, do(e.route(t, "authSessions"), e.post(t, "authSessions", "", cookie)), http.StatusOK)
		current := map[string]bool{}
		for _, v := range views {
			current[v.ID] = v.Current
		}
		if _, listed := current[e.sessionIDOf(t, other)]; len(views) != 2 || !listed || !current[e.sessionIDOf(t, cookie)] || current[e.sessionIDOf(t, other)] {
			t.Errorf("sessions %+v, want both of alice's with only the caller's current", views)
		}
	})
}

// TestSessionViewDeadlines: each listed session's deadlines are
// access.SessionDeadlines under Timeouts, a capped session's included, and
// the current one's equal authMe's.
func TestSessionViewDeadlines(t *testing.T) {
	e := newEnv(t, envOptions{})
	cookie := e.aliceSession(t)
	e.signedInNow(t, "alice@home")
	_, hash := access.GenerateSessionToken()
	now := time.Now().Truncate(time.Millisecond)
	capped := &access.Session{
		ID: "c0ffee00c0ffee00c0ffee00c0ffee00", UserID: e.user(t, "alice@home").ID, TokenHash: hash, AuthMethod: access.MethodPassword,
		CreatedAt: now, LastActivity: now, AuthTime: now, IdleCap: 10 * time.Minute, AbsoluteCap: time.Hour,
	}
	if err := e.mem.CreateSession(t.Context(), capped); err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	views := decoded[[]SessionView](t, e, do(e.route(t, "authSessions"), e.post(t, "authSessions", "", cookie)), http.StatusOK)
	stored, err := e.mem.SessionsByUserID(t.Context(), e.user(t, "alice@home").ID)
	if err != nil || len(stored) != 3 {
		t.Fatalf("SessionsByUserID = %d, %v; want 3", len(stored), err)
	}
	byID := map[string]SessionView{}
	for _, v := range views {
		byID[v.ID] = v
	}
	for i := range stored {
		s := &stored[i]
		idle, absolute := access.SessionDeadlines(s, e.authn.Timeouts())
		v, ok := byID[s.ID]
		if !ok || !v.IdleDeadline.Equal(idle) || !v.AbsoluteDeadline.Equal(absolute) {
			t.Errorf("session %s (caps %v/%v): view %+v, want deadlines %v and %v", s.ID, s.IdleCap, s.AbsoluteCap, v, idle, absolute)
		}
	}
	me := decoded[MeResponse](t, e, do(e.route(t, "authMe"), e.post(t, "authMe", "", cookie)), http.StatusOK)
	cur := byID[me.Session.ID]
	if !cur.Current || !cur.IdleDeadline.Equal(me.Session.IdleDeadline) || !cur.AbsoluteDeadline.Equal(me.Session.AbsoluteDeadline) {
		t.Errorf("current row %+v, want authMe's deadlines %+v", cur, me.Session)
	}
}

func TestRouteAuthSessionRename(t *testing.T) {
	t.Run("success", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		cookie := e.aliceSession(t)
		id := e.sessionIDOf(t, cookie)
		e.requireStatus(t, do(e.route(t, "authSessionRename"), e.at(t, "authSessionRename", id, jsonBody(t, NameRequest{Name: "laptop"}), cookie)), http.StatusNoContent)
		stored, err := e.mem.SessionsByUserID(t.Context(), e.user(t, "alice@home").ID)
		if err != nil || len(stored) != 1 || stored[0].Label != "laptop" {
			t.Errorf("stored sessions %+v, %v; want one labelled laptop", stored, err)
		}
	})
}

func TestRouteAuthSessionRevoke(t *testing.T) {
	t.Run("other@home", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		cookie := e.aliceSession(t)
		other := e.sessionCookie(t, "alice@home")
		w := do(e.route(t, "authSessionRevoke"), e.at(t, "authSessionRevoke", e.sessionIDOf(t, other), "", cookie))
		e.requireStatus(t, w, http.StatusNoContent)
		if len(w.Result().Cookies()) != 0 || e.authenticates(t, other) || !e.authenticates(t, cookie) {
			t.Errorf("cookies %v; want none set, the other session ended and the caller's kept", w.Result().Cookies())
		}
	})
	t.Run("own@home", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		cookie := e.aliceSession(t)
		w := do(e.route(t, "authSessionRevoke"), e.at(t, "authSessionRevoke", e.sessionIDOf(t, cookie), "", cookie))
		e.requireStatus(t, w, http.StatusNoContent)
		e.requireCleared(t, w)
		if e.authenticates(t, cookie) {
			t.Error("the revoked session still authenticates")
		}
	})
}

func TestRouteAuthSessionsRevokeOthers(t *testing.T) {
	t.Run("success", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		cookie := e.aliceSession(t)
		other := e.sessionCookie(t, "alice@home")
		e.requireStatus(t, do(e.route(t, "authSessionsRevokeOthers"), e.post(t, "authSessionsRevokeOthers", "", cookie)), http.StatusNoContent)
		if e.authenticates(t, other) || !e.authenticates(t, cookie) {
			t.Error("want the other session ended and the caller's kept")
		}
	})
}

// browserIDOf is the browser the session of cookie was signed in on.
func (e *env) browserIDOf(t testing.TB, cookie *http.Cookie) string {
	t.Helper()
	sess, found, err := e.mem.SessionByHash(t.Context(), access.SessionHash(cookie.Value))
	if err != nil || !found || sess.BrowserID == "" {
		t.Fatalf("SessionByHash = %+v, %t, %v; want a session of a browser", sess, found, err)
	}
	return sess.BrowserID
}

func TestRouteAuthBrowsers(t *testing.T) {
	e := newEnv(t, envOptions{})
	cookie := e.aliceSession(t)
	other := e.sessionCookie(t, "alice@home")
	here, there := e.browserIDOf(t, cookie), e.browserIDOf(t, other)
	views := decoded[[]BrowserView](t, e, do(e.route(t, "authBrowsers"), e.post(t, "authBrowsers", "", cookie)), http.StatusOK)
	got := map[string]bool{}
	for _, v := range views {
		if !v.SignedIn || v.FirstUsed.IsZero() || v.LastUsed.IsZero() {
			t.Errorf("browser %+v, want it signed in, with both times", v)
		}
		got[v.ID] = v.Current
	}
	if want := map[string]bool{here: true, there: false}; !maps.Equal(got, want) {
		t.Errorf("browsers and which is the current one = %v, want %v", got, want)
	}
	for _, v := range decoded[[]SessionView](t, e, do(e.route(t, "authSessions"), e.post(t, "authSessions", "", cookie)), http.StatusOK) {
		if v.Current != (v.BrowserID == here) || !v.Current && v.BrowserID != there {
			t.Errorf("session %+v, want the ID of the browser it is on", v)
		}
	}
}

func TestRouteAuthBrowserForget(t *testing.T) {
	t.Run("other@home", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		cookie := e.aliceSession(t)
		other := e.sessionCookie(t, "alice@home")
		w := do(e.route(t, "authBrowserForget"), e.at(t, "authBrowserForget", e.browserIDOf(t, other), "", cookie))
		e.requireStatus(t, w, http.StatusNoContent)
		if len(w.Result().Cookies()) != 0 || e.authenticates(t, other) || !e.authenticates(t, cookie) {
			t.Errorf("cookies %v; want none set, the other browser signed out and the caller's kept", w.Result().Cookies())
		}
	})
	t.Run("own@home", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		cookie := e.aliceSession(t)
		w := do(e.route(t, "authBrowserForget"), e.at(t, "authBrowserForget", e.browserIDOf(t, cookie), "", cookie))
		e.requireStatus(t, w, http.StatusNoContent)
		e.requireCleared(t, w)
		if e.authenticates(t, cookie) {
			t.Error("the forgotten browser's session still authenticates")
		}
	})
}

func TestRouteAuthBrowsersForgetOthers(t *testing.T) {
	e := newEnv(t, envOptions{})
	cookie := e.aliceSession(t)
	other := e.sessionCookie(t, "alice@home")
	e.requireStatus(t, do(e.route(t, "authBrowsersForgetOthers"), e.post(t, "authBrowsersForgetOthers", "", cookie)), http.StatusNoContent)
	if e.authenticates(t, other) || !e.authenticates(t, cookie) {
		t.Error("want the other session ended and the caller's kept")
	}
	if views := decoded[[]BrowserView](t, e, do(e.route(t, "authBrowsers"), e.post(t, "authBrowsers", "", cookie)), http.StatusOK); len(views) != 1 || !views[0].Current {
		t.Errorf("browsers %+v, want the caller's alone", views)
	}
}

// The standard's rule 4.7 over HTTP: alice reads what happened on her account,
// and of the admin who did it no more than that it was one.
func TestRouteAuthActivity(t *testing.T) {
	e := newEnv(t, envOptions{})
	root := e.rootSession(t)
	login := e.route(t, "authLoginPassword")
	in := e.post(t, "authLoginPassword", signInBody(t, "alice@home"))
	in.Header.Set("User-Agent", "Firefox")
	signedIn := do(login, in)
	e.requireStatus(t, signedIn, http.StatusOK)
	sessionName, _ := e.names()
	alice := cookieNamed(signedIn, sessionName)
	id := e.user(t, "alice@home").ID
	w := do(e.route(t, "authAdminUserUpdate"), e.at(t, "authAdminUserUpdate", strconv.FormatInt(id, 10), jsonBody(t, UserUpdateRequest{Rights: &[]string{"read"}}), root))
	if w.Code >= http.StatusBadRequest {
		t.Fatalf("the admin's change answered %d, errors %+v", w.Code, e.errs.all())
	}
	view := decoded[ActivityView](t, e, do(e.route(t, "authActivity"), e.post(t, "authActivity", "", alice)), http.StatusOK)
	kinds := map[string]ActivityEntryView{}
	for _, v := range view.Entries {
		kinds[v.Kind] = v
	}
	if v := kinds["signed_in"]; v.By != "" || v.IP == "" || v.UserAgent != "Firefox" {
		t.Errorf("her sign-in = %+v, want it with its address and browser, by nobody signed in yet", v)
	}
	if v := kinds["rights_changed"]; v.By != account.ByAdmin || v.IP != "" || v.UserAgent != "" || v.Label != "" {
		t.Errorf("the admin's change = %+v, want it by an admin and nothing more of them", v)
	}
	if view.FailedTries == nil || len(view.FailedTries) != 0 {
		t.Errorf("failed_tries = %#v, want []", view.FailedTries)
	}
}

// mintKey mints a key for name out of band.
func (e *env) mintKey(t testing.TB, name string, in account.NewKey) account.CreatedKey {
	t.Helper()
	created, err := e.svc.CreateAPIKey(t.Context(), account.OutOfBand("test"), e.user(t, name).ID, in)
	if err != nil {
		t.Fatalf("CreateAPIKey(%s): %v", name, err)
	}
	return created
}

// withBearer is r carrying key as its Bearer credential.
func withBearer(r *http.Request, key masked.Secret) *http.Request {
	r.Header.Set("Authorization", "Bearer "+key.Reveal())
	return r
}

func TestRouteAuthKeys(t *testing.T) {
	t.Run("success", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		cookie := e.aliceSession(t)
		e.createUser(t, "bob@home", userRights)
		own := e.mintKey(t, "alice@home", account.NewKey{Label: "ci", Rights: []string{"read"}})
		e.mintKey(t, "bob@home", account.NewKey{Label: "bob's", Rights: []string{"read"}})
		views := decoded[[]KeyView](t, e, do(e.route(t, "authKeys"), e.post(t, "authKeys", "", cookie)), http.StatusOK)
		if want := keyView(&own.Key, nil, "", time.Now()); len(views) != 1 || views[0].ID != want.ID || views[0].Label != "ci" || views[0].Username != "" || views[0].Prefix != want.Prefix {
			t.Errorf("keys %+v, want alice's one %+v with no username", views, want)
		}
	})
}

func TestRouteAuthKeyCreate(t *testing.T) {
	t.Run("success", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		cookie := e.aliceSession(t)
		created := decoded[KeyCreatedResponse](t, e, do(e.route(t, "authKeyCreate"), e.post(t, "authKeyCreate", jsonBody(t, NewKeyRequest{Label: "ci", Rights: plainRights, ExpiresInDays: 2}), cookie)), http.StatusCreated)
		keys, err := e.mem.ListAPIKeysByUserID(t.Context(), e.user(t, "alice@home").ID)
		if err != nil || len(keys) != 1 {
			t.Fatalf("stored keys %d, %v; want one", len(keys), err)
		}
		d := created.Details
		if d.ID != Number(keys[0].ID) || d.Label != "ci" || d.UserID != Number(keys[0].UserID) || !d.ExpiresAt.Equal(keys[0].ExpiresAt) || time.Until(d.ExpiresAt).Round(time.Hour) != 48*time.Hour {
			t.Errorf("details %+v, want the stored key expiring in 2 days", d)
		}
		if d.Prefix != keys[0].KeyPrefix || d.Suffix != keys[0].KeySuffix || !d.CreatedAt.Equal(keys[0].CreatedAt) || d.Username != "" {
			t.Errorf("details %+v, want the stored key's prefix, suffix and creation time with no username", d)
		}
	})
}

// TestRouteAuthKeyCreateLabel: a label is required and unique among the
// user's unexpired keys, compared after NFC and case folding.
func TestRouteAuthKeyCreateLabel(t *testing.T) {
	t.Run("empty", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		cookie := e.aliceSession(t)
		w := do(e.route(t, "authKeyCreate"), e.post(t, "authKeyCreate", keyBody(t, "", "read"), cookie))
		if got := e.requireRefused(t, w, access.CodeInvalidBody); got.Reason != "label_empty" {
			t.Errorf("reason %q, want label_empty", got.Reason)
		}
		if keys, _ := e.mem.ListAPIKeysByUserID(t.Context(), e.user(t, "alice@home").ID); len(keys) != 0 {
			t.Errorf("stored keys %d, want none", len(keys))
		}
	})
	t.Run("taken", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		cookie := e.aliceSession(t)
		e.mintKey(t, "alice@home", account.NewKey{Label: "Agent", Rights: []string{"read"}})
		w := do(e.route(t, "authKeyCreate"), e.post(t, "authKeyCreate", keyBody(t, "agent", "read"), cookie))
		if got := e.requireRefused(t, w, access.CodeKeyLabelTaken); w.Code != http.StatusConflict || got.Reason != "" {
			t.Errorf("status %d reason %q, want 409 with no reason", w.Code, got.Reason)
		}
		if keys, _ := e.mem.ListAPIKeysByUserID(t.Context(), e.user(t, "alice@home").ID); len(keys) != 1 {
			t.Errorf("stored keys %d, want the first one only", len(keys))
		}
	})
}

func TestRouteAuthKeyRename(t *testing.T) {
	rename := func(t *testing.T, e *env, id int64, name string, cookie *http.Cookie) *httptest.ResponseRecorder {
		t.Helper()
		return do(e.route(t, "authKeyRename"), e.at(t, "authKeyRename", strconv.FormatInt(id, 10), jsonBody(t, NameRequest{Name: name}), cookie))
	}
	t.Run("success", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		cookie := e.aliceSession(t)
		key := e.mintKey(t, "alice@home", account.NewKey{Label: "ci", Rights: []string{"read"}})
		e.requireStatus(t, rename(t, e, key.Key.ID, "deploy", cookie), http.StatusNoContent)
		views := decoded[[]KeyView](t, e, do(e.route(t, "authKeys"), e.post(t, "authKeys", "", cookie)), http.StatusOK)
		if len(views) != 1 || views[0].ID != Number(key.Key.ID) || views[0].Label != "deploy" {
			t.Errorf("keys %+v, want key %d labelled deploy", views, key.Key.ID)
		}
	})
	t.Run("empty", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		cookie := e.aliceSession(t)
		key := e.mintKey(t, "alice@home", account.NewKey{Label: "ci", Rights: []string{"read"}})
		if got := e.requireRefused(t, rename(t, e, key.Key.ID, "", cookie), access.CodeInvalidBody); got.Reason != "label_empty" {
			t.Errorf("reason %q, want label_empty", got.Reason)
		}
	})
	t.Run("taken", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		cookie := e.aliceSession(t)
		e.mintKey(t, "alice@home", account.NewKey{Label: "Agent", Rights: []string{"read"}})
		key := e.mintKey(t, "alice@home", account.NewKey{Label: "ci", Rights: []string{"read"}})
		w := rename(t, e, key.Key.ID, "agent", cookie)
		if e.requireRefused(t, w, access.CodeKeyLabelTaken); w.Code != http.StatusConflict {
			t.Errorf("status %d, want 409", w.Code)
		}
	})
}

func TestRouteAuthKeyRotate(t *testing.T) {
	rotate := func(t *testing.T, e *env, id int64, cookie *http.Cookie) *httptest.ResponseRecorder {
		t.Helper()
		return do(e.route(t, "authKeyRotate"), e.at(t, "authKeyRotate", strconv.FormatInt(id, 10), "", cookie))
	}
	t.Run("success", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		cookie := e.aliceSession(t)
		old := e.mintKey(t, "alice@home", account.NewKey{Label: "ci", Rights: []string{"read"}})
		e.keyPrincipal(t, old.Plaintext)
		w := rotate(t, e, old.Key.ID, cookie)
		if strings.Contains(w.Body.String(), `"last_used_at"`) {
			t.Errorf("body %s carries last_used_at, want it absent until the new secret is used", w.Body)
		}
		rotated := decoded[KeyCreatedResponse](t, e, w, http.StatusOK)
		d := rotated.Details
		if rotated.Key == "" || rotated.Key == old.Plaintext.Reveal() {
			t.Fatalf("key %q, want a new plaintext", rotated.Key)
		}
		if d.ID != Number(old.Key.ID) || d.Label != "ci" || !d.CreatedAt.Equal(old.Key.CreatedAt) || d.Prefix == old.Key.KeyPrefix && d.Suffix == old.Key.KeySuffix {
			t.Errorf("details %+v, want key %d with its label and creation time and the new secret's display parts", d, old.Key.ID)
		}
		if until := time.Until(d.PreviousUntil).Round(time.Minute); until != time.Hour {
			t.Errorf("previous_until in %v, want the default overlap of 1h", until)
		}
		if p := e.keyPrincipal(t, old.Plaintext); p.KeyID != old.Key.ID {
			t.Errorf("the old secret authenticates key %d, want %d through the overlap", p.KeyID, old.Key.ID)
		}
		e.useKey(t, masked.NewSecret(rotated.Key))
		sessionName, _ := e.names()
		views := decoded[[]KeyView](t, e, do(e.route(t, "authKeys"), e.post(t, "authKeys", "", cookieNamed(w, sessionName))), http.StatusOK)
		if len(views) != 1 || !views[0].PreviousUntil.IsZero() || views[0].LastUsedAt.IsZero() {
			t.Errorf("keys %+v, want the one key used, with no previous_until once its new secret is used", views)
		}
	})
	t.Run("other_users_key", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		cookie := e.aliceSession(t)
		e.createUser(t, "bob@home", userRights)
		bobs := e.mintKey(t, "bob@home", account.NewKey{Label: "ci", Rights: []string{"read"}})
		e.requireRefused(t, rotate(t, e, bobs.Key.ID, cookie), access.CodeNotFound)
		if p := e.keyPrincipal(t, bobs.Plaintext); p.KeyID != bobs.Key.ID {
			t.Errorf("bob's secret authenticates key %d, want %d unrotated", p.KeyID, bobs.Key.ID)
		}
	})
	t.Run("guard_key_principal_refused", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		e.aliceSession(t)
		key := e.mintKey(t, "alice@home", account.NewKey{Label: "ci", Rights: []string{"read"}})
		r := withBearer(e.at(t, "authKeyRotate", strconv.FormatInt(key.Key.ID, 10), ""), key.Plaintext)
		e.requireRefused(t, do(e.route(t, "authKeyRotate"), r), access.CodePersonRequired)
	})
}

func TestRouteAuthKeyRevoke(t *testing.T) {
	t.Run("success", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		cookie := e.aliceSession(t)
		key := e.mintKey(t, "alice@home", account.NewKey{Label: "ci", Rights: []string{"read"}})
		e.requireStatus(t, do(e.route(t, "authKeyRevoke"), e.at(t, "authKeyRevoke", strconv.FormatInt(key.Key.ID, 10), "", cookie)), http.StatusNoContent)
		if keys, err := e.mem.ListAPIKeysByUserID(t.Context(), e.user(t, "alice@home").ID); err != nil || len(keys) != 0 {
			t.Errorf("stored keys %+v, %v; want none", keys, err)
		}
	})
}

// TestRotationSetsCookie: every rotating route sets the rotated session
// cookie in its own response, and the step-ups and credential changes the
// device cookie.
func TestRotationSetsCookie(t *testing.T) {
	cases := []struct {
		build  func(t *testing.T, e *env, cookie *http.Cookie) *http.Request
		name   string
		method access.Method
		device bool
	}{
		{name: "authStepUpPassword", method: access.MethodPassword, device: true, build: func(t *testing.T, e *env, c *http.Cookie) *http.Request {
			return e.post(t, "authStepUpPassword", jsonBody(t, PasswordRequest{Password: testPassword}), c)
		}},
		{name: "authStepUpPasskeyFinish", method: access.MethodPasskey, device: true, build: func(t *testing.T, e *env, c *http.Cookie) *http.Request {
			return e.stepUpFinish(t, c, e.enrol(t, "alice@home"), nil, nil)
		}},
		{name: "authPasswordSet", device: true, build: func(t *testing.T, e *env, c *http.Cookie) *http.Request {
			return e.post(t, "authPasswordSet", passwordSetBody(t, testPassword, newPassword), c)
		}},
		{name: "authPasswordRemove", device: true, build: func(t *testing.T, e *env, c *http.Cookie) *http.Request {
			e.enrol(t, "alice@home")
			return e.post(t, "authPasswordRemove", passwordRemoveBody(t, testPassword), c)
		}},
		{name: "authPasskeyRegisterFinish", build: func(t *testing.T, e *env, c *http.Cookie) *http.Request {
			return e.registerFinish(t, c, nil, nil, nil)
		}},
		{name: "authKeyCreate", build: func(t *testing.T, e *env, c *http.Cookie) *http.Request {
			return e.post(t, "authKeyCreate", keyBody(t, "ci", "read"), c)
		}},
		{name: "authKeyRotate", build: func(t *testing.T, e *env, c *http.Cookie) *http.Request {
			key := e.mintKey(t, "alice@home", account.NewKey{Label: "ci", Rights: []string{"read"}})
			return e.at(t, "authKeyRotate", strconv.FormatInt(key.Key.ID, 10), "", c)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, passkeys)
			cookie := e.aliceSession(t)
			before := e.principal(t, cookie)
			r := tc.build(t, e, cookie)
			w := do(e.route(t, tc.name), r)
			if w.Code/100 != 2 {
				t.Fatalf("status %d, errors %+v", w.Code, e.errs.all())
			}
			e.requireRotated(t, w, cookie, before, tc.method, tc.device)
		})
	}
}

// TestEverySpecServed: every spec row carries its handler.
func TestEverySpecServed(t *testing.T) {
	for i := range specs {
		if specs[i].serve == nil {
			t.Errorf("%s has no handler", specs[i].name)
		}
	}
}
