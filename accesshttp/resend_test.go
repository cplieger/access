package accesshttp

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
	"github.com/cplieger/go/core/masked"
)

// sendTwice serves name twice with the request req builds, as a client
// that resends after a lost answer does, and returns both answers.
func sendTwice(t *testing.T, e *env, name string, req func() *http.Request) (first, second *httptest.ResponseRecorder) {
	t.Helper()
	rt := e.route(t, name)
	return do(rt, req()), do(rt, req())
}

func keySecret(t *testing.T, w *httptest.ResponseRecorder) masked.Secret {
	t.Helper()
	var out KeyCreatedResponse
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || out.Key == "" {
		t.Fatalf("status %d body %s: no key", w.Code, w.Body)
	}
	return masked.NewSecret(out.Key)
}

// keyAuthenticates reports whether key is a credential the Authenticator
// grants now.
func (e *env) keyAuthenticates(t *testing.T, key masked.Secret) bool {
	t.Helper()
	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, testOrigin+"/", http.NoBody)
	_, err := e.authn.Authenticate(withBearer(r, key))
	return err == nil
}

// TestResendClasses holds one route of each resend class to what its
// Descriptor promises a client that sends the same write twice.
func TestResendClasses(t *testing.T) {
	t.Parallel()
	classOf := func(t *testing.T, e *env, name string) ResendClass {
		t.Helper()
		return e.route(t, name).Resend
	}
	t.Run("replaces_secret", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t, envOptions{})
		cookie := e.recentSession(t, "alice@home")
		key := e.mintKey(t, "alice@home", account.NewKey{Label: "ci", Rights: []string{"read"}})
		id := strconv.FormatInt(key.Key.ID, 10)
		rt := e.route(t, "authKeyRotate")
		session, _ := e.names()
		first := do(rt, e.at(t, "authKeyRotate", id, "", cookie))
		rotated := cookieNamed(first, session)
		if first.Code != http.StatusOK || rotated == nil {
			t.Fatalf("first status %d, cookie %v: want 200 and the session rotated", first.Code, rotated)
		}
		second := do(rt, e.at(t, "authKeyRotate", id, "", rotated))
		if second.Code != http.StatusOK {
			t.Fatalf("second status %d, want 200", second.Code)
		}
		if e.keyAuthenticates(t, keySecret(t, first)) {
			t.Error("the first rotation's secret still verifies after the second")
		}
		if !e.keyAuthenticates(t, keySecret(t, second)) {
			t.Error("the second rotation's secret does not verify")
		}
		if got := classOf(t, e, "authKeyRotate"); got != ResendReplacesSecret {
			t.Errorf("authKeyRotate Resend %q", got)
		}
	})
	t.Run("creates_revocable", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t, envOptions{})
		e.createUser(t, "alice@home", userRights)
		first, second := sendTwice(t, e, "authLoginPassword", func() *http.Request { return e.post(t, "authLoginPassword", signInBody(t, "alice@home")) })
		if first.Code != http.StatusOK || second.Code != http.StatusOK {
			t.Fatalf("statuses %d, %d, want 200 twice", first.Code, second.Code)
		}
		name, _ := e.names()
		a, b := cookieNamed(first, name), cookieNamed(second, name)
		if a == nil || b == nil || a.Value == b.Value {
			t.Fatalf("session cookies %v, %v: want two sessions", a, b)
		}
		if !e.authenticates(t, a) || !e.authenticates(t, b) {
			t.Error("each send's session does not authenticate")
		}
		sessions, err := e.svc.Sessions(t.Context(), e.principal(t, b))
		if err != nil || len(sessions) != 2 {
			t.Errorf("Sessions = %d, %v; want the two to list, each revocable", len(sessions), err)
		}
		if got := classOf(t, e, "authLoginPassword"); got != ResendCreatesRevocable {
			t.Errorf("authLoginPassword Resend %q", got)
		}
	})
	t.Run("single_use", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t, envOptions{totp: true})
		e.createUser(t, "alice@home", userRights)
		secret := e.giveTOTP(t, "alice@home", e.sealer)
		body := jsonBody(t, CodeRequest{Ticket: e.pendingTicket(t, "alice@home"), Code: codeNow(secret)})
		first, second := sendTwice(t, e, "authLoginCode", func() *http.Request { return e.post(t, "authLoginCode", body) })
		if first.Code != http.StatusOK {
			t.Fatalf("first status %d, want 200", first.Code)
		}
		if errs := e.errs.all(); second.Code != http.StatusUnauthorized || len(errs) == 0 || errs[len(errs)-1].Code != access.CodeTokenInvalid {
			t.Errorf("second status %d, errors %+v; want auth_token_invalid", second.Code, errs)
		}
		if got := second.Header().Values("Set-Cookie"); len(got) != 0 {
			t.Errorf("the refused resend set cookies %v", got)
		}
		if got := classOf(t, e, "authLoginCode"); got != ResendSingleUse {
			t.Errorf("authLoginCode Resend %q", got)
		}
	})
	// A change spends its current password: the resend carrying the first
	// answer's cookie is refused as a wrong password, and a change to the
	// current password is refused before it writes.
	t.Run("single_use_password_set", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t, envOptions{})
		c0 := e.aliceSession(t)
		rt := e.route(t, "authPasswordSet")
		name, _ := e.names()
		unchanged := do(rt, e.post(t, "authPasswordSet", passwordSetBody(t, testPassword, testPassword), c0))
		if got := e.requireRefused(t, unchanged, access.CodePasswordRejected); got.Reason != string(access.PasswordUnchanged) {
			t.Errorf("an unchanged password: reason %q, want %q", got.Reason, access.PasswordUnchanged)
		}
		body := passwordSetBody(t, testPassword, newPassword)
		w1 := do(rt, e.post(t, "authPasswordSet", body, c0))
		c1 := cookieNamed(w1, name)
		if w1.Code != http.StatusOK || c1 == nil {
			t.Fatalf("first status %d, cookie %v: want 200 and a rotated session", w1.Code, c1)
		}
		w2 := do(rt, e.post(t, "authPasswordSet", body, c1))
		e.requireRefused(t, w2, access.CodeInvalidCredentials)
		for what, w := range map[string]*httptest.ResponseRecorder{"unchanged": unchanged, "resend": w2} {
			if got := w.Header().Values("Set-Cookie"); len(got) != 0 {
				t.Errorf("the refused %s set cookies %v", what, got)
			}
		}
		if !e.authenticates(t, c1) {
			t.Error("the first change's session no longer authenticates")
		}
		if got := classOf(t, e, "authPasswordSet"); got != ResendSingleUse {
			t.Errorf("authPasswordSet Resend %q", got)
		}
	})
	t.Run("rotates_session", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t, envOptions{})
		c0 := e.aliceSession(t)
		rt := e.route(t, "authStepUpPassword")
		body := jsonBody(t, PasswordRequest{Password: testPassword})
		name, _ := e.names()
		w1 := do(rt, e.post(t, "authStepUpPassword", body, c0))
		c1 := cookieNamed(w1, name)
		if w1.Code != http.StatusNoContent || c1 == nil {
			t.Fatalf("first status %d, cookie %v: want 204 and a rotated session", w1.Code, c1)
		}
		w2 := do(rt, e.post(t, "authStepUpPassword", body, c1))
		c2 := cookieNamed(w2, name)
		if w2.Code != http.StatusNoContent || c2 == nil || c2.Value == c1.Value {
			t.Fatalf("second status %d, cookie %v: want 204 and a session rotated again", w2.Code, c2)
		}
		if e.authenticates(t, c0) || e.authenticates(t, c1) || !e.authenticates(t, c2) {
			t.Error("want only the last rotation's session to authenticate")
		}
		if got := classOf(t, e, "authStepUpPassword"); got != ResendRotatesSession {
			t.Errorf("authStepUpPassword Resend %q", got)
		}
	})
	t.Run("converging", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t, envOptions{})
		cookie := e.aliceSession(t)
		other := e.sessionCookie(t, "alice@home")
		id := e.sessionIDOf(t, other)
		first, second := sendTwice(t, e, "authSessionRevoke", func() *http.Request { return e.at(t, "authSessionRevoke", id, "", cookie) })
		if first.Code != http.StatusNoContent {
			t.Fatalf("first status %d, want 204", first.Code)
		}
		if errs := e.errs.all(); second.Code != http.StatusNotFound || len(errs) == 0 || errs[len(errs)-1].Code != access.CodeNotFound {
			t.Errorf("second status %d, errors %+v; want not_found", second.Code, errs)
		}
		if e.authenticates(t, other) || !e.authenticates(t, cookie) {
			t.Error("want the revoked session gone and the caller's kept")
		}
		if got := classOf(t, e, "authSessionRevoke"); got != ResendConverging {
			t.Errorf("authSessionRevoke Resend %q", got)
		}
	})
	// A key's label is unique among its user's unexpired keys, so a mint
	// resent with the same body is refused and leaves one key.
	t.Run("converging_key_mint", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t, envOptions{})
		cookie := e.recentSession(t, "alice@home")
		body := jsonBody(t, NewKeyRequest{Label: "ci", Rights: plainRights})
		rt := e.route(t, "authKeyCreate")
		session, _ := e.names()
		first := do(rt, e.post(t, "authKeyCreate", body, cookie))
		rotated := cookieNamed(first, session)
		if first.Code != http.StatusCreated || rotated == nil {
			t.Fatalf("first status %d, cookie %v: want 201 and the session rotated", first.Code, rotated)
		}
		second := do(rt, e.post(t, "authKeyCreate", body, rotated))
		if errs := e.errs.all(); second.Code != access.StatusOf(access.CodeKeyLabelTaken) || len(errs) == 0 || errs[len(errs)-1].Code != access.CodeKeyLabelTaken {
			t.Errorf("second status %d, errors %+v; want auth_key_label_taken", second.Code, errs)
		}
		keys, err := e.svc.APIKeys(t.Context(), e.principal(t, rotated))
		if err != nil || len(keys) != 1 {
			t.Errorf("APIKeys = %d, %v; want the one key", len(keys), err)
		}
		if got := classOf(t, e, "authKeyCreate"); got != ResendConverging {
			t.Errorf("authKeyCreate Resend %q", got)
		}
	})
	// An invite names an account no user holds yet, so a resend issues a
	// second invite the admin sees among the tokens.
	t.Run("creates_revocable_invite", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t, envOptions{})
		cookie := e.rootSession(t)
		body := jsonBody(t, InviteRequest{Username: "carol@home", Rights: plainRights})
		first, second := sendTwice(t, e, "authAdminInvite", func() *http.Request { return e.post(t, "authAdminInvite", body, cookie) })
		if first.Code != http.StatusCreated || second.Code != http.StatusCreated {
			t.Fatalf("statuses %d, %d, want 201 twice", first.Code, second.Code)
		}
		tokens, err := e.svc.Tokens(t.Context(), e.principal(t, cookie))
		if err != nil || len(tokens) != 2 {
			t.Errorf("Tokens = %d, %v; want both invites listed", len(tokens), err)
		}
		if got := classOf(t, e, "authAdminInvite"); got != ResendCreatesRevocable {
			t.Errorf("authAdminInvite Resend %q", got)
		}
	})
}
