package accesshttp

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
)

// readPending is the pending read b answers on e.
func (e *env) readPending(t *testing.T, b *browser) PendingLinkResponse {
	t.Helper()
	rt := e.route(t, "authOIDCPending")
	w := b.send(rt, get(rt, ""))
	var got PendingLinkResponse
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &got) != nil {
		t.Fatalf("pending read = %d %s, want 200 PendingLinkResponse", w.Code, w.Body.String())
	}
	return got
}

// confirmLanding runs the confirm start from b through idp back to the
// callback and answers the callback's response.
func (e *env) confirmLanding(t *testing.T, b *browser, idp *accesstest.IdP) *httptest.ResponseRecorder {
	t.Helper()
	rt := e.route(t, "authOIDCStartConfirm")
	w := b.send(rt, request(rt, attemptBody(t, b.attempt(t, e))))
	var out OIDCStartResponse
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &out) != nil {
		t.Fatalf("confirm start = %d %s, want 200 OIDCStartResponse", w.Code, w.Body.String())
	}
	return e.callback(t, b, authorize(t, idp, out.URL))
}

// TestOIDCConfirmRoute: OpenID Connect Core 1.0 §3.1.2.1 (prompt=login,
// max_age=0) on the mounted handler. The confirm start renews a pending
// identity's proof through the callback, which lands on SignInPath with
// oidc=confirmed and signs no one in; a link refuses a proof that is not
// fresh with confirm_required, keeping the pending cookie.
func TestOIDCConfirmRoute(t *testing.T) {
	notLinked := func(t *testing.T, o envOptions) (*env, *browser, *accesstest.IdP) {
		t.Helper()
		e := newEnv(t, o)
		idp := e.useIdP(t, accesstest.IdPOptions{}, nil)
		e.createUser(t, "root@home", access.RoleAdmin)
		b := e.signedInBrowser(t, "alice@home")
		if loc := location(t, e.signInFlow(t, b, idp, "")); loc != "/signin?oidc=not_linked" {
			t.Fatalf("Location %q, want not_linked", loc)
		}
		return e, b, idp
	}
	t.Run("confirms_then_links", func(t *testing.T) {
		e, b, idp := notLinked(t, envOptions{})
		shown := e.readPending(t, b)
		if shown.Fresh {
			t.Fatalf("pending %+v after a sign-in, want fresh false", shown)
		}
		rt := e.route(t, "authOIDCLinkPending")
		w := b.send(rt, request(rt, attemptBody(t, shown.Attempt)))
		if got := e.requireRefused(t, w, access.CodeOIDCFailed); got.Reason != ReasonConfirmRequired || cookieNamed(w, e.pendingCookieName()) != nil {
			t.Fatalf("a link before the confirm: %s/%s, want confirm_required with the pending cookie kept", got.Code, got.Reason)
		}
		sessionName, _ := e.names()
		w = e.confirmLanding(t, b, idp)
		if loc := location(t, w); loc != "/signin?oidc=confirmed" {
			t.Fatalf("confirm callback Location %q, want /signin?oidc=confirmed", loc)
		}
		if c := cookieNamed(w, e.pendingCookieName()); c == nil || c.MaxAge != 600 {
			t.Errorf("confirm callback pending cookie %v, want it sealed again for 10 minutes", c)
		}
		if c := cookieNamed(w, sessionName); c != nil {
			t.Errorf("confirm callback set the session cookie %v, want none", c)
		}
		if q := idp.Authorizations(); q[len(q)-1].Get("prompt") != "login" || q[len(q)-1].Get("max_age") != "0" {
			t.Errorf("confirm authorize request %v, want prompt=login and max_age=0", q[len(q)-1])
		}
		if got := e.readPending(t, b); !got.Fresh || got.Attempt != shown.Attempt {
			t.Fatalf("pending %+v after the confirm, want fresh true and the attempt %q kept", got, shown.Attempt)
		}
		w = b.send(rt, request(rt, attemptBody(t, shown.Attempt)))
		if w.Code != http.StatusOK || e.user(t, "alice@home").OIDC != idpIdentity(testIssuer) {
			t.Fatalf("a link after the confirm = %d %s, want alice linked", w.Code, w.Body.String())
		}
		e.requireLinkRotated(t, w, "alice@home")
	})
	t.Run("admin_link_needs_a_confirm", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		secret := e.issueForAdminLink(t, true)
		b := newBrowser(t, e.notLinkedCookie(t))
		rt := e.route(t, "authOIDCLinkByAdmin")
		body := jsonBody(t, PendingLinkByAdminRequest{Attempt: b.attempt(t, e), Username: "alice@home", TemporaryPassword: secret.Reveal()})
		w := b.send(rt, request(rt, body))
		if got := e.requireRefused(t, w, access.CodeOIDCFailed); got.Reason != ReasonConfirmRequired {
			t.Fatalf("an admin link before the confirm: %s/%s, want confirm_required", got.Code, got.Reason)
		}
		if loc := location(t, e.confirmLanding(t, b, e.idp)); loc != "/signin?oidc=confirmed" {
			t.Fatalf("confirm callback Location %q, want /signin?oidc=confirmed", loc)
		}
		if w := b.send(rt, request(rt, body)); w.Code != http.StatusOK || e.user(t, "alice@home").OIDC != idpIdentity(testIssuer) {
			t.Fatalf("the admin link after the confirm = %d %s, want alice linked", w.Code, w.Body.String())
		}
	})
	t.Run("other_provider_account", func(t *testing.T) {
		e, b, _ := notLinked(t, envOptions{})
		subject := "other-subject"
		other := e.useIdP(t, accesstest.IdPOptions{Subject: &subject}, nil)
		w := e.confirmLanding(t, b, other)
		if loc := location(t, w); loc != "/signin?auth_error=auth_invalid_credentials" {
			t.Errorf("confirm callback Location %q, want /signin?auth_error=auth_invalid_credentials", loc)
		}
		if c := cookieNamed(w, e.pendingCookieName()); c != nil {
			t.Errorf("pending cookie %v, want it kept", c)
		}
	})
	t.Run("not_admitted", func(t *testing.T) {
		var narrowed atomic.Bool
		e, b, idp := notLinked(t, envOptions{rules: func(r *account.Rules) {
			if narrowed.Load() {
				admitContractors(r)
			}
		}})
		narrowed.Store(true)
		w := e.confirmLanding(t, b, idp)
		if loc := location(t, w); loc != "/signin?auth_error=auth_forbidden" {
			t.Errorf("confirm callback Location %q, want /signin?auth_error=auth_forbidden", loc)
		}
		if c := cookieNamed(w, e.pendingCookieName()); c == nil || c.MaxAge >= 0 {
			t.Errorf("pending cookie %v, want it cleared", c)
		}
	})
	t.Run("silent_answer", func(t *testing.T) {
		e, b, _ := notLinked(t, envOptions{})
		stale := e.useIdP(t, accesstest.IdPOptions{AuthTimeOffset: -2 * time.Minute}, nil)
		w := e.confirmLanding(t, b, stale)
		if loc := location(t, w); loc != "/signin?auth_error=auth_oidc_failed" {
			t.Errorf("confirm callback Location %q, want /signin?auth_error=auth_oidc_failed", loc)
		}
		if got := e.readPending(t, b); got.Fresh {
			t.Errorf("pending %+v after a silent answer, want fresh false", got)
		}
	})
	t.Run("plain_refused", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		e.useIdP(t, accesstest.IdPOptions{}, nil)
		rt := e.route(t, "authOIDCStartConfirm")
		w := do(rt, requestAt(plainOrigin, rt.Path, rt, ""))
		e.requireRefused(t, w, access.CodeHTTPSRequired)
		if len(w.Result().Cookies()) != 0 || len(e.idp.Authorizations()) != 0 {
			t.Errorf("a plain confirm start set %v and reached the IdP %d times, want neither", w.Result().Cookies(), len(e.idp.Authorizations()))
		}
	})
}

// TestPendingLinkSessionMounted: RFC 9700 §4.7 (a response bound to the
// user agent session that made the request) through the mounted handler. A
// pending identity belongs to the browser session its callback ran in: a
// sign-out or a sign-in in that browser clears it, and a copy kept from
// before is refused beside another session, so the next person on a shared
// browser cannot read, confirm or link it.
func TestPendingLinkSessionMounted(t *testing.T) {
	// requireEnded fails unless w is not_found with the pending
	// cookie cleared.
	requireEnded := func(t *testing.T, e *env, what string, w *httptest.ResponseRecorder) {
		t.Helper()
		e.requireRefused(t, w, access.CodeNotFound)
		if pc := cookieNamed(w, e.pendingCookieName()); pc == nil || pc.MaxAge >= 0 {
			t.Errorf("%s left the pending cookie %v, want it cleared", what, pc)
		}
	}
	// signIn signs name in from b and fails unless the response cleared
	// the pending cookie.
	signIn := func(t *testing.T, e *env, b *browser, name string) {
		t.Helper()
		login := e.route(t, "authLoginPassword")
		w := b.send(login, request(login, jsonBody(t, LoginRequest{Username: name, Password: testPassword})))
		if w.Code != http.StatusOK {
			t.Fatalf("%s's sign-in = %d %s, want 200", name, w.Code, w.Body.String())
		}
		if pc := cookieNamed(w, e.pendingCookieName()); pc == nil || pc.MaxAge >= 0 {
			t.Errorf("%s's sign-in left the pending cookie %v, want it cleared", name, pc)
		}
	}
	// held is the pending cookie b sends, failing when it holds none.
	held := func(t *testing.T, e *env, b *browser) *http.Cookie {
		t.Helper()
		for _, c := range b.jar.Cookies(b.app) {
			if c.Name == e.pendingCookieName() {
				return c
			}
		}
		t.Fatal("the browser holds no pending cookie")
		return nil
	}
	t.Run("shared_browser", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		e.useIdP(t, accesstest.IdPOptions{}, nil)
		b := e.signedInBrowser(t, "alice@home")
		e.linkConfirmedIn(t, b)
		copied, shown := held(t, e, b), b.attempt(t, e)
		logout := e.route(t, "authLogout")
		if w := b.send(logout, request(logout, "")); w.Code != http.StatusNoContent {
			t.Fatalf("logout = %d %s, want 204", w.Code, w.Body.String())
		}
		e.createUser(t, "bob@home", access.RoleUser)
		signIn(t, e, b, "bob@home")
		pending := e.route(t, "authOIDCPending")
		r := get(pending, "")
		r.AddCookie(copied)
		if w := b.send(pending, r); w.Code != http.StatusNotFound {
			t.Errorf("bob's pending read of alice's identity = %d %s, want 404", w.Code, w.Body.String())
		}
		link := e.route(t, "authOIDCLinkPending")
		r = request(link, attemptBody(t, shown))
		r.AddCookie(copied)
		requireEnded(t, e, "bob's link of alice's confirmed identity", b.send(link, r))
		if !e.user(t, "bob@home").OIDC.IsZero() || !e.user(t, "alice@home").OIDC.IsZero() {
			t.Error("a refused link linked an account")
		}
	})
	t.Run("signed_in_and_out_after_a_signed_out_callback", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		e.useIdP(t, accesstest.IdPOptions{}, nil)
		e.createUser(t, "bob@home", access.RoleUser)
		b := newBrowser(t, e.notLinkedCookie(t))
		signIn(t, e, b, "bob@home")
		logout := e.route(t, "authLogout")
		w := b.send(logout, request(logout, ""))
		if w.Code != http.StatusNoContent {
			t.Fatalf("logout = %d %s, want 204", w.Code, w.Body.String())
		}
		if pc := cookieNamed(w, e.pendingCookieName()); pc == nil || pc.MaxAge >= 0 {
			t.Errorf("bob's sign-out left the pending cookie %v, want it cleared", pc)
		}
		pending := e.route(t, "authOIDCPending")
		e.requireRefused(t, b.send(pending, get(pending, "")), access.CodeNotFound)
	})
	t.Run("signed_in_after_the_callback", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		e.useIdP(t, accesstest.IdPOptions{}, nil)
		e.createUser(t, "alice@home", access.RoleUser)
		copied := e.confirmedCookie(t)
		shown := e.attemptOf(t, copied)
		b := newBrowser(t, copied)
		signIn(t, e, b, "alice@home")
		confirm := e.route(t, "authOIDCStartConfirm")
		r := request(confirm, attemptBody(t, shown))
		r.AddCookie(copied)
		requireEnded(t, e, "a confirm after the sign-in", b.send(confirm, r))
		if !e.user(t, "alice@home").OIDC.IsZero() {
			t.Error("alice was linked")
		}
	})
}
