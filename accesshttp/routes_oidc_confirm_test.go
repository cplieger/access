package accesshttp

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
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

// confirmLanding runs the confirm start for in from b through idp back to
// the callback and answers the callback's response.
func (e *env) confirmLanding(t *testing.T, b *browser, idp *accesstest.IdP, in PendingConfirmRequest) *httptest.ResponseRecorder {
	t.Helper()
	rt := e.route(t, "authOIDCStartConfirm")
	w := b.send(rt, request(rt, jsonBody(t, in)))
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
		e.createUser(t, "root", access.RoleAdmin)
		b := e.signedInBrowser(t, "alice")
		if loc := location(t, e.signInFlow(t, b, idp, "")); loc != "/signin?oidc=not_linked" {
			t.Fatalf("Location %q, want not_linked", loc)
		}
		return e, b, idp
	}
	t.Run("confirms_then_links", func(t *testing.T) {
		e, b, idp := notLinked(t, envOptions{})
		if got := e.readPending(t, b); got.Fresh {
			t.Fatalf("pending %+v after a sign-in, want fresh false", got)
		}
		rt := e.route(t, "authOIDCLinkPending")
		w := b.send(rt, request(rt, ""))
		if got := e.requireRefused(t, w, access.CodeOIDCFailed); got.Reason != ReasonConfirmRequired || cookieNamed(w, e.pendingCookieName()) != nil {
			t.Fatalf("a link before the confirm: %s/%s, want confirm_required with the pending cookie kept", got.Code, got.Reason)
		}
		sessionName, _ := e.names()
		w = e.confirmLanding(t, b, idp, confirmLink)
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
		if got := e.readPending(t, b); !got.Fresh {
			t.Fatalf("pending %+v after the confirm, want fresh true", got)
		}
		w = b.send(rt, request(rt, ""))
		if w.Code != http.StatusOK || e.user(t, "alice").OIDC != idpIdentity(testIssuer) {
			t.Fatalf("a link after the confirm = %d %s, want alice linked", w.Code, w.Body.String())
		}
		e.requireLinkRotated(t, w, "alice")
	})
	t.Run("admin_link_needs_a_confirm", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		secret := e.issueForAdminLink(t, true)
		b := newBrowser(t, e.notLinkedCookie(t))
		rt := e.route(t, "authOIDCLinkByAdmin")
		body := jsonBody(t, PendingLinkByAdminRequest{Username: "alice", TemporaryPassword: secret.Reveal()})
		w := b.send(rt, request(rt, body))
		if got := e.requireRefused(t, w, access.CodeOIDCFailed); got.Reason != ReasonConfirmRequired {
			t.Fatalf("an admin link before the confirm: %s/%s, want confirm_required", got.Code, got.Reason)
		}
		if loc := location(t, e.confirmLanding(t, b, e.idp, confirmAdminLink("alice"))); loc != "/signin?oidc=confirmed" {
			t.Fatalf("confirm callback Location %q, want /signin?oidc=confirmed", loc)
		}
		if w := b.send(rt, request(rt, body)); w.Code != http.StatusOK || e.user(t, "alice").OIDC != idpIdentity(testIssuer) {
			t.Fatalf("the admin link after the confirm = %d %s, want alice linked", w.Code, w.Body.String())
		}
	})
	t.Run("other_provider_account", func(t *testing.T) {
		e, b, _ := notLinked(t, envOptions{})
		subject := "other-subject"
		other := e.useIdP(t, accesstest.IdPOptions{Subject: &subject}, nil)
		w := e.confirmLanding(t, b, other, confirmLink)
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
		w := e.confirmLanding(t, b, idp, confirmLink)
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
		w := e.confirmLanding(t, b, stale, confirmLink)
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
		w := do(rt, requestAt(plainOrigin, rt.Path, rt, jsonBody(t, confirmCreate)))
		e.requireRefused(t, w, access.CodeHTTPSRequired)
		if len(w.Result().Cookies()) != 0 || len(e.idp.Authorizations()) != 0 {
			t.Errorf("a plain confirm start set %v and reached the IdP %d times, want neither", w.Result().Cookies(), len(e.idp.Authorizations()))
		}
	})
}

// TestOIDCConfirmIntent: the confirm start's body names the submit the
// renewed proof serves (OpenID Connect Core 1.0 §3.1.2.1 for the forced
// sign-in it starts). The body is refused field by field, a link's confirm
// needs a session, a link's proof serves only the session that started it,
// and an admin link's start answers every name alike (OWASP Authentication
// Cheat Sheet, "Authentication and Error Messages").
func TestOIDCConfirmIntent(t *testing.T) {
	rt := func(t *testing.T, e *env) Route { return e.route(t, "authOIDCStartConfirm") }
	noFlow := func(t *testing.T, e *env, w *httptest.ResponseRecorder) {
		t.Helper()
		if c := cookieNamed(w, e.flowCookieName()); c != nil {
			t.Errorf("a refused start set the flow cookie %v", c)
		}
	}
	t.Run("body_refusals", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		e.useIdP(t, accesstest.IdPOptions{}, nil)
		for name, tc := range map[string]struct{ body, reason string }{
			"no_intent":              {`{}`, "intent"},
			"unknown_intent":         {`{"intent":"admin"}`, "intent"},
			"admin_link_no_username": {`{"intent":"admin_link"}`, "username"},
			"link_with_username":     {`{"intent":"link","username":"alice"}`, "username"},
			"create_with_username":   {`{"intent":"create","username":"alice"}`, "username"},
		} {
			t.Run(name, func(t *testing.T) {
				r := request(rt(t, e), tc.body)
				r.AddCookie(e.notLinkedCookie(t))
				w := do(rt(t, e), r)
				if got := e.requireRefused(t, w, access.CodeBadRequest); got.Reason != tc.reason {
					t.Errorf("reason %q, want %q", got.Reason, tc.reason)
				}
				noFlow(t, e, w)
			})
		}
	})
	t.Run("link_needs_a_session", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		e.useIdP(t, accesstest.IdPOptions{}, nil)
		r := request(rt(t, e), jsonBody(t, confirmLink))
		r.AddCookie(e.notLinkedCookie(t))
		w := do(rt(t, e), r)
		e.requireRefused(t, w, access.CodeSessionRequired)
		noFlow(t, e, w)
	})
	t.Run("link_from_another_session", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		idp := e.useIdP(t, accesstest.IdPOptions{}, nil)
		b := e.signedInBrowser(t, "alice")
		if loc := location(t, e.signInFlow(t, b, idp, "")); loc != "/signin?oidc=not_linked" {
			t.Fatalf("Location %q, want not_linked", loc)
		}
		e.confirmInAs(t, b, confirmLink)
		e.createUser(t, "bob", access.RoleUser)
		b.jar.SetCookies(b.app, []*http.Cookie{e.sessionCookie(t, "bob")})
		link := e.route(t, "authOIDCLinkPending")
		w := b.send(link, request(link, ""))
		if got := e.requireRefused(t, w, access.CodeOIDCFailed); got.Reason != ReasonConfirmRequired || cookieNamed(w, e.pendingCookieName()) != nil {
			t.Fatalf("bob's link of the proof alice confirmed: %s/%s, want confirm_required with the pending cookie kept", got.Code, got.Reason)
		}
		if !e.user(t, "bob").OIDC.IsZero() || !e.user(t, "alice").OIDC.IsZero() {
			t.Error("a refused link linked an account")
		}
	})
	t.Run("admin_link_start_names_nothing", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		e.issueForAdminLink(t, true)
		e.createUser(t, "bob", access.RoleUser)
		start := func(name string) (int, []string) {
			r := request(rt(t, e), jsonBody(t, confirmAdminLink(name)))
			r.AddCookie(e.notLinkedCookie(t))
			w := do(rt(t, e), r)
			var cookies []string
			for _, c := range w.Result().Cookies() {
				cookies = append(cookies, c.Name+" "+strconv.Itoa(len(c.Value)))
			}
			return w.Code, cookies
		}
		wantCode, want := start("alice")
		if wantCode != http.StatusOK {
			t.Fatalf("the start for a name with a temporary password = %d, want 200", wantCode)
		}
		for _, name := range []string{"bob", "nobody"} {
			if code, got := start(name); code != wantCode || !slices.Equal(got, want) {
				t.Errorf("the start for %s = %d with cookies %v, want %d with %v", name, code, got, wantCode, want)
			}
		}
	})
}
