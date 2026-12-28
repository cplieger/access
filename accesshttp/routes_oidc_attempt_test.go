package accesshttp

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
)

// TestPendingWriteNamesItsAttemptMounted: OWASP Transaction Authorization
// Cheat Sheet ("what you see is what you sign") on the mounted handler. A
// browser that went to the provider twice holds the newer attempt's cookie;
// each pending write naming the attempt a stale page read answers 404
// not_found, keeps the cookie and changes nothing, and the same write
// naming the attempt authOIDCPending answers now succeeds. A body without
// the attempt, or with an empty one, is refused by that member.
func TestPendingWriteNamesItsAttemptMounted(t *testing.T) {
	t.Parallel()
	// twice runs arrive in b twice and answers the attempt b read after
	// each, failing unless they differ.
	twice := func(t *testing.T, e *env, b *browser, arrive func()) (stale, current string) {
		t.Helper()
		arrive()
		stale = b.attempt(t, e)
		arrive()
		current = b.attempt(t, e)
		if stale == noAttempt || current == noAttempt || stale == current {
			t.Fatalf("attempts %q then %q, want two distinct ones", stale, current)
		}
		return stale, current
	}
	// refusedKept fails unless w is 404 not_found that left the
	// pending cookie as it was.
	refusedKept := func(t *testing.T, e *env, what string, w *httptest.ResponseRecorder) {
		t.Helper()
		e.requireRefused(t, w, access.CodeNotFound)
		if pc := cookieNamed(w, e.pendingCookieName()); pc != nil {
			t.Errorf("%s set the pending cookie %v, want the newer attempt's kept", what, pc)
		}
	}
	t.Run("confirm_start", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t, envOptions{})
		e.useIdP(t, accesstest.IdPOptions{}, nil)
		b := newBrowser(t)
		stale, current := twice(t, e, b, func() { e.notLinkedIn(t, b) })
		rt := e.route(t, "authOIDCStartConfirm")
		w := b.send(rt, request(rt, attemptBody(t, stale)))
		refusedKept(t, e, "a confirm of the stale attempt", w)
		if len(w.Result().Cookies()) != 0 {
			t.Errorf("a confirm of the stale attempt set %v, want no flow begun", w.Result().Cookies())
		}
		if w := b.send(rt, request(rt, attemptBody(t, current))); w.Code != http.StatusOK {
			t.Errorf("a confirm of the current attempt = %d %s, want 200", w.Code, w.Body.String())
		}
	})
	t.Run("create", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t, provisioning)
		e.useIdP(t, accesstest.IdPOptions{}, nil)
		e.createUser(t, accesstest.DefaultIdPEmail, access.RoleUser)
		b := newBrowser(t)
		stale, current := twice(t, e, b, func() { e.notLinkedIn(t, b) })
		rt := e.route(t, "authOIDCCreatePending")
		refusedKept(t, e, "a creation from the stale attempt", b.send(rt, request(rt, jsonBody(t, PendingCreateRequest{Attempt: stale, Username: "carol@home"}))))
		if _, found, err := e.mem.UserByUsername(t.Context(), "carol@home"); err != nil || found {
			t.Fatalf("carol stored %t, %v; want no account from the stale attempt", found, err)
		}
		w := b.send(rt, request(rt, jsonBody(t, PendingCreateRequest{Attempt: current, Username: "carol@home"})))
		if w.Code != http.StatusOK || e.user(t, "carol@home").OIDC != idpIdentity(testIssuer) {
			t.Errorf("a creation from the current attempt = %d %s, want carol created and linked", w.Code, w.Body.String())
		}
	})
	t.Run("admin_link", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t, envOptions{})
		secret := e.issueForAdminLink(t, true)
		b := newBrowser(t)
		stale, current := twice(t, e, b, func() { e.notLinkedIn(t, b); e.confirmIn(t, b) })
		rt := e.route(t, "authOIDCLinkByAdmin")
		body := func(attempt string) string {
			return jsonBody(t, PendingLinkByAdminRequest{Attempt: attempt, Username: "alice@home", TemporaryPassword: secret.Reveal()})
		}
		refusedKept(t, e, "an admin link of the stale attempt", b.send(rt, request(rt, body(stale))))
		if !e.user(t, "alice@home").OIDC.IsZero() {
			t.Fatal("the stale attempt linked alice")
		}
		if w := b.send(rt, request(rt, body(current))); w.Code != http.StatusOK || e.user(t, "alice@home").OIDC != idpIdentity(testIssuer) {
			t.Errorf("an admin link of the current attempt = %d %s, want alice linked with the temporary password unspent by the refusal", w.Code, w.Body.String())
		}
	})
	t.Run("link", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t, envOptions{})
		e.useIdP(t, accesstest.IdPOptions{}, nil)
		b := e.signedInBrowser(t, "alice@home")
		stale, current := twice(t, e, b, func() { e.linkConfirmedIn(t, b) })
		rt := e.route(t, "authOIDCLinkPending")
		refusedKept(t, e, "a link of the stale attempt", b.send(rt, request(rt, attemptBody(t, stale))))
		if !e.user(t, "alice@home").OIDC.IsZero() {
			t.Fatal("the stale attempt linked alice")
		}
		if w := b.send(rt, request(rt, attemptBody(t, current))); w.Code != http.StatusOK || e.user(t, "alice@home").OIDC != idpIdentity(testIssuer) {
			t.Errorf("a link of the current attempt = %d %s, want alice linked", w.Code, w.Body.String())
		}
	})
	t.Run("confirm_keeps_the_attempt", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t, envOptions{})
		e.useIdP(t, accesstest.IdPOptions{}, nil)
		b := newBrowser(t)
		e.notLinkedIn(t, b)
		read := b.attempt(t, e)
		e.confirmIn(t, b)
		if got := b.attempt(t, e); got != read {
			t.Errorf("the attempt after the confirm is %q, want %q kept", got, read)
		}
	})
	t.Run("member_required", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t, envOptions{})
		e.useIdP(t, accesstest.IdPOptions{}, nil)
		b := e.signedInBrowser(t, "alice@home")
		e.notLinkedIn(t, b)
		for _, c := range []struct{ route, body string }{
			{"authOIDCStartConfirm", `{}`},
			{"authOIDCStartConfirm", `{"attempt":""}`},
			{"authOIDCLinkPending", `{}`},
			{"authOIDCLinkPending", `{"attempt":""}`},
			{"authOIDCCreatePending", `{"username":"carol@home"}`},
			{"authOIDCCreatePending", `{"attempt":"","username":"carol@home"}`},
			{"authOIDCLinkByAdmin", `{"username":"alice@home","temporary_password":"AAAA-AAAA-AAAA-AAAA"}`},
			{"authOIDCLinkByAdmin", `{"attempt":"","username":"alice@home","temporary_password":"AAAA-AAAA-AAAA-AAAA"}`},
		} {
			rt := e.route(t, c.route)
			w := b.send(rt, request(rt, c.body))
			if got := e.requireRefused(t, w, access.CodeInvalidBody); fieldsText(got) != "attempt:required" {
				t.Errorf("%s %s: fields %q, want attempt required", c.route, c.body, fieldsText(got))
			}
		}
	})
}
