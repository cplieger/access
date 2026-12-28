package accesshttp

import (
	"encoding/json"
	"net/http"
	"reflect"
	"sync/atomic"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
)

// pendingAfter runs a sign-in flow for the default IdP identity in an env
// under o, after arrange, and returns the env, the browser and the pending
// read's response.
func pendingAfter(t *testing.T, o envOptions, arrange func(e *env)) (*env, *browser, int, []byte) {
	t.Helper()
	e := newEnv(t, o)
	idp := e.useIdP(t, accesstest.IdPOptions{}, nil)
	e.createUser(t, "root@home", access.RoleAdmin)
	if arrange != nil {
		arrange(e)
	}
	b := newBrowser(t)
	if loc := location(t, e.signInFlow(t, b, idp, "")); loc != "/signin?oidc=not_linked" {
		t.Fatalf("Location %q, want not_linked", loc)
	}
	rt := e.route(t, "authOIDCPending")
	w := b.send(rt, get(rt, ""))
	return e, b, w.Code, w.Body.Bytes()
}

// TestPendingAnswerIsNeutral: two callbacks, one whose hint
// matches a user and one matching nobody, give identical status and body
// but for each attempt's own random name; the server never looks a user up
// by the hint for this answer.
func TestPendingAnswerIsNeutral(t *testing.T) {
	_, _, freeStatus, freeBody := pendingAfter(t, envOptions{}, nil)
	_, _, heldStatus, heldBody := pendingAfter(t, envOptions{}, func(e *env) { e.createUser(t, accesstest.DefaultIdPEmail, access.RoleUser) })
	// members is body's members with its attempt, checked as 128 bits of
	// unpadded base64url, removed.
	members := func(body []byte) map[string]any {
		var m map[string]any
		if err := json.Unmarshal(body, &m); err != nil {
			t.Fatalf("pending body %s: %v", body, err)
		}
		if a, _ := m["attempt"].(string); len(a) != 22 {
			t.Errorf("pending attempt %v, want 22 base64url characters", m["attempt"])
		}
		delete(m, "attempt")
		return m
	}
	if freeStatus != http.StatusOK || heldStatus != freeStatus || !reflect.DeepEqual(members(heldBody), members(freeBody)) {
		t.Errorf("hint held: %d %s; hint free: %d %s; want the same 200 body", heldStatus, heldBody, freeStatus, freeBody)
	}
	var got PendingLinkResponse
	if err := json.Unmarshal(freeBody, &got); err != nil || got.CanCreate || got.SuggestedUsername != "" {
		t.Errorf("pending %+v (%v), want no create offer with provisioning off", got, err)
	}
}

// TestPendingCreate: under provisioning a taken name
// offers can_create with "+2" before the "@" of the hint, a taken pick answers
// auth_username_taken and keeps the pending state, and a free pick signs in.
func TestPendingCreate(t *testing.T) {
	prov := envOptions{rules: func(r *account.Rules) { r.Provisioning = account.Provisioning{Enabled: true} }}
	e, b, status, body := pendingAfter(t, prov, func(e *env) { e.createUser(t, accesstest.DefaultIdPEmail, access.RoleUser) })
	var offer PendingLinkResponse
	if status != http.StatusOK || json.Unmarshal(body, &offer) != nil {
		t.Fatalf("pending %d %s, want 200", status, body)
	}
	if !offer.CanCreate || offer.SuggestedUsername != "accesstest+2@example.com" || offer.UsernameHint != accesstest.DefaultIdPEmail {
		t.Errorf("pending %+v, want can_create with accesstest+2@example.com", offer)
	}
	rt := e.route(t, "authOIDCCreatePending")
	w := b.send(rt, request(rt, jsonBody(t, PendingCreateRequest{Attempt: offer.Attempt, Username: "root@home"})))
	if w.Code != http.StatusConflict || cookieNamed(w, e.pendingCookieName()) != nil {
		t.Fatalf("a taken pick: status %d body %s cookies %v, want 409 with the pending cookie kept", w.Code, w.Body.String(), w.Result().Cookies())
	}
	w = b.send(rt, request(rt, jsonBody(t, PendingCreateRequest{Attempt: offer.Attempt, Username: offer.SuggestedUsername})))
	var in SignedInResponse
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &in) != nil || in.User.Username != offer.SuggestedUsername || !in.User.OIDCLinked {
		t.Fatalf("a free pick: status %d body %s, want 200 SignedInResponse for %s, linked", w.Code, w.Body.String(), offer.SuggestedUsername)
	}
	if pc := cookieNamed(w, e.pendingCookieName()); pc == nil || pc.MaxAge >= 0 {
		t.Errorf("pending cookie %v, want cleared", pc)
	}
	if got := e.user(t, offer.SuggestedUsername).OIDC; got != idpIdentity(testIssuer) {
		t.Errorf("created account linked to %+v, want the pending identity", got)
	}
}

// TestOIDCPendingRoutesCurrentRules: OpenID Connect Core 1.0 §3.1.3.7
// and OpenID Connect Core 1.0 §5.1, the pending routes decide on the
// verified claims the callback carried under the Rules as they stand:
// through the mounted handler a
// refused identity answers auth_forbidden with not_admitted, ending its
// attempt and clearing the pending cookie, claims that cannot decide the
// Rules auth_oidc_failed with confirm_required, keeping it, and a link of a
// provider no longer configured not_found, clearing it.
func TestOIDCPendingRoutesCurrentRules(t *testing.T) {
	// pendingUnder is an env under base, then before's Rules until shift
	// and after's from it, holding alice, a browser with the pending
	// cookie of a sign-in at an IdP whose groups claim holds "staff",
	// whose name root holds, confirmed so a link may use it.
	pendingUnder := func(t *testing.T, base, before, after func(*account.Rules)) (e *env, b *browser, shift func()) {
		t.Helper()
		var shifted atomic.Bool
		e = newEnv(t, envOptions{rules: func(r *account.Rules) {
			base(r)
			if shifted.Load() {
				after(r)
			} else if before != nil {
				before(r)
			}
		}})
		idp := e.useIdP(t, staffIdP, nil)
		e.createUser(t, "root@home", access.RoleAdmin)
		e.createUser(t, accesstest.DefaultIdPEmail, access.RoleUser)
		b = newBrowser(t)
		if loc := location(t, e.signInFlow(t, b, idp, "")); loc != "/signin?oidc=not_linked" {
			t.Fatalf("Location %q, want not_linked", loc)
		}
		e.confirmIn(t, b)
		return e, b, func() { shifted.Store(true) }
	}
	create := func(t *testing.T, e *env, b *browser) (int, access.Error, *http.Cookie) {
		t.Helper()
		rt := e.route(t, "authOIDCCreatePending")
		w := b.send(rt, request(rt, jsonBody(t, PendingCreateRequest{Attempt: b.attempt(t, e), Username: "picked@home"})))
		errs := e.errs.all()
		var last access.Error
		if len(errs) != 0 {
			last = errs[len(errs)-1]
		}
		return w.Code, last, cookieNamed(w, e.pendingCookieName())
	}
	t.Run("create_not_admitted", func(t *testing.T) {
		e, b, shift := pendingUnder(t, provisionOn, admitStaff, admitContractors)
		shift()
		status, got, left := create(t, e, b)
		if status != http.StatusForbidden || got.Code != access.CodeForbidden || got.Reason != ReasonNotAdmitted || left == nil || left.MaxAge >= 0 {
			t.Errorf("create: %d %s/%s, pending cookie %v; want 403 auth_forbidden/not_admitted with the cookie cleared", status, got.Code, got.Reason, left)
		}
	})
	t.Run("create_confirm_required", func(t *testing.T) {
		e, b, shift := pendingUnder(t, provisionOn, nil, admitStaff)
		shift()
		status, got, left := create(t, e, b)
		if status != http.StatusUnauthorized || got.Code != access.CodeOIDCFailed || got.Reason != ReasonConfirmRequired || left != nil {
			t.Errorf("create: %d %s/%s, pending cookie %v; want 401 auth_oidc_failed/confirm_required with the cookie kept", status, got.Code, got.Reason, left)
		}
		if _, found, err := e.mem.UserByUsername(t.Context(), "picked@home"); err != nil || found {
			t.Errorf("UserByUsername(picked) = %t, %v; want nothing created", found, err)
		}
	})
	t.Run("link_not_admitted", func(t *testing.T) {
		e, b, shift := pendingUnder(t, func(*account.Rules) {}, admitStaff, admitContractors)
		e.createUser(t, "alice@home", access.RoleUser)
		b.jar.SetCookies(b.app, []*http.Cookie{e.sessionCookie(t, "alice@home")})
		e.linkConfirmedIn(t, b)
		shift()
		rt := e.route(t, "authOIDCLinkPending")
		w := b.send(rt, request(rt, attemptBody(t, b.attempt(t, e))))
		got := e.requireRefused(t, w, access.CodeForbidden)
		if pc := cookieNamed(w, e.pendingCookieName()); got.Reason != ReasonNotAdmitted || pc == nil || pc.MaxAge >= 0 || !e.user(t, "alice@home").OIDC.IsZero() {
			t.Errorf("link: %s/%s, pending cookie %v; want not_admitted with the cookie cleared and nothing linked", got.Code, got.Reason, pc)
		}
	})
	t.Run("other_issuer", func(t *testing.T) {
		e, b, _ := pendingUnder(t, provisionOn, nil, nil)
		shown := b.attempt(t, e)
		e.useIdP(t, accesstest.IdPOptions{URL: "https://sso.example.org"}, nil)
		rt := e.route(t, "authOIDCCreatePending")
		w := b.send(rt, request(rt, jsonBody(t, PendingCreateRequest{Attempt: shown, Username: "picked@home"})))
		e.requireRefused(t, w, access.CodeNotFound)
		if pc := cookieNamed(w, e.pendingCookieName()); pc == nil || pc.MaxAge >= 0 {
			t.Errorf("pending cookie %v, want another provider's link cleared", pc)
		}
		pending := e.route(t, "authOIDCPending")
		e.requireRefused(t, b.send(pending, get(pending, "")), access.CodeNotFound)
	})
}
