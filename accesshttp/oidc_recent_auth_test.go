package accesshttp

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
)

// OpenID Connect Core 1.0 §2: auth_time is when the End-User authenticated.
// Through the mounted handler, a silent sign-in from a provider session an
// hour old is not a recent sign-in: a recent-auth route answers
// auth_recent_auth_required until a single sign-on step-up, and the session
// views carry the provider's auth_time. A sign-in whose ID token states no
// auth_time, which max_age makes required (Core 1.0 §3.1.2.1), signs no one
// in.
func TestOIDCSilentSignInNotRecent(t *testing.T) {
	e := newEnv(t, envOptions{})
	e.createUser(t, "alice", access.RoleUser)
	e.linkUser(t, "alice", idpIdentity(testIssuer))
	b := newBrowser(t)
	none := e.useIdP(t, accesstest.IdPOptions{OmitAuthTime: true}, nil)
	if loc := location(t, e.signInFlow(t, b, none, "")); !strings.HasPrefix(loc, "/signin?auth_error=auth_oidc_failed") {
		t.Fatalf("sign-in callback with no auth_time: Location %q, want /signin?auth_error=auth_oidc_failed", loc)
	}
	idp := e.useIdP(t, accesstest.IdPOptions{AuthTimeOffset: -time.Hour}, nil)
	if loc := location(t, e.signInFlow(t, b, idp, "")); loc != "/" {
		t.Fatalf("sign-in callback Location %q, want /", loc)
	}
	set := e.route(t, "authPasswordSet")
	before := len(e.errs.all())
	w := b.send(set, b.request(set, passwordSetBody(t, testPassword, newPassword)))
	if errs := e.errs.all()[before:]; w.Code != http.StatusForbidden || len(errs) != 1 || errs[0].Code != access.CodeRecentAuthRequired {
		t.Fatalf("authPasswordSet after a silent sign-in: status %d, errors %+v; want 403 auth_recent_auth_required", w.Code, errs)
	}
	me := e.route(t, "authMe")
	var meBody struct {
		Session map[string]json.RawMessage `json:"session"`
	}
	if w := b.send(me, b.request(me, "")); w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &meBody) != nil {
		t.Fatalf("authMe: status %d, body %s", w.Code, w.Body.String())
	}
	if _, ok := meBody.Session["auth_time"]; !ok {
		t.Error("authMe session has no auth_time, want the provider's")
	}
	list := e.route(t, "authSessions")
	var views []map[string]json.RawMessage
	if w := b.send(list, b.request(list, "")); w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &views) != nil || len(views) != 1 {
		t.Fatalf("authSessions: status %d, body %s; want alice's one session", w.Code, w.Body.String())
	}
	if _, ok := views[0]["auth_time"]; !ok {
		t.Error("authSessions view has no auth_time, want the provider's")
	}
	stepUp := e.useIdP(t, accesstest.IdPOptions{}, nil)
	if loc := location(t, e.sessionFlow(t, b, stepUp, "authOIDCStartStepUp", "/settings", nil)); loc != "/settings?oidc=stepped_up" {
		t.Fatalf("step-up callback Location %q, want /settings?oidc=stepped_up", loc)
	}
	before = len(e.errs.all())
	if w := b.send(set, b.request(set, passwordSetBody(t, testPassword, newPassword))); w.Code != http.StatusOK {
		t.Errorf("authPasswordSet after the step-up: status %d, errors %+v; want 200", w.Code, e.errs.all()[before:])
	}
}
