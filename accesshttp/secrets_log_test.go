package accesshttp

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/internal/capture"
	"github.com/cplieger/access/internal/printcheck"
	"github.com/cplieger/access/oidc"
)

// TestNoSecretInLogsMounted runs the mounted routes with dummy secrets in
// bodies, cookies and Authorization headers, tampered and malformed ones
// included, and the single sign-on routes as ssoScan runs them. No log
// record, ErrorWriter Error, audit event or stored security-log entry may
// hold one (OWASP Logging Cheat Sheet, "Data to exclude"). It swaps slog's
// default to catch the loggers that fall back to it, so it is serial.
func TestNoSecretInLogsMounted(t *testing.T) {
	defaults := capture.Default(t)
	e := newEnv(t, with(strictCookie, envOptions{
		edit: func(c *account.Config) { c.AdminScope = scopeAdminName },
		rules: func(r *account.Rules) {
			r.SetupTokenRequired, r.Scopes = nil, []string{scopeAdminName}
		},
	}))
	var scan printcheck.Scan
	send := func(origin, name, body string, edit func(*http.Request)) *httptest.ResponseRecorder {
		t.Helper()
		rt := e.route(t, name)
		r := requestAt(origin, rt.Path, rt, body)
		if edit != nil {
			edit(r)
		}
		return do(rt, r)
	}
	post := func(name, body string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
		t.Helper()
		return send(testOrigin, name, body, func(r *http.Request) {
			for _, c := range cookies {
				r.AddCookie(c)
			}
		})
	}
	refused := func(what string, w *httptest.ResponseRecorder) {
		t.Helper()
		if w.Code < 400 {
			t.Fatalf("%s answered %d, want a refusal", what, w.Code)
		}
	}
	session := func(what string, w *httptest.ResponseRecorder) *http.Cookie {
		t.Helper()
		name := e.authn.Cookie()
		for _, c := range w.Result().Cookies() {
			if c.Name == name.CookieName() && c.Value != "" {
				scan.Add(what+"'s session cookie", c.Value)
				return c
			}
		}
		t.Fatalf("%s set no session cookie: %d %s", what, w.Code, w.Body.Bytes())
		return nil
	}

	voided, token := e.setupToken(t), e.setupToken(t)
	scan.Add("a voided setup token", voided)
	scan.Add("the setup token", token)
	ownerPw := `Tr0ub4dor "&<é>/ 3 horse-staple`
	scan.Add("the owner's password", ownerPw)
	refused("a voided setup token", post("authSetupPassword", jsonBody(t, SetupPasswordRequest{Token: voided, Username: "owner", Password: ownerPw})))
	owner := session("setup", post("authSetupPassword", jsonBody(t, SetupPasswordRequest{Token: token, Username: "owner", Password: ownerPw})))

	wrong := `wr0ng "pass<&>/ word-9`
	scan.Add("a wrong password", wrong)
	refused("a wrong password", post("authLoginPassword", jsonBody(t, LoginRequest{Username: "owner", Password: wrong})))
	repeated := `repeat3d "pass<&>/ word`
	scan.Add("a repeated member's password", repeated)
	refused("a repeated member", post("authLoginPassword", fmt.Sprintf(`{"username":"owner","password":%q,"password":%q}`, wrong, repeated)))
	refused("invalid UTF-8", post("authLoginPassword", `{"username":"owner","password":"`+wrong+"\xff"+`"}`))
	refused("an unknown member", post("authLoginPassword", fmt.Sprintf(`{"username":"owner","password":%q,"secret":%q}`, wrong, repeated)))
	refused("a password where a name goes", post("authLoginPassword", fmt.Sprintf(`{"username":%q,"password":%q}`, repeated, wrong)))

	everything := e.adminCode(t, "owner", account.LostEverything).Code.Reveal()
	scan.Add("an everything admin code", everything)
	scan.Add("an everything admin code's canonical form", strings.ReplaceAll(everything, "-", ""))
	out := adminCodeOutcome(t, e, post("authLoginAdminCode", jsonBody(t, AdminCodeRequest{Code: everything})))
	if out.Pending == nil {
		t.Fatalf("the everything admin code = %+v, want a set-credential step", out)
	}
	scan.Add("the pending sign-in's ticket", out.Pending.Ticket)
	refused("the admin code as the new password", post("authLoginSetPassword", jsonBody(t, SetPasswordRequest{Ticket: out.Pending.Ticket, Password: everything})))
	chosen := `ch0sen "pass<&>/ word-staple`
	scan.Add("the chosen password", chosen)
	if w := post("authLoginSetPassword", jsonBody(t, SetPasswordRequest{Ticket: out.Pending.Ticket, Password: chosen})); w.Code != http.StatusOK {
		t.Fatalf("set-password = %d %s, want 200", w.Code, w.Body.Bytes())
	}
	set := session("a sign-in with the chosen password", post("authLoginPassword", jsonBody(t, LoginRequest{Username: "owner", Password: chosen})))
	tampered := &http.Cookie{Name: set.Name, Value: printcheck.Tampered(set.Value)}
	scan.Add("a tampered session cookie", tampered.Value)
	refused("a tampered session cookie", post("authMe", "", tampered))
	refused("a spent everything admin code", post("authLoginAdminCode", jsonBody(t, AdminCodeRequest{Code: everything})))
	refused("a spent ticket", post("authLoginSetPassword", jsonBody(t, SetPasswordRequest{Ticket: out.Pending.Ticket, Password: chosen})))
	refused("the session the issue ended", post("authMe", "", owner))

	key := e.mintKey(t, "owner", account.NewKey{Label: "ci", Scopes: []string{scopeAdminName}})
	scan.Add("an API key", key.Plaintext.Reveal())
	forged := []byte(key.Plaintext.Reveal())
	forged[len(forged)-1] ^= 1
	scan.Add("a forged API key", string(forged))
	keyed := func(k string) func(*http.Request) {
		return func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+k) }
	}
	refused("a forged key", send(testOrigin, "authAdminKeys", "", keyed(string(forged))))
	if w := send(testOrigin, "authAdminKeys", "", keyed(key.Plaintext.Reveal())); w.Code != http.StatusOK {
		t.Fatalf("the key = %d, want 200", w.Code)
	}
	refused("the key over plain HTTP", send(plainOrigin, "authAdminKeys", "", keyed(key.Plaintext.Reveal())))
	refused("the chosen password over plain HTTP", send(plainOrigin, "authLoginPassword", jsonBody(t, LoginRequest{Username: "owner", Password: chosen}), nil))
	if err := e.svc.RevokeAnyAPIKey(t.Context(), account.OutOfBand("cli"), key.Key.ID); err != nil {
		t.Fatalf("RevokeAnyAPIKey: %v", err)
	}
	refused("a revoked key", send(testOrigin, "authAdminKeys", "", keyed(key.Plaintext.Reveal())))
	code := e.adminCode(t, "owner", account.LostNothing).Code.Reveal()
	scan.Add("an admin code", code)
	scan.Add("an admin code's canonical form", strings.ReplaceAll(code, "-", ""))
	last := "0"
	if strings.HasSuffix(code, last) {
		last = "1"
	}
	mistyped := code[:len(code)-1] + last
	scan.Add("a mistyped admin code", mistyped)
	refused("a mistyped admin code", post("authLoginAdminCode", jsonBody(t, AdminCodeRequest{Code: mistyped})))
	if w := post("authLoginAdminCode", jsonBody(t, AdminCodeRequest{Code: code})); w.Code != http.StatusOK {
		t.Fatalf("the admin code = %d %s, want 200", w.Code, w.Body.Bytes())
	}
	refused("a spent admin code", post("authLoginAdminCode", jsonBody(t, AdminCodeRequest{Code: code})))
	unknown, _ := access.GenerateSessionToken()
	stale := &http.Cookie{Name: owner.Name, Value: unknown.Reveal()}
	scan.Add("an unknown session cookie", stale.Value)
	refused("an unknown session cookie", post("authMe", "", stale))

	sso := ssoScan(t, &scan)
	records := printcheck.Records(t, defaults, e.logs, sso.logs)
	errs, audits := slices.Concat(e.errs.all(), sso.errs.all()), slices.Concat(e.audits.all(), sso.audits.all())
	stored := slices.Concat(storedLog(t, e), storedLog(t, sso))
	if len(records) == 0 || len(errs) == 0 || len(audits) == 0 || len(stored) == 0 {
		t.Fatalf("log records %d, errors %d, audit events %d, stored entries %d; the scan would miss a sink", len(records), len(errs), len(audits), len(stored))
	}
	scan.Read("a log record", records...)
	for _, er := range errs {
		cause := ""
		if er.Err != nil {
			cause = er.Err.Error() + fmt.Sprintf(" %+v", er.Err)
		}
		scan.Read("an ErrorWriter error", cause, er.Detail, er.Reason, fmt.Sprintf("%+v", er))
	}
	for _, ev := range audits {
		scan.Read("an audit event", fmt.Sprintf("%+v", ev), printcheck.JSON(t, ev))
	}
	for i := range stored {
		scan.Read("a stored security-log entry", fmt.Sprintf("%+v", stored[i]), printcheck.JSON(t, stored[i]))
	}
	scan.Check(t)
}

// ssoScan runs the single sign-on routes on an env of its own, adding each
// secret they carry to scan: a tampered pending and flow cookie, a sign-in,
// and a token endpoint repeating the request's credentials in its error
// (RFC 6749 §5.2).
func ssoScan(t *testing.T, scan *printcheck.Scan) *env {
	t.Helper()
	e := newEnv(t, envOptions{})
	idp := e.useIdP(t, accesstest.IdPOptions{}, nil)
	scan.Add("the client secret", idp.ClientSecret())
	flowSecrets := func(what string, cb *http.Request, b *browser) {
		q := cb.URL.Query()
		scan.Add(what+"'s code", q.Get("code"))
		scan.Add(what+"'s state", q.Get("state"))
		for _, c := range b.jar.Cookies(b.app) {
			scan.Add(what+"'s cookie "+c.Name, c.Value)
		}
	}

	b := newBrowser(t)
	cb := authorize(t, idp, e.startSignIn(t, b, ""))
	flowSecrets("a sign-in no account is linked to", cb, b)
	w := e.callback(t, b, cb)
	pending := cookieNamed(w, e.pendingCookieName())
	if pending == nil || pending.Value == "" {
		t.Fatalf("callback cookies %v, want the pending cookie", w.Result().Cookies())
	}
	scan.Add("the pending cookie", pending.Value)
	forged := &http.Cookie{Name: pending.Name, Value: printcheck.Tampered(pending.Value)}
	scan.Add("a tampered pending cookie", forged.Value)
	rt := e.route(t, "authOIDCPending")
	if w := do(rt, request(rt, "", forged)); w.Code != http.StatusNotFound {
		t.Fatalf("the tampered pending cookie's read = %d %s, want 404", w.Code, w.Body.String())
	}

	e.createUser(t, "alice", access.RoleUser)
	e.linkUser(t, "alice", idpIdentity(testIssuer))
	b = newBrowser(t)
	cb = authorize(t, idp, e.startSignIn(t, b, ""))
	flowSecrets("a tampered flow", cb, b)
	for _, c := range b.jar.Cookies(b.app) {
		c.Value = printcheck.Tampered(c.Value)
		scan.Add("a tampered flow cookie", c.Value)
		b.jar.SetCookies(b.app, []*http.Cookie{c})
	}
	if loc := location(t, e.callback(t, b, cb)); !strings.Contains(loc, "auth_error=") {
		t.Fatalf("the tampered flow's callback landed on %q, want an auth_error", loc)
	}
	b = newBrowser(t)
	cb = authorize(t, idp, e.startSignIn(t, b, ""))
	flowSecrets("a sign-in", cb, b)
	w = e.callback(t, b, cb)
	cfg := e.authn.Cookie()
	if c := cookieNamed(w, cfg.CookieName()); c == nil || c.Value == "" {
		t.Fatalf("the sign-in's callback = %d %v, want a session cookie", w.Code, w.Result().Cookies())
	} else {
		scan.Add("a single sign-on's session cookie", c.Value)
	}

	echo := &printcheck.EchoTokens{Base: idp.Client().Transport}
	p, err := oidc.NewProvider(t.Context(), oidc.Config{
		IssuerURL: idp.Issuer(), ClientID: idp.ClientID(), ClientSecret: access.NewSecret(idp.ClientSecret()),
		RedirectURL: testCallback, HTTPClient: &http.Client{Transport: echo}, Name: "Authelia",
	})
	if err != nil {
		t.Fatalf("oidc.NewProvider: %v", err)
	}
	e.provider.Store(p)
	b = newBrowser(t)
	cb = authorize(t, idp, e.startSignIn(t, b, ""))
	flowSecrets("an echoed exchange", cb, b)
	if loc := location(t, e.callback(t, b, cb)); !strings.Contains(loc, "auth_error=auth_oidc_failed") {
		t.Fatalf("the echoed exchange's callback landed on %q, want auth_error=auth_oidc_failed", loc)
	}
	sent := echo.Sent()
	if len(sent) == 0 {
		t.Fatal("the token exchange sent the echoing provider nothing")
	}
	for _, v := range sent {
		scan.Add("a credential the token request sent", v)
	}
	return e
}

// storedLog is every security-log entry e's store holds.
func storedLog(t *testing.T, e *env) []account.LogEntry {
	t.Helper()
	stored, err := e.mem.ListLog(t.Context(), account.LogRange{Limit: account.MaxLogPage})
	if err != nil {
		t.Fatalf("ListLog: %v", err)
	}
	return stored
}
