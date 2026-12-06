package accesshttp

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/internal/capture"
	"github.com/cplieger/access/internal/printcheck"
)

// TestNoSecretInLogsMounted runs the mounted routes with dummy secrets in
// their bodies, cookies and Authorization headers: setup tokens, passwords
// right and wrong, a temporary password, a ticket, session cookies and API
// keys, malformed bodies and plain-HTTP refusals included. No log record,
// Error the ErrorWriter gets or audit event may hold one (OWASP Logging
// Cheat Sheet, "Data to exclude"). It swaps slog's default to catch the
// loggers that fall back to it, so it does not run in parallel.
func TestNoSecretInLogsMounted(t *testing.T) {
	defaults := capture.Default(t)
	e := newEnv(t, with(perRequest, envOptions{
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
			if c.Name == name.CookieName(true) && c.Value != "" {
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

	issued, err := e.svc.SetTemporaryPassword(t.Context(), account.OutOfBand("cli"), e.user(t, "owner").ID, account.TemporaryPasswordOptions{})
	if err != nil {
		t.Fatalf("SetTemporaryPassword(out of band): %v", err)
	}
	scan.Add("the temporary password", issued.Password.Reveal())
	scan.Add("the temporary password's canonical form", strings.ReplaceAll(issued.Password.Reveal(), "-", ""))
	out := signInOutcome(t, e, post("authLoginPassword", jsonBody(t, LoginRequest{Username: "owner", Password: issued.Password.Reveal()})))
	if out.Pending == nil {
		t.Fatalf("the temporary password = %+v, want a pending sign-in", out)
	}
	scan.Add("the pending sign-in's ticket", out.Pending.Ticket)
	refused("the temporary password as the new one", post("authLoginSetPassword", jsonBody(t, SetPasswordRequest{Ticket: out.Pending.Ticket, Password: issued.Password.Reveal()})))
	chosen := `ch0sen "pass<&>/ word-staple`
	scan.Add("the chosen password", chosen)
	session("set-password", post("authLoginSetPassword", jsonBody(t, SetPasswordRequest{Ticket: out.Pending.Ticket, Password: chosen})))
	refused("a spent temporary password", post("authLoginPassword", jsonBody(t, LoginRequest{Username: "owner", Password: issued.Password.Reveal()})))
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
	unknown, _ := access.GenerateSessionToken()
	stale := &http.Cookie{Name: owner.Name, Value: unknown.Reveal()}
	scan.Add("an unknown session cookie", stale.Value)
	refused("an unknown session cookie", post("authMe", "", stale))

	records := printcheck.Records(t, defaults, e.logs)
	errs, audits := e.errs.all(), e.audits.all()
	if len(records) == 0 || len(errs) == 0 || len(audits) == 0 {
		t.Fatalf("log records %d, errors %d, audit events %d; the scan would read nothing", len(records), len(errs), len(audits))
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
	scan.Check(t)
}
