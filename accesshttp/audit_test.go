package accesshttp

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/internal/failreason"
	"github.com/cplieger/go/core/errcode"
	"github.com/cplieger/go/core/masked"
)

func TestAuditRefusalCarriesIP(t *testing.T) {
	e := newEnv(t, envOptions{})
	cases := []struct {
		name, route, kind, reason, body string
		cookies                         []*http.Cookie
	}{
		{"guard_refusal", "authStepUpPassword", "stepup.failure", "session_unknown", jsonBody(t, PasswordRequest{Password: testPassword}), []*http.Cookie{e.cookie(masked.NewSecret("no-such-session"))}},
		{"operation_refusal", "authLoginPassword", "login.failure", "invalid_credentials", jsonBody(t, LoginRequest{Username: "nobody@home", Password: testPassword}), nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			before := len(e.audits.all())
			rt := e.route(t, tc.route)
			do(rt, request(rt, tc.body, tc.cookies...))
			events := e.audits.all()[before:]
			if len(events) != 1 || events[0].Kind != tc.kind || events[0].Reason != tc.reason || events[0].IP != "192.0.2.1" {
				t.Errorf("events %+v, want one %s %s from 192.0.2.1", events, tc.kind, tc.reason)
			}
		})
	}
}

func TestAuditNoRawText(t *testing.T) {
	e := newEnv(t, envOptions{})
	e.createUser(t, "alice@home", userRights)
	agent := "Agent/" + strings.Repeat("u", 1<<20)
	rt := e.route(t, "authLoginPassword")
	cases := []struct {
		name, username, wantUsername string
	}{
		{"refused_username", "bad\x00name-raw", ""},
		{"wrong_password", "Alice@Home", "alice@home"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			before := len(e.audits.all())
			r := request(rt, jsonBody(t, LoginRequest{Username: tc.username, Password: "wrong-password-for-alice"}))
			r.Header.Set("User-Agent", agent)
			if w := do(rt, r); w.Code == http.StatusOK {
				t.Fatalf("status 200, want a refusal")
			}
			events := e.audits.all()[before:]
			if len(events) != 1 || events[0].Kind != "login.failure" || events[0].Username != tc.wantUsername {
				t.Fatalf("events %+v, want one login.failure naming %q", events, tc.wantUsername)
			}
			printed := fmt.Sprintf("%+v", events[0])
			// A provider's error_description reaches only the OIDC callback; that route's audit test owns it.
			for _, raw := range []string{"uuuuuuuu", "Agent/", "name-raw"} {
				if strings.Contains(printed, raw) {
					t.Errorf("audit event holds raw request text %q", raw)
				}
			}
		})
	}
}

// TestAuditNamesOnlyAccounts: a refused sign-in names the account the typed name
// belongs to. A name that is nobody's, such as a password typed into that field,
// leaves a mark alone, and nothing it could be guessed by.
func TestAuditNamesOnlyAccounts(t *testing.T) {
	e := newEnv(t, envOptions{})
	e.createUser(t, "alice@home", userRights)
	alice := e.user(t, "alice@home").ID
	refused := func(route, body string) access.AuditEvent {
		t.Helper()
		before := len(e.audits.all())
		if w := do(e.route(t, route), e.post(t, route, body)); w.Code < 400 {
			t.Fatalf("%s = %d, want a refusal", route, w.Code)
		}
		events := e.audits.all()[before:]
		if len(events) != 1 {
			t.Fatalf("%s sent %+v, want one event", route, events)
		}
		return events[0]
	}
	login := func(name string) string {
		return jsonBody(t, LoginRequest{Username: name, Password: "not-the-password-1"})
	}
	if ev := refused("authLoginPassword", login("Alice@Home")); ev.Username != "alice@home" || ev.UserID != alice || ev.UnknownName {
		t.Errorf("alice's wrong password = %+v, want her name and number", ev)
	}
	const typed, other = "hunter2-in-the-wrong-field", "another-name-of-nobody"
	for route, body := range map[string]func(name string) string{
		"authLoginPassword":     login,
		"authSetupPassword":     func(n string) string { return jsonBody(t, SetupPasswordRequest{Username: n, Password: "short"}) },
		"authOIDCCreatePending": func(n string) string { return jsonBody(t, PendingCreateRequest{Username: n, Attempt: "none"}) },
	} {
		one, two := refused(route, body(typed)), refused(route, body(other))
		if one != two || !one.UnknownName || one.Username != "" || one.UserID != 0 {
			t.Errorf("%s with two names of nobody = %+v and %+v, want the same event, marked", route, one, two)
		}
	}
	if ev := refused("authLoginPassword", login("bad\x00name")); ev.Username != "" || ev.UnknownName {
		t.Errorf("a name access refuses = %+v, want nothing of it", ev)
	}
}

// Standard rule 10.5: a refusal on a signed-in session names that session
// beside its user, so the record ties the attempt to one sign-in.
func TestAuditRefusalNamesSession(t *testing.T) {
	e := newEnv(t, envOptions{})
	e.createUser(t, "alice@home", userRights)
	cookie := e.sessionCookie(t, "alice@home")
	s, found, err := e.mem.SessionByHash(t.Context(), access.SessionHash(cookie.Value))
	if err != nil || !found {
		t.Fatalf("SessionByHash = %v, %t", err, found)
	}
	before := len(e.audits.all())
	rt := e.route(t, "authStepUpPassword")
	if w := do(rt, request(rt, jsonBody(t, PasswordRequest{Password: "wrong-password-for-alice"}), cookie)); w.Code == http.StatusOK {
		t.Fatal("status 200, want the wrong password refused")
	}
	events := e.audits.all()[before:]
	if len(events) != 1 || events[0].Kind != "stepup.failure" || events[0].UserID != s.UserID || events[0].SessionID != s.ID {
		t.Errorf("events %+v, want one stepup.failure naming user %d and session %q", events, s.UserID, s.ID)
	}
}

// lockedAccount answers every password check as a locked password does:
// invalid credentials carrying the internal reason method_locked.
type lockedAccount struct{ accountAPI }

var errLocked = failreason.Wrap(account.ErrInvalidCredentials, failreason.MethodLocked)

func (lockedAccount) PasswordLogin(context.Context, account.Client, account.Credentials) (account.LoginResult, error) {
	return account.LoginResult{}, errLocked
}

func (lockedAccount) StepUpPassword(context.Context, account.Client, access.Principal, masked.Secret, string) (account.Issued, error) {
	return account.Issued{}, errLocked
}

func TestAuditInternalReason(t *testing.T) {
	e := newEnv(t, envOptions{wrap: func(_ *env, s *account.Service) accountAPI { return lockedAccount{s} }})
	e.createUser(t, "alice@home", userRights)
	session := e.sessionCookie(t, "alice@home")
	cases := []struct {
		name, route, kind, body string
		cookie                  *http.Cookie
	}{
		{"login", "authLoginPassword", "login.failure", jsonBody(t, LoginRequest{Username: "alice@home", Password: testPassword}), nil},
		{"step_up", "authStepUpPassword", "stepup.failure", jsonBody(t, PasswordRequest{Password: testPassword}), session},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			errsBefore, auditsBefore := len(e.errs.all()), len(e.audits.all())
			rt := e.route(t, tc.route)
			var cookies []*http.Cookie
			if tc.cookie != nil {
				cookies = append(cookies, tc.cookie)
			}
			do(rt, request(rt, tc.body, cookies...))
			errs, events := e.errs.all()[errsBefore:], e.audits.all()[auditsBefore:]
			if len(errs) != 1 || errs[0].Code != access.CodeInvalidCredentials || errs[0].Reason != "" {
				t.Errorf("errors %+v, want one auth_invalid_credentials with no Reason", errs)
			}
			if len(events) != 1 || events[0].Kind != tc.kind || events[0].Reason != "method_locked" {
				t.Errorf("events %+v, want one %s with Reason method_locked", events, tc.kind)
			}
		})
	}
}

// ASVS 5.0 V16.3.1 and V16.3.2 and the standard's rule 10.5: every refusal
// of a request whose credential was read is recorded. On every route, an
// operation that refuses a signed-in admin reaches Config.Audit as one
// failure event, named for the route's shared audit name where it has one
// and for the route otherwise.
func TestEveryRouteAudits(t *testing.T) {
	c := newCensus(t, false)
	c.stub.Store(true)
	for _, rt := range c.h.Routes() {
		t.Run(rt.Name, func(t *testing.T) {
			r := requestFor(rt, censusPathValue(t, rt), censusBody(t, rt))
			c.passing(t, rt).send(r)
			before := len(c.audits.all())
			do(rt, r)
			events := c.audits.all()[before:]
			want := routeFailureKinds[rt.Name]
			// authRights reads the Config alone, so it refuses nobody the
			// guard admits.
			if want == "" || rt.Name == "authRights" {
				if len(events) != 0 {
					t.Errorf("events %+v, want none", events)
				}
				return
			}
			if len(events) != 1 || events[0].Kind != want || events[0].IP != "192.0.2.1" {
				t.Errorf("events %+v, want one %s from 192.0.2.1", events, want)
			}
		})
	}
}

// routeFailureKinds is each route's refusal kind as docs/configuration.md
// "HTTP handlers" names it: the routes of one flow share setup, login,
// stepup, register, invite.accept, password.set, password.remove,
// oidc.start, oidc.invite, oidc.callback, oidc.create and oidc.admin_link,
// and every other route uses its own name.
var routeFailureKinds = map[string]string{
	"authState":                     "authState.failure",
	"authSetupPassword":             "setup.failure",
	"authLoginTask":                 "authLoginTask.failure",
	"authLoginPassword":             "login.failure",
	"authLoginCode":                 "login.failure",
	"authLoginSecondPasskeyBegin":   "authLoginSecondPasskeyBegin.failure",
	"authLoginSecondPasskeyFinish":  "login.failure",
	"authLoginRecoveryCode":         "login.failure",
	"authPasswordForgot":            "authPasswordForgot.failure",
	"authLoginLink":                 "login.failure",
	"authLoginSetPassword":          "login.failure",
	"authLoginSetPasskeyBegin":      "authLoginSetPasskeyBegin.failure",
	"authLoginSetPasskeyFinish":     "login.failure",
	"authPendingTOTPBegin":          "authPendingTOTPBegin.failure",
	"authPendingTOTPFinish":         "login.failure",
	"authPendingPasskeyBegin":       "authPendingPasskeyBegin.failure",
	"authPendingPasskeyFinish":      "login.failure",
	"authLoginPasskeyBegin":         "authLoginPasskeyBegin.failure",
	"authLoginPasskeyFinish":        "login.failure",
	"authLogout":                    "authLogout.failure",
	"authOIDCStartSignIn":           "oidc.start.failure",
	"authOIDCStartLink":             "authOIDCStartLink.failure",
	"authOIDCStartStepUp":           "authOIDCStartStepUp.failure",
	"authOIDCStartConfirm":          "authOIDCStartConfirm.failure",
	"authOIDCStartRecover":          "authOIDCStartRecover.failure",
	"authInviteAcceptOIDC":          "oidc.invite.failure",
	"authOIDCCallback":              "oidc.callback.failure",
	"authOIDCPending":               "authOIDCPending.failure",
	"authOIDCCreatePending":         "oidc.create.failure",
	"authOIDCLinkByAdmin":           "oidc.admin_link.failure",
	"authOIDCLinkPending":           "authOIDCLinkPending.failure",
	"authOIDCUnlink":                "authOIDCUnlink.failure",
	"authInviteAcceptPassword":      "invite.accept.failure",
	"authInviteAcceptPasskeyBegin":  "invite.accept.failure",
	"authInviteAcceptPasskeyFinish": "invite.accept.failure",
	"authRegisterPassword":          "register.failure",
	"authRegisterPasskeyBegin":      "register.failure",
	"authRegisterPasskeyFinish":     "register.failure",
	"authMe":                        "authMe.failure",
	"authRights":                    "authRights.failure",
	"authProfile":                   "authProfile.failure",
	"authAddressBegin":              "authAddressBegin.failure",
	"authAddressFinish":             "authAddressFinish.failure",
	"authStepUpPassword":            "stepup.failure",
	"authStepUpPasskeyBegin":        "authStepUpPasskeyBegin.failure",
	"authStepUpPasskeyFinish":       "stepup.failure",
	"authStepUpCode":                "stepup.failure",
	"authPasswordSet":               "password.set.failure",
	"authPasswordRemove":            "password.remove.failure",
	"authTOTPBegin":                 "authTOTPBegin.failure",
	"authTOTPFinish":                "authTOTPFinish.failure",
	"authRecoveryCodeRegenerate":    "authRecoveryCodeRegenerate.failure",
	"authTOTPRemove":                "authTOTPRemove.failure",
	"authPasskeys":                  "authPasskeys.failure",
	"authPasskeyRegisterBegin":      "authPasskeyRegisterBegin.failure",
	"authPasskeyRegisterFinish":     "authPasskeyRegisterFinish.failure",
	"authPasskeyRename":             "authPasskeyRename.failure",
	"authPasskeyRemove":             "authPasskeyRemove.failure",
	"authWebAuthnSignals":           "authWebAuthnSignals.failure",
	"authSessions":                  "authSessions.failure",
	"authSessionRename":             "authSessionRename.failure",
	"authSessionRevoke":             "authSessionRevoke.failure",
	"authSessionPresent":            "authSessionPresent.failure",
	"authSessionRenew":              "authSessionRenew.failure",
	"authSessionsRevokeOthers":      "authSessionsRevokeOthers.failure",
	"authBrowsers":                  "authBrowsers.failure",
	"authBrowserForget":             "authBrowserForget.failure",
	"authBrowsersForgetOthers":      "authBrowsersForgetOthers.failure",
	"authActivity":                  "authActivity.failure",
	"authKeys":                      "authKeys.failure",
	"authKeyCreate":                 "authKeyCreate.failure",
	"authKeySelf":                   "authKeySelf.failure",
	"authKeyRename":                 "authKeyRename.failure",
	"authKeyRights":                 "authKeyRights.failure",
	"authKeyPause":                  "authKeyPause.failure",
	"authKeyResume":                 "authKeyResume.failure",
	"authKeyRotate":                 "authKeyRotate.failure",
	"authKeyRevoke":                 "authKeyRevoke.failure",
	"authAdminUsers":                "authAdminUsers.failure",
	"authAdminUserCreate":           "authAdminUserCreate.failure",
	"authAdminUserUpdate":           "authAdminUserUpdate.failure",
	"authAdminOwner":                "authAdminOwner.failure",
	"authAdminTemporaryPassword":    "authAdminTemporaryPassword.failure",
	"authAdminUserFactors":          "authAdminUserFactors.failure",
	"authAdminFactorsRemove":        "authAdminFactorsRemove.failure",
	"authAdminUserBrowsers":         "authAdminUserBrowsers.failure",
	"authAdminUserBrowsersForget":   "authAdminUserBrowsersForget.failure",
	"authAdminSSOReadiness":         "authAdminSSOReadiness.failure",
	"authAdminSSOApply":             "authAdminSSOApply.failure",
	"authAdminUsersDelete":          "authAdminUsersDelete.failure",
	"authAdminOIDCUnlink":           "authAdminOIDCUnlink.failure",
	"authAdminInvite":               "authAdminInvite.failure",
	"authAdminInviteRevoke":         "authAdminInviteRevoke.failure",
	"authAdminInviteSend":           "authAdminInviteSend.failure",
	"authAdminKeys":                 "authAdminKeys.failure",
	"authAdminKeyRevoke":            "authAdminKeyRevoke.failure",
	"authAdminTokens":               "authAdminTokens.failure",
	"authAdminSecurityLog":          "authAdminSecurityLog.failure",
	// The standard's rule 10.5: a route reading no credential sends none.
	"authWellKnownChangePassword":   "",
	"authWellKnownPasskeyEndpoints": "",
}

// Every route Routes serves has a refusal kind in routeFailureKinds, and
// the table names no route it does not serve.
func TestAuditTableCoversEveryRoute(t *testing.T) {
	c := newCensus(t, false)
	served := map[string]bool{}
	for _, rt := range c.h.Routes() {
		served[rt.Name] = true
		if _, ok := routeFailureKinds[rt.Name]; !ok {
			t.Errorf("route %s has no routeFailureKinds entry", rt.Name)
		}
	}
	for name := range routeFailureKinds {
		if !served[name] {
			t.Errorf("routeFailureKinds names %s, which Routes does not serve", name)
		}
	}
}

// The standard's rule 10.5 and ASVS 5.0 V16.3.2: the event for a refused
// API key names the attempted method and the key's internal ID, an expired
// key included, though the refusal leaves no principal.
func TestExpiredKeyEventNamesTheKey(t *testing.T) {
	minted := time.Now().Add(-time.Hour)
	e := newEnv(t, with(envOptions{}, envOptions{edit: func(c *account.Config) { c.Now = func() time.Time { return minted } }}))
	e.createUser(t, "root@home", adminRights)
	key := e.mintKey(t, "root@home", account.NewKey{Label: "reader", Rights: []string{access.RightUsers}, ExpiresIn: time.Minute})
	rt := e.route(t, "authAdminKeys")
	before := len(e.audits.all())
	if w := do(rt, withBearer(request(rt, ""), key.Plaintext)); w.Code != http.StatusUnauthorized {
		t.Fatalf("status %d, want 401 for the expired key", w.Code)
	}
	events := e.audits.all()[before:]
	if len(events) != 1 || events[0].Kind != routeFailureKinds[rt.Name] || events[0].Reason != "key_expired" || events[0].Method != access.MethodAPIKey || events[0].KeyID != key.Key.ID {
		t.Errorf("events %+v, want one %s, key_expired, naming method %s and key %d", events, routeFailureKinds[rt.Name], access.MethodAPIKey, key.Key.ID)
	}
}

// The standard's rule 10.5: a refusal made before any credential is read
// goes to the request log with its status and code, never to Config.Audit:
// a wrong method, a plain request, a cross-origin one, one with no
// credential, and a malformed one on a public route, whose credential is in
// the body it could not read. Once a session was read, a malformed request
// and a stale session are recorded.
func TestRefusalBeforeCredentialNotAudited(t *testing.T) {
	e := newEnv(t, envOptions{})
	e.createUser(t, "alice@home", userRights)
	session, stale := e.sessionCookie(t, "alice@home"), e.cookie(masked.NewSecret("no-such-session"))
	type refusal struct {
		name    string
		edit    func(*http.Request)
		code    errcode.Code
		audited bool
	}
	for _, rt := range e.h.Routes() {
		t.Run(rt.Name, func(t *testing.T) {
			public, hasBody := rt.Class == ClassPublic, bodyLimit(specNamed(t, rt.Name)) > 0
			cases := []refusal{{"wrong_method", func(r *http.Request) { r.Method = http.MethodPatch }, access.CodeMethodNotAllowed, false}}
			if rt.Name != "authState" {
				cases = append(cases, refusal{"plain@home", func(r *http.Request) { r.TLS = nil; r.AddCookie(session) }, access.CodeHTTPSRequired, false})
			}
			if rt.Method != http.MethodGet {
				cases = append(cases, refusal{"cross_origin", func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "cross-site"); r.AddCookie(session) }, access.CodeCrossOrigin, false})
			}
			if hasBody && public {
				cases = append(cases, refusal{"malformed", func(r *http.Request) { r.Header.Set("Content-Type", "text/plain") }, access.CodeUnsupportedMediaType, false})
			}
			if !public {
				cases = append(cases,
					refusal{"no_credential", func(*http.Request) {}, access.CodeAuthRequired, false},
					refusal{"stale_session", func(r *http.Request) { r.AddCookie(stale) }, access.CodeSessionExpired, true})
			}
			if hasBody && !public {
				cases = append(cases, refusal{"malformed_after_session", func(r *http.Request) { r.Header.Set("Content-Type", "text/plain"); r.AddCookie(session) }, access.CodeUnsupportedMediaType, true})
			}
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					r := requestFor(rt, censusPathValue(t, rt), censusBody(t, rt))
					tc.edit(r)
					errsBefore, auditsBefore := len(e.errs.all()), len(e.audits.all())
					w := do(rt, r)
					errs, events := e.errs.all()[errsBefore:], e.audits.all()[auditsBefore:]
					if len(errs) != 1 || errs[0].Code != tc.code {
						t.Fatalf("status %d errors %+v, want one %s", w.Code, errs, tc.code)
					}
					want := routeFailureKinds[rt.Name]
					switch {
					case tc.audited && (len(events) != 1 || events[0].Kind != want):
						t.Errorf("events %+v, want one %s", events, want)
					case !tc.audited && len(events) != 0:
						t.Errorf("events %+v, want none: the request log records this refusal", events)
					}
				})
			}
		})
	}
}

// TestARefusalHasItsLine: docs/log-lines.md. One line for each refusal, the same in
// every app, also where the app has no Audit. It names the account, and nothing else of
// what somebody typed.
func TestARefusalHasItsLine(t *testing.T) {
	e := newEnv(t, envOptions{})
	e.createUser(t, "alice@home", userRights)
	alice := e.user(t, "alice@home").ID
	const typed = "hunter2-in-the-wrong-field"
	for _, tc := range []struct {
		name, route, body, line, reason string
		cookie                          *http.Cookie
		user                            int64
		unknown                         bool
	}{
		{name: "a wrong password", route: "authLoginPassword", body: jsonBody(t, LoginRequest{Username: "alice@home", Password: typed}), line: "auth.sign_in.refused", reason: "invalid_credentials", user: alice},
		{name: "a name of nobody", route: "authLoginPassword", body: jsonBody(t, LoginRequest{Username: typed, Password: typed}), line: "auth.sign_in.refused", reason: "invalid_credentials", unknown: true},
		{name: "a confirmation", route: "authStepUpPassword", body: jsonBody(t, PasswordRequest{Password: typed}), cookie: e.sessionCookie(t, "alice@home"), line: "auth.step_up.refused", reason: "invalid_credentials", user: alice},
		{name: "a session of nobody", route: "authStepUpPassword", body: jsonBody(t, PasswordRequest{Password: typed}), cookie: &http.Cookie{Name: e.sessionCookie(t, "alice@home").Name, Value: strings.Repeat("0", 64)}, line: "auth.credential.refused", reason: "session_unknown"},
		{name: "another call", route: "authInviteAcceptPassword", body: jsonBody(t, InviteAcceptRequest{Token: typed, Password: typed}), line: "auth.request.refused"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := len(e.logs.Records("auth."))
			rt := e.route(t, tc.route)
			var cookies []*http.Cookie
			if tc.cookie != nil {
				cookies = append(cookies, tc.cookie)
			}
			if w := do(rt, request(rt, tc.body, cookies...)); w.Code < 400 {
				t.Fatalf("%s = %d, want a refusal", tc.route, w.Code)
			}
			lines := e.logs.Records("auth.")[before:]
			if len(lines) != 1 || lines[0].Message != tc.line {
				t.Fatalf("lines = %v, want one %s", lines, tc.line)
			}
			got := map[string]slog.Value{}
			lines[0].Attrs(func(a slog.Attr) bool {
				if strings.Contains(a.Value.String(), typed) {
					t.Errorf("%s = %q repeats what was typed", a.Key, a.Value)
				}
				got[a.Key] = a.Value
				return true
			})
			if tc.reason != "" && got["reason"].String() != tc.reason || got["route"].String() != tc.route || got["client_ip"].String() == "" {
				t.Errorf("reason = %v, route = %v, client_ip = %v; want %q, %q and the address", got["reason"], got["route"], got["client_ip"], tc.reason, tc.route)
			}
			id, named := got["user_id"]
			if named != (tc.user != 0) || named && id.Int64() != tc.user {
				t.Errorf("user_id = %v, want %d", id, tc.user)
			}
			if name, has := got["username"]; has != named || has && name.String() != "alice@home" {
				t.Errorf("username = %v beside user_id = %v, want both or none", name, id)
			}
			if _, marked := got["name_unknown"]; marked != tc.unknown {
				t.Errorf("name_unknown is there = %t, want %t", marked, tc.unknown)
			}
		})
	}
}
