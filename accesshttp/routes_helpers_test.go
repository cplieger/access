package accesshttp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/ratelimit"
	"github.com/cplieger/go/core/masked"
)

// testClientIP is httptest.NewRequest's RemoteAddr host, the address the
// default resolver hands account.
var testClientIP = netip.MustParseAddr("192.0.2.1")

// refusingPolicy refuses the listed operations and lets RightsPolicy decide
// the rest.
type refusingPolicy map[account.Operation]bool

func (refusingPolicy) SingleUser() bool { return false }

func (p refusingPolicy) Authorize(ctx context.Context, d account.Decision) error {
	if p[d.Op] {
		return &account.PolicyError{Reason: "test_refused"}
	}
	return account.RightsPolicy{}.Authorize(ctx, d)
}

func refuse(ops ...account.Operation) func(*account.Config) {
	p := refusingPolicy{}
	for _, op := range ops {
		p[op] = true
	}
	return func(c *account.Config) { c.Policy = p }
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// breachDown is a breach client that never reaches the service, under
// BreachFailClosed.
var breachDown = envOptions{
	rules: func(r *account.Rules) { r.Breach = account.BreachFailClosed },
	edit: func(c *account.Config) {
		c.Breach = &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			return nil, errors.New("breach service down")
		})}
	},
}

// ipLimit lets one attempt and one request through per IP.
func ipLimit(c *ratelimit.Config) {
	one := ratelimit.Rate{Limit: 1, Window: c.IP.Window}
	c.IP, c.Request = one, one
}

// spendAttempt fails the one IP attempt ipLimit allows the test client.
func (e *env) spendAttempt(t testing.TB) {
	t.Helper()
	e.spendAttemptOf(t, testClientIP)
}

// spendAttemptOf fails the one IP attempt ipLimit allows ip.
func (e *env) spendAttemptOf(t testing.TB, ip netip.Addr) {
	t.Helper()
	res, err := e.limiter.Attempt(ratelimit.Attempt{IP: ratelimit.IPKey(ip)})
	if err != nil {
		t.Fatalf("Attempt: %v", err)
	}
	res.Fail()
}

// spendRequest takes the one IP request ipLimit allows the test client.
func (e *env) spendRequest(t testing.TB) {
	t.Helper()
	if err := e.limiter.Request(ratelimit.IPKey(testClientIP)); err != nil {
		t.Fatalf("Request: %v", err)
	}
}

// holdBudget reserves the whole hash budget until the test ends, so any
// hash or verify answers access.ErrHashBusy after hashWait.
func (e *env) holdBudget(t testing.TB) {
	t.Helper()
	for {
		permit, err := e.hasher.Reserve(t.Context())
		if err != nil {
			if !errors.Is(err, access.ErrHashBusy) {
				t.Fatalf("Reserve: %v", err)
			}
			return
		}
		t.Cleanup(permit.Release)
	}
}

// shutdown closes the Service, so each operation answers ErrServiceClosed.
func (e *env) shutdown(t testing.TB) {
	t.Helper()
	if err := e.svc.Shutdown(t.Context()); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
}

// user is name as stored.
func (e *env) user(t testing.TB, name string) *access.User {
	t.Helper()
	u, found, err := e.mem.UserByUsername(t.Context(), name)
	if err != nil || !found {
		t.Fatalf("UserByUsername(%s) = %v, %v", name, found, err)
	}
	return u
}

// principal is what the Authenticator grants a request carrying cookie.
func (e *env) principal(t testing.TB, cookie *http.Cookie) access.Principal {
	t.Helper()
	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, testOrigin+"/", http.NoBody)
	r.AddCookie(cookie)
	p, err := e.authn.Authenticate(r)
	if err != nil {
		t.Fatalf("Authenticate: %v", err)
	}
	return p
}

// enrol registers a new device's passkey for name through the Service.
func (e *env) enrol(t testing.TB, name string) *accesstest.PasskeyDevice {
	t.Helper()
	return e.enrolFrom(t, e.sessionCookie(t, name))
}

// enrolFrom registers a new device for cookie's session's user, and
// returns it.
func (e *env) enrolFrom(t testing.TB, cookie *http.Cookie) *accesstest.PasskeyDevice {
	t.Helper()
	dev := accesstest.NewPasskeyDevice(t)
	p := e.principal(t, cookie)
	pc, err := e.svc.PasskeyRegisterBegin(t.Context(), account.Client{Secure: true, Host: testRPID, Origin: testOriginOf(t)}, p, account.SecondFactorProof{})
	if err != nil {
		t.Fatalf("PasskeyRegisterBegin: %v", err)
	}
	if _, err := e.svc.PasskeyRegisterFinish(t.Context(), p, pc.ID, bytes.NewReader(dev.Register(pc.Options))); err != nil {
		t.Fatalf("PasskeyRegisterFinish: %v", err)
	}
	return dev
}

// cookie is the session cookie carrying token.
func (e *env) cookie(token masked.Secret) *http.Cookie {
	cfg := e.authn.Cookie()
	return &http.Cookie{Name: cfg.CookieName(), Value: token.Reveal()}
}

// invite is an invite link for a user without users, issued by admin root, which it
// stores first.
func (e *env) invite(t testing.TB) masked.Secret {
	t.Helper()
	e.createUser(t, "root@home", adminRights)
	issued, err := e.svc.CreateInvite(t.Context(), e.principal(t, e.sessionCookie(t, "root@home")), account.NewUser{Username: "invitee@home", Rights: userRights}, 0, account.DeliverLink)
	if err != nil {
		t.Fatalf("CreateInvite: %v", err)
	}
	return issued.Plaintext
}

// vanishing deletes the caller's user, and with it its sessions, before
// each operation it wraps runs, as a write outside account would between
// the guard and the operation.
type vanishing struct {
	accountAPI
	mem accesstest.DirectStore
}

func vanish(e *env, s *account.Service) accountAPI { return vanishing{accountAPI: s, mem: e.mem} }

func (v vanishing) drop(ctx context.Context, p access.Principal) {
	_ = v.mem.DeleteUser(ctx, p.User.ID)
}

func (v vanishing) dropActor(ctx context.Context, a account.Actor) {
	if p, ok := a.Principal(); ok {
		v.drop(ctx, p)
	}
}

func (v vanishing) BeginAddress(ctx context.Context, c account.Client, p access.Principal, name string) (account.Me, error) {
	if name == "gone@home" {
		v.drop(ctx, p)
	}
	return v.accountAPI.BeginAddress(ctx, c, p, name)
}

func (v vanishing) FinishAddress(ctx context.Context, c account.Client, p access.Principal, code string) (account.Me, error) {
	v.drop(ctx, p)
	return v.accountAPI.FinishAddress(ctx, c, p, code)
}

func (v vanishing) CreateUser(ctx context.Context, a account.Actor, in account.NewUser) (*access.User, error) {
	v.dropActor(ctx, a)
	return v.accountAPI.CreateUser(ctx, a, in)
}

func (v vanishing) UpdateUser(ctx context.Context, p access.Principal, userID int64, ch account.UserChange) (*access.User, error) {
	v.drop(ctx, p)
	return v.accountAPI.UpdateUser(ctx, p, userID, ch)
}

func (v vanishing) DeleteUsers(ctx context.Context, p access.Principal, d account.Deletion) (account.Deleted, error) {
	v.drop(ctx, p)
	return v.accountAPI.DeleteUsers(ctx, p, d)
}

func (v vanishing) AdminUnlinkOIDC(ctx context.Context, a account.Actor, userID int64) error {
	v.dropActor(ctx, a)
	return v.accountAPI.AdminUnlinkOIDC(ctx, a, userID)
}

func (v vanishing) CreateInvite(ctx context.Context, p access.Principal, in account.NewUser, ttl time.Duration, how account.Delivery) (account.IssuedToken, error) {
	v.drop(ctx, p)
	return v.accountAPI.CreateInvite(ctx, p, in, ttl, how)
}

func (v vanishing) ForgetUserBrowsers(ctx context.Context, p access.Principal, userID int64, id string) error {
	v.drop(ctx, p)
	return v.accountAPI.ForgetUserBrowsers(ctx, p, userID, id)
}

func (v vanishing) RemoveFactors(ctx context.Context, p access.Principal, userID int64, lost account.Lost) (account.WayBack, error) {
	v.drop(ctx, p)
	return v.accountAPI.RemoveFactors(ctx, p, userID, lost)
}

func (v vanishing) SendInvite(ctx context.Context, p access.Principal, id string) (account.IssuedToken, error) {
	v.drop(ctx, p)
	return v.accountAPI.SendInvite(ctx, p, id)
}

func (v vanishing) RevokeInvite(ctx context.Context, p access.Principal, id string) error {
	v.drop(ctx, p)
	return v.accountAPI.RevokeInvite(ctx, p, id)
}

func (v vanishing) SetOwner(ctx context.Context, a account.Actor, userID int64, owner bool) (*access.User, error) {
	v.dropActor(ctx, a)
	return v.accountAPI.SetOwner(ctx, a, userID, owner)
}

func (v vanishing) GiveTemporaryPassword(ctx context.Context, p access.Principal, userID int64, keepKeys bool) (account.IssuedTemporaryPassword, error) {
	v.dropActor(ctx, account.As(p))
	return v.accountAPI.GiveTemporaryPassword(ctx, p, userID, keepKeys)
}

func (v vanishing) ApplySSO(ctx context.Context, a account.Actor, mode account.SSOMode) error {
	v.dropActor(ctx, a)
	return v.accountAPI.ApplySSO(ctx, a, mode)
}

func (v vanishing) RevokeAnyAPIKey(ctx context.Context, a account.Actor, id int64) error {
	v.dropActor(ctx, a)
	return v.accountAPI.RevokeAnyAPIKey(ctx, a, id)
}

func (v vanishing) LinkPendingOIDC(ctx context.Context, c account.Client, p access.Principal, w http.ResponseWriter, r *http.Request, attempt account.PendingAttempt) (account.Issued, account.Me, error) {
	v.drop(ctx, p)
	return v.accountAPI.LinkPendingOIDC(ctx, c, p, w, r, attempt)
}

func (v vanishing) OIDCStartStepUp(c account.Client, p access.Principal, w http.ResponseWriter, r *http.Request, redirect string) (string, error) {
	v.drop(r.Context(), p)
	return v.accountAPI.OIDCStartStepUp(c, p, w, r, redirect)
}

func (v vanishing) UnlinkOIDC(ctx context.Context, p access.Principal) error {
	v.drop(ctx, p)
	return v.accountAPI.UnlinkOIDC(ctx, p)
}

func (v vanishing) StepUpCode(ctx context.Context, c account.Client, p access.Principal, code string) (account.Issued, error) {
	v.drop(ctx, p)
	return v.accountAPI.StepUpCode(ctx, c, p, code)
}

func (v vanishing) BeginTOTP(ctx context.Context, c account.Client, p access.Principal) (account.TOTPEnrolment, error) {
	v.drop(ctx, p)
	return v.accountAPI.BeginTOTP(ctx, c, p)
}

func (v vanishing) FinishTOTP(ctx context.Context, c account.Client, p access.Principal, in account.TOTPFinish) (account.Enrolled, error) {
	v.drop(ctx, p)
	return v.accountAPI.FinishTOTP(ctx, c, p, in)
}

func (v vanishing) RemoveTOTP(ctx context.Context, c account.Client, p access.Principal, rm account.Removal) error {
	v.drop(ctx, p)
	return v.accountAPI.RemoveTOTP(ctx, c, p, rm)
}

func (v vanishing) Passkeys(ctx context.Context, p access.Principal) ([]account.Passkey, error) {
	v.drop(ctx, p)
	return v.accountAPI.Passkeys(ctx, p)
}

func (v vanishing) Me(ctx context.Context, c account.Client, p access.Principal) (account.Me, error) {
	v.drop(ctx, p)
	return v.accountAPI.Me(ctx, c, p)
}

func (v vanishing) UpdateProfile(ctx context.Context, c account.Client, p access.Principal, displayName string) (account.Me, error) {
	v.drop(ctx, p)
	return v.accountAPI.UpdateProfile(ctx, c, p, displayName)
}

func (v vanishing) RegenerateRecoveryCode(ctx context.Context, c account.Client, p access.Principal, proof account.SecondFactorProof) (masked.Secret, error) {
	v.drop(ctx, p)
	return v.accountAPI.RegenerateRecoveryCode(ctx, c, p, proof)
}

func (v vanishing) SetPassword(ctx context.Context, c account.Client, p access.Principal, ch account.PasswordChange) (account.PasswordSet, error) {
	v.drop(ctx, p)
	return v.accountAPI.SetPassword(ctx, c, p, ch)
}

func (v vanishing) RemovePassword(ctx context.Context, c account.Client, p access.Principal, current masked.Secret) (account.Issued, error) {
	v.drop(ctx, p)
	return v.accountAPI.RemovePassword(ctx, c, p, current)
}

func (v vanishing) StepUpPasskeyBegin(ctx context.Context, c account.Client, p access.Principal) (account.PendingCeremony, error) {
	v.drop(ctx, p)
	return v.accountAPI.StepUpPasskeyBegin(ctx, c, p)
}

func (v vanishing) StepUpPasskeyFinish(ctx context.Context, c account.Client, p access.Principal, id string, body io.Reader) (account.Issued, error) {
	v.drop(ctx, p)
	return v.accountAPI.StepUpPasskeyFinish(ctx, c, p, id, body)
}

func (v vanishing) PasskeyRegisterBegin(ctx context.Context, c account.Client, p access.Principal, proof account.SecondFactorProof) (account.PendingCeremony, error) {
	v.drop(ctx, p)
	return v.accountAPI.PasskeyRegisterBegin(ctx, c, p, proof)
}

func (v vanishing) PasskeyRegisterFinish(ctx context.Context, p access.Principal, id string, body io.Reader) (account.Registered, error) {
	v.drop(ctx, p)
	return v.accountAPI.PasskeyRegisterFinish(ctx, p, id, body)
}

func (v vanishing) RemovePasskey(ctx context.Context, c account.Client, p access.Principal, id int64, rm account.Removal) error {
	v.drop(ctx, p)
	return v.accountAPI.RemovePasskey(ctx, c, p, id, rm)
}

func (v vanishing) WebAuthnSignals(ctx context.Context, p access.Principal) (json.RawMessage, error) {
	v.drop(ctx, p)
	return v.accountAPI.WebAuthnSignals(ctx, p)
}

func (v vanishing) RenamePasskey(ctx context.Context, p access.Principal, id int64, name string) error {
	v.drop(ctx, p)
	return v.accountAPI.RenamePasskey(ctx, p, id, name)
}

func (v vanishing) RenameSession(ctx context.Context, p access.Principal, in account.SessionLabel) error {
	v.drop(ctx, p)
	return v.accountAPI.RenameSession(ctx, p, in)
}

func (v vanishing) RevokeSession(ctx context.Context, p access.Principal, id string) error {
	v.drop(ctx, p)
	return v.accountAPI.RevokeSession(ctx, p, id)
}

func (v vanishing) PagePresent(ctx context.Context, p access.Principal) error {
	v.drop(ctx, p)
	return v.accountAPI.PagePresent(ctx, p)
}

func (v vanishing) RenewSession(ctx context.Context, p access.Principal, cookie masked.Secret) (account.Renewal, error) {
	v.drop(ctx, p)
	return v.accountAPI.RenewSession(ctx, p, cookie)
}

func (v vanishing) RevokeOtherSessions(ctx context.Context, p access.Principal) error {
	v.drop(ctx, p)
	return v.accountAPI.RevokeOtherSessions(ctx, p)
}

func (v vanishing) ForgetBrowser(ctx context.Context, p access.Principal, id string) (bool, error) {
	v.drop(ctx, p)
	return v.accountAPI.ForgetBrowser(ctx, p, id)
}

func (v vanishing) ForgetOtherBrowsers(ctx context.Context, p access.Principal) error {
	v.drop(ctx, p)
	return v.accountAPI.ForgetOtherBrowsers(ctx, p)
}

func (v vanishing) RenameAPIKey(ctx context.Context, p access.Principal, id int64, label string) error {
	v.drop(ctx, p)
	return v.accountAPI.RenameAPIKey(ctx, p, id, label)
}

func (v vanishing) SetAPIKeyRights(ctx context.Context, p access.Principal, id int64, rights []string) error {
	v.drop(ctx, p)
	return v.accountAPI.SetAPIKeyRights(ctx, p, id, rights)
}

func (v vanishing) PauseAPIKey(ctx context.Context, p access.Principal, id int64) error {
	v.drop(ctx, p)
	return v.accountAPI.PauseAPIKey(ctx, p, id)
}

func (v vanishing) ResumeAPIKey(ctx context.Context, p access.Principal, id int64) error {
	v.drop(ctx, p)
	return v.accountAPI.ResumeAPIKey(ctx, p, id)
}

func (v vanishing) KeySelf(ctx context.Context, p access.Principal) (access.Key, error) {
	v.drop(ctx, p)
	return v.accountAPI.KeySelf(ctx, p)
}

func (v vanishing) RevokeAPIKey(ctx context.Context, p access.Principal, id int64) error {
	v.drop(ctx, p)
	return v.accountAPI.RevokeAPIKey(ctx, p, id)
}

// ending deletes the caller's session before each operation it wraps runs,
// so the operation's rotation finds it gone.
type ending struct {
	accountAPI
	mem accesstest.DirectStore
}

func (x ending) drop(ctx context.Context, p access.Principal) {
	_ = x.mem.DeleteSession(ctx, access.SessionRef{ID: p.SessionID, UserID: p.User.ID})
}

func (x ending) StepUpPassword(ctx context.Context, c account.Client, p access.Principal, password masked.Secret, code string) (account.Issued, error) {
	x.drop(ctx, p)
	return x.accountAPI.StepUpPassword(ctx, c, p, password, code)
}

func (x ending) CreateAPIKey(ctx context.Context, a account.Actor, userID int64, in account.NewKey) (account.CreatedKey, error) {
	if p, ok := a.Principal(); ok {
		x.drop(ctx, p)
	}
	return x.accountAPI.CreateAPIKey(ctx, a, userID, in)
}

func (x ending) RotateAPIKey(ctx context.Context, a account.Actor, id int64) (account.RotatedKey, error) {
	if p, ok := a.Principal(); ok {
		x.drop(ctx, p)
	}
	return x.accountAPI.RotateAPIKey(ctx, a, id)
}

// ends wraps the account in ending.
var ends = envOptions{wrap: func(e *env, s *account.Service) accountAPI { return ending{accountAPI: s, mem: e.mem} }}

// jsonBytes marshals v or fails the test.
func jsonBytes(t testing.TB, v any) []byte {
	t.Helper()
	return []byte(jsonBody(t, v))
}

// begin serves a WebAuthn begin route and returns its ceremony ID and the
// options the browser hands the authenticator.
func (e *env) begin(t testing.TB, name, rawQuery, body string, cookies ...*http.Cookie) (id string, options []byte) {
	t.Helper()
	rt := e.route(t, name)
	r := request(rt, body, cookies...)
	r.URL.RawQuery = rawQuery
	w := do(rt, r)
	if w.Code != http.StatusOK {
		t.Fatalf("%s: status %d, errors %+v", name, w.Code, e.errs.all())
	}
	var resp CeremonyResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("%s: decode %q: %v", name, w.Body.String(), err)
	}
	return resp.Ceremony, resp.PublicKey
}

// finish is a WebAuthn finish request for rt carrying credential.
func finish(rt Route, ceremonyID string, credential []byte, cookies ...*http.Cookie) *http.Request {
	r := request(rt, string(credential), cookies...)
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set(CeremonyHeader, ceremonyID)
	return r
}

// notDiscoverable rewrites a registration body so its client reports the
// credential as not discoverable.
func notDiscoverable(t testing.TB, body []byte) []byte {
	t.Helper()
	var v map[string]any
	if err := json.Unmarshal(body, &v); err != nil {
		t.Fatalf("decode credential: %v", err)
	}
	v["clientExtensionResults"] = map[string]any{"credProps": map[string]any{"rk": false}}
	return jsonBytes(t, v)
}

// cookieNamed is the Set-Cookie w set for name, or nil.
func cookieNamed(w *httptest.ResponseRecorder, name string) *http.Cookie {
	for _, c := range w.Result().Cookies() {
		if c.Name == name {
			return c
		}
	}
	return nil
}

// names are the cookie names a request to testOrigin uses, the device
// cookie's derived here by hand rather than through deviceCookie.
func (e *env) names() (session, device string) {
	cfg := e.authn.Cookie()
	dcfg := cfg.Derive("device", http.SameSiteLaxMode)
	return cfg.CookieName(), dcfg.CookieName()
}

// requireSignedIn checks a SignedInResponse for name with a session and a
// device cookie, and returns the session cookie.
func (e *env) requireSignedIn(t testing.TB, w *httptest.ResponseRecorder, name string) *http.Cookie {
	t.Helper()
	if w.Code != http.StatusOK {
		t.Fatalf("status %d, errors %+v, want 200", w.Code, e.errs.all())
	}
	var resp SignedInResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode %q: %v", w.Body.String(), err)
	}
	return e.checkSignedIn(t, w, &resp, name)
}

// requireLoggedIn is requireSignedIn for a sign-in step's SignInOutcome,
// which must be its signed_in arm.
func (e *env) requireLoggedIn(t testing.TB, w *httptest.ResponseRecorder, name string) {
	t.Helper()
	if w.Code != http.StatusOK {
		t.Fatalf("status %d, errors %+v, want 200", w.Code, e.errs.all())
	}
	var out SignInOutcome
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || out.SignedIn == nil || out.Pending != nil {
		t.Fatalf("decode %q = %v, want the signed_in arm alone", w.Body.String(), err)
	}
	e.checkSignedIn(t, w, out.SignedIn, name)
}

// checkSignedIn is the check of requireSignedIn and requireLoggedIn.
func (e *env) checkSignedIn(t testing.TB, w *httptest.ResponseRecorder, resp *SignedInResponse, name string) *http.Cookie {
	t.Helper()
	u := e.user(t, name)
	want := AccountView{ID: Number(u.ID), Username: u.Username, DisplayName: u.DisplayName, Rights: personRights(e.svc.Rights(), u), OIDCLinked: !u.OIDC.IsZero(), Owner: u.Owner}
	got := resp.User
	if !got.CreatedAt.Equal(u.CreatedAt) {
		t.Errorf("user created_at %v, want the stored %v", got.CreatedAt, u.CreatedAt)
	}
	got.CreatedAt = time.Time{}
	if !reflect.DeepEqual(got, want) || resp.SessionID == "" {
		t.Errorf("signed in %+v, want user %+v with a session ID", resp, want)
	}
	sessionName, deviceName := e.names()
	session, device := cookieNamed(w, sessionName), cookieNamed(w, deviceName)
	if session == nil || session.Value == "" || device == nil || device.Value == "" || device.Value == session.Value {
		t.Fatalf("cookies %v, want a session and a separate device cookie", w.Result().Cookies())
	}
	if session.MaxAge != 0 {
		t.Errorf("session cookie Max-Age %d, want one the browser drops when it closes", session.MaxAge)
	}
	if got := e.principal(t, session); got.SessionID != resp.SessionID || !got.IsSession() {
		t.Errorf("session cookie authenticates %+v, want full session %s", got, resp.SessionID)
	}
	return session
}

// trustLimits lets one failure from an untrusted client spend an account's
// whole untrusted budget, so requireKnownBrowser can tell a device cookie
// the limiter trusts from any other value.
var trustLimits = envOptions{limits: func(c *ratelimit.Config) { c.Account = ratelimit.Rate{Limit: 1, Window: time.Hour} }}

// requireKnownBrowser checks that device is the cookie of a browser name's
// account knows: once a failure without it spends name's budget of new
// browsers, a password sign-in without it is refused as a wrong password,
// its audit naming account_limited, and one presenting it is admitted. e
// is built with trustLimits.
func (e *env) requireKnownBrowser(t *testing.T, name string, device *http.Cookie) {
	t.Helper()
	rt := e.route(t, "authLoginPassword")
	do(rt, e.post(t, "authLoginPassword", jsonBody(t, LoginRequest{Username: name, Password: "not-" + testPassword})))
	w := do(rt, e.post(t, "authLoginPassword", signInBody(t, name)))
	if audits := e.audits.all(); w.Code != http.StatusForbidden || len(audits) == 0 || audits[len(audits)-1].Reason != "account_limited" {
		t.Fatalf("fixture: a new browser's sign-in after the failure answered %d, audits %+v; want 403 from the full window (account_limited)", w.Code, audits)
	}
	known := do(rt, e.post(t, "authLoginPassword", signInBody(t, name), &http.Cookie{Name: device.Name, Value: device.Value}))
	if known.Code != http.StatusOK {
		t.Errorf("a sign-in presenting the device cookie answered %d, errors %+v; want 200", known.Code, e.errs.all())
	}
}

// requireLinkRotated checks that a link's response set a session cookie
// for name's full session and no device cookie:
// a link is neither a sign-in nor a step-up.
func (e *env) requireLinkRotated(t testing.TB, w *httptest.ResponseRecorder, name string) {
	t.Helper()
	sessionName, deviceName := e.names()
	sc := cookieNamed(w, sessionName)
	if sc == nil || sc.Value == "" {
		t.Fatalf("Set-Cookie %v, want a rotated session cookie", w.Result().Cookies())
	}
	if p := e.principal(t, sc); p.User.Username != name || !p.IsSession() {
		t.Errorf("rotated cookie authenticates %+v, want %s's full session", p, name)
	}
	if sc.MaxAge != 0 {
		t.Errorf("session cookie Max-Age %d, want one the browser drops when it closes", sc.MaxAge)
	}
	if d := cookieNamed(w, deviceName); d != nil {
		t.Errorf("a link set the device cookie %v", d)
	}
}

// requireCleared checks that w cleared the session cookie.
func (e *env) requireCleared(t testing.TB, w *httptest.ResponseRecorder) {
	t.Helper()
	sessionName, _ := e.names()
	if c := cookieNamed(w, sessionName); c == nil || c.MaxAge >= 0 || c.Value != "" {
		t.Errorf("session Set-Cookie %v, want a clearing one", c)
	}
}

// signInBody is a LoginRequest for name with testPassword.
func signInBody(t testing.TB, name string) string {
	t.Helper()
	return jsonBody(t, LoginRequest{Username: name, Password: testPassword})
}

// longBody is n bytes of JSON-looking filler.
func longBody(n int) string { return `"` + strings.Repeat("a", n-2) + `"` }

// longObject is a JSON object of exactly n bytes, for a passkey finish,
// whose body must be an object.
func longObject(n int) string { return `{"a":"` + strings.Repeat("a", n-8) + `"}` }
