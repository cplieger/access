package accesshttp

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest/fixturestore"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/internal/capture"
	"github.com/cplieger/access/internal/printcheck"
	"github.com/cplieger/access/oidc"
	"github.com/cplieger/access/ratelimit"
	"github.com/cplieger/access/totp"
)

// The homelab install the drill reaches: its app port by IP address, over
// plain HTTP and over its self-signed HTTPS listener.
const (
	drillPlain  = "http://192.168.1.10:8080"
	drillSecure = "https://192.168.1.10:8443"
	drillOwner  = "owner"
)

// The drill's recognisable dummy passwords, which no sink may hold.
const (
	drillFirstPassword    = "drill-first-password-7Qk2"     // gitleaks:allow (test fixture password)
	drillChosenPassword   = "drill-chosen-password-9Lm4"    // gitleaks:allow (test fixture password)
	drillUnlockedPassword = "drill-unlocked-password-3Rt8"  // gitleaks:allow (test fixture password)
	drillRecoveredPass    = "drill-recovered-password-5Wx1" // gitleaks:allow (test fixture password)
	drillWrongPassword    = "drill-wrong-password-0Zz0"     // gitleaks:allow (test fixture password)
)

// homelab is one install across restarts: the store's directory, the
// switches its settings hold, and every sink the drill scans at the end.
type homelab struct {
	dir     string
	sealer  *access.Sealer
	offset  atomic.Int64 // added to the account clock, so each code is a new step
	pwOff   atomic.Bool  // the app's own "password sign-in off" setting
	rule    bool         // Rules.RequireSecondFactor
	envs    []*env
	scan    printcheck.Scan
	sinks   []*capture.Recorder
	current *env
}

func newHomelab(t *testing.T, rule bool) *homelab {
	t.Helper()
	sealer, err := access.NewSealer([]byte("drill-totp-sealer-key-32-bytes!!"))
	if err != nil {
		t.Fatalf("NewSealer: %v", err)
	}
	return &homelab{dir: t.TempDir(), sealer: sealer, rule: rule}
}

func (h *homelab) now() time.Time { return time.Now().Add(time.Duration(h.offset.Load())) }

// start opens the store on disk and starts the app on it; provider is what
// single sign-on resolves to.
func (h *homelab) start(t *testing.T, provider func() *oidc.Provider) *env {
	t.Helper()
	mem, err := fixturestore.Open(h.dir)
	if err != nil {
		t.Fatalf("fixturestore.Open: %v", err)
	}
	e := newEnv(t, envOptions{
		mem: mem,
		limits: func(c *ratelimit.Config) {
			for _, r := range []*ratelimit.Rate{&c.IP, &c.Account, &c.Device, &c.Request} {
				r.Limit = 10000
			}
		},
		rules: func(r *account.Rules) {
			r.SetupTokenRequired = nil
			r.HTTPSOrigin = drillSecure
			r.RequireSecondFactor = h.rule
			r.DisablePasswordLogin = h.pwOff.Load()
		},
		edit: func(c *account.Config) {
			c.Now = h.now
			c.TOTP = account.TOTPConfig{Sealer: h.sealer, Issuer: "Homelab"}
			if provider != nil {
				c.OIDC = oidc.Method(provider)
			}
		},
	})
	h.envs = append(h.envs, e)
	h.sinks = append(h.sinks, e.logs)
	h.current = e
	return e
}

// restart stops the app and its store, as a container restart does, and
// starts it again on the same directory.
func (h *homelab) restart(t *testing.T, provider func() *oidc.Provider) *env {
	t.Helper()
	if err := h.current.svc.Shutdown(t.Context()); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	if err := h.current.mem.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	return h.start(t, provider)
}

// visitor is one browser on the install's HTTPS address.
type visitor struct {
	h *homelab
	b *browser
}

func (h *homelab) browser(t *testing.T) *visitor {
	t.Helper()
	return &visitor{h: h, b: newBrowserAt(t, drillSecure)}
}

// send first sends the request as it would cross plain HTTP, carrying
// every cookie this browser holds, and requires 403 auth_https_required
// with no cookie set and the store unchanged; then it sends it over HTTPS.
func (v *visitor) send(t *testing.T, name, body string) *httptest.ResponseRecorder {
	t.Helper()
	e := v.h.current
	rt := e.route(t, name)
	plain := requestAt(drillPlain, rt.Path, rt, body)
	for _, c := range v.b.jar.Cookies(v.b.app) {
		plain.AddCookie(c)
	}
	before := v.h.storeImage(t)
	errs := len(e.errs.all())
	w := do(rt, plain)
	got := e.errs.all()[errs:]
	if w.Code != http.StatusForbidden || len(got) != 1 || got[0].Code != access.CodeHTTPSRequired {
		t.Fatalf("%s over plain HTTP: status %d, refusals %+v; want 403 auth_https_required", name, w.Code, got)
	}
	if c := w.Result().Cookies(); len(c) != 0 {
		t.Fatalf("%s over plain HTTP set cookies %v", name, c)
	}
	if after := v.h.storeImage(t); !bytes.Equal(after, before) {
		t.Fatalf("%s over plain HTTP changed the store", name)
	}
	return v.b.send(rt, v.b.request(rt, body))
}

// storeImage is the store's file, which holds every record, so a refused
// request can be shown to have written nothing; nil before the first write.
func (h *homelab) storeImage(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(h.dir, "store.json"))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("read the store file: %v", err)
	}
	return b
}

// outcome sends a sign-in step and decodes its 200 SignInOutcome.
func (v *visitor) outcome(t *testing.T, name string, body any) SignInOutcome {
	t.Helper()
	w := v.send(t, name, jsonBody(t, body))
	out := decoded[SignInOutcome](t, v.h.current, w, http.StatusOK)
	if out.Pending != nil {
		v.h.scan.Add("a pending sign-in's ticket", out.Pending.Ticket)
	}
	if out.SignedIn != nil {
		v.h.scan.Add("a recovery code", out.SignedIn.RecoveryCode)
	}
	if out.CredentialSet != nil {
		v.h.scan.Add("a recovery code", out.CredentialSet.RecoveryCode)
	}
	for _, c := range w.Result().Cookies() {
		v.h.scan.Add("a cookie", c.Value)
	}
	return out
}

func (v *visitor) login(t *testing.T, password string) SignInOutcome {
	t.Helper()
	return v.outcome(t, "authLoginPassword", LoginRequest{Username: drillOwner, Password: password})
}

// code answers a pending second-factor step with the authenticator's
// code for a step no earlier code used.
func (v *visitor) code(t *testing.T, p *Pending, secret []byte) SignInOutcome {
	t.Helper()
	if p == nil || p.Next != account.NextSecondFactor || !slices.Contains(p.Methods, PendingTOTP) {
		t.Fatalf("pending %+v, want a second_factor step offering totp", p)
	}
	return v.outcome(t, "authLoginCode", CodeRequest{Ticket: p.Ticket, Code: v.h.nextCode(secret)})
}

func (h *homelab) nextCode(secret []byte) string {
	h.offset.Add(int64(totp.Period))
	c := totp.Code(secret, totp.Step(h.now()))
	h.scan.Code("an authenticator code", c)
	return c
}

// setPassword answers a set_credential step with password and requires
// the credential set and no session (the standard's rule 6.5).
func (v *visitor) setPassword(t *testing.T, p *Pending, password string) {
	t.Helper()
	if p == nil || p.Next != account.NextSetCredential {
		t.Fatalf("pending %+v, want a set_credential step", p)
	}
	if out := v.outcome(t, "authLoginSetPassword", SetPasswordRequest{Ticket: p.Ticket, Password: password}); out.CredentialSet == nil {
		t.Fatalf("set-password = %+v, want credential_set", out)
	}
	if session, _ := v.h.current.names(); v.b.holds(session) {
		t.Fatal("set-password left a session, want none")
	}
}

func requireSignedIn(t *testing.T, out SignInOutcome) {
	t.Helper()
	if out.SignedIn == nil || out.SignedIn.User.Username != drillOwner {
		t.Fatalf("outcome %+v, want the owner signed in", out)
	}
}

// enrolTOTP enrols an authenticator app from v's session and answers its
// secret.
func (v *visitor) enrolTOTP(t *testing.T) []byte {
	t.Helper()
	begin := decoded[TOTPBeginResponse](t, v.h.current, v.send(t, "authTOTPBegin", ""), http.StatusOK)
	secret := v.h.secret(t, begin.Text)
	w := v.send(t, "authTOTPFinish", jsonBody(t, TOTPFinishRequest{Ticket: begin.Ticket, Code: v.h.nextCode(secret)}))
	got := decoded[RecoveryCodeIssuedResponse](t, v.h.current, w, http.StatusOK)
	v.h.scan.Add("a recovery code", got.RecoveryCode)
	return secret
}

func (h *homelab) secret(t *testing.T, text string) []byte {
	t.Helper()
	h.scan.Add("the authenticator secret", text)
	secret, err := unpaddedBase32.DecodeString(text)
	if err != nil {
		t.Fatalf("the otpauth secret %q: %v", text, err)
	}
	return secret
}

// state reads authState over plain HTTP and over HTTPS.
func (h *homelab) state(t *testing.T) (plain, secure StateResponse) {
	t.Helper()
	e := h.current
	rt := e.route(t, "authState")
	plain = decoded[StateResponse](t, e, do(rt, requestAt(drillPlain, rt.Path, rt, "")), http.StatusOK)
	secure = decoded[StateResponse](t, e, do(rt, requestAt(drillSecure, rt.Path, rt, "")), http.StatusOK)
	return plain, secure
}

// firstSetup is the owner's first visit by IP address: plain HTTP offers
// nothing, the admin socket writes the setup token to a private file, and
// the owner sets up over the self-signed HTTPS port.
func (h *homelab) firstSetup(t *testing.T) (*visitor, SignInOutcome) {
	t.Helper()
	e := h.current
	plain, secure := h.state(t)
	if !plain.SetupRequired || plain.Secure || plain.PasswordLogin || plain.Passkeys || !slices.Contains(plain.HTTPSRequired, account.HTTPSSetup) || plain.HTTPSOrigin != drillSecure {
		t.Fatalf("plain state %+v, want setup required behind HTTPS with https_origin", plain)
	}
	if !secure.SetupRequired || !secure.Secure || !secure.PasswordLogin || secure.Passkeys || len(secure.HTTPSRequired) != 0 {
		t.Fatalf("secure state %+v, want setup and password sign-in, no passkeys at an IP address", secure)
	}
	path := filepath.Join(h.dir, "setup-token")
	if _, err := e.svc.IssueSetupTokenFile(t.Context(), account.OutOfBand("socket"), path, 0); err != nil {
		t.Fatalf("IssueSetupTokenFile: %v", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading the setup token: %v", err)
	}
	token, ok := strings.CutSuffix(string(raw), "\n")
	if !ok || strings.ContainsAny(token, "\r\n") {
		t.Fatalf("the setup token file holds %d bytes, want one line", len(raw))
	}
	h.scan.Add("the setup token", token)
	owner := h.browser(t)
	out := owner.outcome(t, "authSetupPassword", SetupPasswordRequest{Token: token, Username: drillOwner, Password: drillFirstPassword})
	return owner, out
}

func (h *homelab) ownerID(t *testing.T) int64 {
	t.Helper()
	return h.current.user(t, drillOwner).ID
}

// issue is the admin socket's temporary password for the owner.
func (h *homelab) issue(t *testing.T, opts account.TemporaryPasswordOptions) string {
	t.Helper()
	got, err := h.current.svc.SetTemporaryPassword(t.Context(), account.OutOfBand("socket"), h.ownerID(t), opts)
	if err != nil {
		t.Fatalf("SetTemporaryPassword: %v", err)
	}
	h.addTemporary(got.Password.Reveal())
	return got.Password.Reveal()
}

func (h *homelab) addTemporary(pw string) {
	h.scan.Add("a temporary password", pw)
	h.scan.Add("a temporary password's canonical form", strings.ReplaceAll(pw, "-", ""))
}

// check scans every sink of every start for the drill's secrets (OWASP
// Logging Cheat Sheet, "Data to exclude").
func (h *homelab) check(t *testing.T, defaults *capture.Recorder) {
	t.Helper()
	for _, pw := range []string{drillFirstPassword, drillChosenPassword, drillUnlockedPassword, drillRecoveredPass, drillWrongPassword} {
		h.scan.Add("a drill password", pw)
	}
	h.scan.Read("a log record", printcheck.Records(t, append([]*capture.Recorder{defaults}, h.sinks...)...)...)
	for _, e := range h.envs {
		for _, er := range e.errs.all() {
			cause := ""
			if er.Err != nil {
				cause = er.Err.Error()
			}
			h.scan.Read("an ErrorWriter error", cause, er.Detail, er.Reason, fmt.Sprintf("%+v", er))
		}
		for _, ev := range e.audits.all() {
			h.scan.Read("an audit event", fmt.Sprintf("%+v", ev), printcheck.JSON(t, ev))
		}
	}
	stored := storedLog(t, h.current)
	if len(stored) == 0 {
		t.Fatal("the drill journalled nothing; the scan would miss a sink")
	}
	for i := range stored {
		h.scan.Read("a stored security-log entry", fmt.Sprintf("%+v", stored[i]), printcheck.JSON(t, stored[i]))
	}
	h.scan.Check(t)
}

// downProvider is single sign-on whose provider cannot be reached: every
// discovery answers 503, so the lazy provider stays unbuilt.
func (h *homelab) downProvider(t *testing.T) *oidc.LazyProvider {
	t.Helper()
	logger, logs := capture.New()
	h.sinks = append(h.sinks, logs)
	lp, err := oidc.NewLazyProvider(t.Context(), oidc.Config{
		IssuerURL: testIssuer, ClientID: "homelab", ClientSecret: access.NewSecret("drill-client-secret"),
		RedirectURL: drillSecure + "/api/auth/oidc/callback", Name: "Authelia", Logger: logger,
		HTTPClient: &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: http.StatusServiceUnavailable, Body: http.NoBody, Header: http.Header{}}, nil
		})},
	})
	if err != nil {
		t.Fatalf("NewLazyProvider: %v", err)
	}
	h.scan.Add("the client secret", "drill-client-secret")
	return lp
}

// TestHomelabDrill runs the owner's homelab path end to end through the
// mounted routes, on a store kept on disk across restarts: first setup by
// IP address, losing every factor, unlocking a password a stranger locked,
// owner recovery with password sign-in off, and a sign-in with the identity
// provider down. Every step is first sent over plain HTTP and refused
// before it reads anything (the standard's rules 5.1 and 5.2), and no log,
// error, audit event or journal entry holds a drill secret. The legs come
// from the standard's rules 1.17, 4.5, 6.3 to 6.5 and 12.5. It swaps slog's
// default to catch the loggers that fall back to it, so it is serial.
func TestHomelabDrill(t *testing.T) {
	defaults := capture.Default(t)
	h := newHomelab(t, false)
	h.start(t, nil)

	owner, out := h.firstSetup(t)
	requireSignedIn(t, out)
	if !out.SignedIn.User.Owner {
		t.Fatalf("the first account %+v is not the owner", out.SignedIn.User)
	}
	if _, err := os.Stat(filepath.Join(h.dir, "setup-token")); err != nil {
		t.Fatalf("the setup token file: %v", err)
	}
	secret := owner.enrolTOTP(t)

	// A restart keeps the account; the owner signs in from a new browser.
	h.restart(t, nil)
	if _, secure := h.state(t); secure.SetupRequired {
		t.Fatal("setup is required again after a restart")
	}
	b := h.browser(t)
	requireSignedIn(t, b.code(t, b.login(t, drillFirstPassword).Pending, secret))

	// Every factor lost: a new browser, the socket's temporary password.
	temp := h.issue(t, account.TemporaryPasswordOptions{})
	b = h.browser(t)
	b.setPassword(t, b.login(t, temp).Pending, drillChosenPassword)
	if again := h.browser(t).send(t, "authLoginPassword", jsonBody(t, LoginRequest{Username: drillOwner, Password: temp})); again.Code != http.StatusUnauthorized {
		t.Fatalf("the spent temporary password answered %d, want 401", again.Code)
	}
	b = h.browser(t)
	requireSignedIn(t, b.login(t, drillChosenPassword))
	secret = b.enrolTOTP(t)

	// A stranger locks the password; the socket unlocks it, keeping the app.
	stranger := h.browser(t)
	for range account.FailureCap {
		if w := stranger.send(t, "authLoginPassword", jsonBody(t, LoginRequest{Username: drillOwner, Password: drillWrongPassword})); w.Code != http.StatusUnauthorized {
			t.Fatalf("a wrong password answered %d, want 401", w.Code)
		}
	}
	if w := h.browser(t).send(t, "authLoginPassword", jsonBody(t, LoginRequest{Username: drillOwner, Password: drillChosenPassword})); w.Code != http.StatusUnauthorized {
		t.Fatalf("the locked password answered %d, want 401", w.Code)
	}
	temp = h.issue(t, account.TemporaryPasswordOptions{KeepSecondFactor: true})
	b = h.browser(t)
	b.setPassword(t, b.code(t, b.login(t, temp).Pending, secret).Pending, drillUnlockedPassword)
	b = h.browser(t)
	requireSignedIn(t, b.code(t, b.login(t, drillUnlockedPassword).Pending, secret))

	// Password sign-in turned off, the authenticator lost: owner recovery.
	h.pwOff.Store(true)
	if w := h.browser(t).send(t, "authLoginPassword", jsonBody(t, LoginRequest{Username: drillOwner, Password: drillUnlockedPassword})); w.Code != http.StatusUnauthorized {
		t.Fatalf("a password sign-in with it off answered %d, want 401 as a wrong password", w.Code)
	}
	if _, err := h.current.svc.RecoverOwner(t.Context(), account.OutOfBand("socket"), h.ownerID(t), account.OwnerRecovery{}); !errors.Is(err, account.ErrPasswordLoginDisabled) {
		t.Fatalf("RecoverOwner with no way to turn password sign-in on = %v, want ErrPasswordLoginDisabled", err)
	}
	got, err := h.current.svc.RecoverOwner(t.Context(), account.OutOfBand("socket"), h.ownerID(t), account.OwnerRecovery{
		EnablePassword: func(context.Context, account.Tx) error { h.pwOff.Store(false); return nil },
	})
	if err != nil {
		t.Fatalf("RecoverOwner: %v", err)
	}
	h.addTemporary(got.Password.Reveal())
	if h.pwOff.Load() {
		t.Fatal("RecoverOwner left password sign-in off")
	}
	b = h.browser(t)
	b.setPassword(t, b.login(t, got.Password.Reveal()).Pending, drillRecoveredPass)

	// A restart with the identity provider down: password sign-in still works.
	lp := h.downProvider(t)
	h.restart(t, lp.Current)
	if _, secure := h.state(t); secure.OIDCProvider != "" || !secure.PasswordLogin {
		t.Fatalf("state with the provider down %+v, want password sign-in and no provider", secure)
	}
	if lp.Current() != nil {
		t.Fatal("the lazy provider is built, want it unbuilt while discovery fails")
	}
	b = h.browser(t)
	requireSignedIn(t, b.login(t, drillRecoveredPass))
	if w := b.send(t, "authMe", ""); w.Code != http.StatusOK {
		t.Fatalf("authMe after the sign-in answered %d", w.Code)
	}
	h.check(t, defaults)
}

// TestHomelabDrillSecondFactorRule is the drill's last-resort case under
// "Require a second factor": the owner holds an authenticator app and no
// passkey, has lost both the app and the recovery code, and signs in from
// a new browser. The socket's temporary password clears both; the chosen
// password is written only with the new authenticator app the next step
// enrols, which shows a new recovery code, and a normal sign-in then takes
// the password and a code (the standard's rules 1.4, 6.4 and 6.5).
func TestHomelabDrillSecondFactorRule(t *testing.T) {
	defaults := capture.Default(t)
	h := newHomelab(t, true)
	h.start(t, nil)
	owner, out := h.firstSetup(t)
	if out.Pending == nil || out.Pending.Next != account.NextEnrol {
		t.Fatalf("setup under the rule = %+v, want an enrol step", out)
	}
	owner.enrolPending(t, out.Pending)

	temp := h.issue(t, account.TemporaryPasswordOptions{})
	b := h.browser(t)
	staged := b.outcome(t, "authLoginSetPassword", SetPasswordRequest{Ticket: b.login(t, temp).Pending.Ticket, Password: drillChosenPassword})
	if staged.Pending == nil || staged.Pending.Next != account.NextEnrol {
		t.Fatalf("set-password under the rule = %+v, want an enrol step", staged)
	}
	secret := b.enrolPending(t, staged.Pending)
	b = h.browser(t)
	requireSignedIn(t, b.code(t, b.login(t, drillChosenPassword).Pending, secret))
	h.check(t, defaults)
}

// enrolPending enrols an authenticator app on a pending enrol step and
// answers its secret.
func (v *visitor) enrolPending(t *testing.T, p *Pending) []byte {
	t.Helper()
	if p == nil || p.Next != account.NextEnrol || !slices.Contains(p.Methods, PendingTOTP) {
		t.Fatalf("pending %+v, want an enrol step offering totp", p)
	}
	begin := decoded[PendingTOTPBeginResponse](t, v.h.current, v.send(t, "authPendingTOTPBegin", jsonBody(t, TicketRequest{Ticket: p.Ticket})), http.StatusOK)
	secret := v.h.secret(t, begin.Text)
	w := v.send(t, "authPendingTOTPFinish", jsonBody(t, CodeRequest{Ticket: p.Ticket, Code: v.h.nextCode(secret)}))
	got := decoded[EnrolmentOutcome](t, v.h.current, w, http.StatusOK)
	v.h.scan.Add("a recovery code", got.RecoveryCode)
	if got.SignedIn != nil {
		v.h.scan.Add("a recovery code", got.SignedIn.RecoveryCode)
	}
	if got.CredentialSet != nil {
		v.h.scan.Add("a recovery code", got.CredentialSet.RecoveryCode)
	}
	return secret
}
