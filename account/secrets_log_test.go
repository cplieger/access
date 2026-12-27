package account_test

import (
	"errors"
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
	"github.com/cplieger/access/totp"
)

// TestNoSecretInLogs runs the account flows with dummy secrets: passwords
// right and wrong, an admin code, session, ticket, device and key tokens,
// setup tokens, a TOTP secret and its codes, and recovery codes,
// with tampered session, ticket and device values. No log record, error
// text, event or stored security-log entry may hold one in any form
// printcheck.Scan names (OWASP Logging Cheat Sheet, "Data to exclude"). It
// swaps slog's default to catch the loggers that fall back to it, so it
// does not run in parallel.
func TestNoSecretInLogs(t *testing.T) {
	defaults := capture.Default(t)
	f := issueFixture(t, account.Rules{}, nil)
	ctx := t.Context()
	var scan secretScan
	other := clientAt(2)
	creds := func(name, pw string) account.Credentials {
		return account.Credentials{Username: name, Password: access.NewSecret(pw)}
	}

	ownerPw := `Tr0ub4dor "&<é>/ 3 horse-staple`
	scan.add("the owner's password", ownerPw)
	stalePw, err := f.svc.IssueSetupToken(ctx, socket, 0)
	if err != nil {
		t.Fatalf("IssueSetupToken = %v", err)
	}
	scan.secret("a voided setup token", stalePw)
	token, err := f.svc.IssueSetupToken(ctx, socket, 0)
	if err != nil {
		t.Fatalf("IssueSetupToken = %v", err)
	}
	scan.secret("the setup token", token)
	_, err = f.svc.SetupWithPassword(ctx, localClient, account.SetupPassword{Token: stalePw, Username: "root", Password: access.NewSecret(ownerPw)})
	scan.refused(t, "a voided setup token", err)
	setup, err := completed(f.svc.SetupWithPassword(ctx, localClient, account.SetupPassword{Token: token, Username: "root", Password: access.NewSecret(ownerPw)}))
	if err != nil {
		t.Fatalf("SetupWithPassword = %v", err)
	}
	scan.signedIn("setup", setup)
	wrong := `wr0ng "pass<&>/ word-9`
	scan.add("a wrong password", wrong)
	_, err = f.svc.PasswordLogin(ctx, clientAt(3), creds("root", wrong))
	scan.refused(t, "a wrong password", err)

	p, err := f.authenticate(ctx, setup.Token)
	if err != nil {
		t.Fatalf("Authenticate(setup) = %v", err)
	}
	e, err := f.svc.BeginTOTP(ctx, p)
	if err != nil {
		t.Fatalf("BeginTOTP = %v", err)
	}
	secret := secretOf(t, e)
	scan.secret("the TOTP key text", e.Text)
	scan.secret("the TOTP URI", e.URI)
	scan.secret("the enrolment ticket", e.Ticket)
	scan.add("the TOTP key", string(secret))
	stale := codeAt(secret, f.now().Add(-5*totp.Period))
	scan.code("a stale code", stale)
	_, err = f.svc.FinishTOTP(ctx, localClient, p, account.TOTPFinish{Ticket: e.Ticket, Code: access.NewSecret(stale)})
	scan.refused(t, "a stale code", err)
	code := codeAt(secret, f.now())
	scan.code("the enrolment's code", code)
	enrolled, err := f.svc.FinishTOTP(ctx, localClient, p, account.TOTPFinish{Ticket: e.Ticket, Code: access.NewSecret(code)})
	if err != nil {
		t.Fatalf("FinishTOTP = %v", err)
	}
	scan.secret("the recovery code", enrolled.RecoveryCode)

	ticket := func(c account.Client, name, pw string) access.Secret {
		t.Helper()
		out, err := f.svc.PasswordLogin(ctx, c, creds(name, pw))
		if err != nil || out.Pending == nil {
			t.Fatalf("PasswordLogin(%s) = %+v, %v; want a pending sign-in", name, out, err)
		}
		scan.secret("a pending sign-in's ticket", out.Pending.Ticket)
		return out.Pending.Ticket
	}
	tk := ticket(localClient, "root", ownerPw)
	_, err = f.svc.SignInWithCode(ctx, localClient, tk, access.NewSecret(stale))
	scan.refused(t, "a stale code at sign-in", err)
	f.nextStep()
	code = codeAt(secret, f.now())
	scan.code("a sign-in's code", code)
	forgedTicket := access.NewSecret(printcheck.Tampered(tk.Reveal()))
	scan.secret("a tampered ticket", forgedTicket)
	_, err = f.svc.SignInWithCode(ctx, localClient, forgedTicket, access.NewSecret(code))
	scan.refused(t, "a tampered ticket", err)
	byCode, err := completed(f.svc.SignInWithCode(ctx, localClient, tk, access.NewSecret(code)))
	if err != nil {
		t.Fatalf("SignInWithCode = %v", err)
	}
	scan.signedIn("a code sign-in", byCode)
	forgedSession := access.NewSecret(printcheck.Tampered(byCode.Token.Reveal()))
	scan.secret("a tampered session token", forgedSession)
	_, err = f.authenticate(ctx, forgedSession)
	scan.refused(t, "a tampered session token", err)
	if byCode.DeviceCookie.IsZero() {
		t.Fatal("the code sign-in issued no device cookie")
	}
	forgedDevice := localClient
	forgedDevice.Device = access.NewSecret(printcheck.Tampered(byCode.DeviceCookie.Reveal()))
	scan.secret("a tampered device cookie", forgedDevice.Device)
	ticket(forgedDevice, "root", ownerPw)
	tk = ticket(localClient, "root", ownerPw)
	scan.add("a wrong recovery code", "7ZZZ-ZZZZ-ZZZZ-ZZZ7")
	_, err = f.svc.SignInWithRecoveryCode(ctx, localClient, tk, access.NewSecret("7ZZZ-ZZZZ-ZZZZ-ZZZ7"))
	scan.refused(t, "a wrong recovery code", err)
	out, err := f.svc.SignInWithRecoveryCode(ctx, localClient, tk, enrolled.RecoveryCode)
	if err != nil || out.Pending == nil || !out.Pending.Recovered {
		t.Fatalf("SignInWithRecoveryCode = %+v, %v; want a recovered enrolment", out, err)
	}
	scan.secret("a recovered sign-in's ticket", out.Pending.Ticket)
	pe, err := f.svc.PendingTOTPBegin(ctx, localClient, out.Pending.Ticket)
	if err != nil {
		t.Fatalf("PendingTOTPBegin = %v", err)
	}
	scan.secret("the new TOTP key text", pe.Text)
	scan.secret("the new TOTP URI", pe.URI)
	code = codeAt(secretOf(t, account.TOTPEnrolment{URI: pe.URI, Text: pe.Text}), f.now())
	scan.code("the new enrolment's code", code)
	re, err := f.svc.PendingTOTPFinish(ctx, localClient, out.Pending.Ticket, access.NewSecret(code))
	if err != nil {
		t.Fatalf("PendingTOTPFinish = %v", err)
	}
	byRecovery := re.SignedIn
	scan.signedIn("a recovered sign-in", byRecovery)
	_, err = f.svc.SignInWithRecoveryCode(ctx, localClient, ticket(localClient, "root", ownerPw), enrolled.RecoveryCode)
	scan.refused(t, "a spent recovery code", err)

	alice, err := f.svc.CreateUser(ctx, socket, account.NewUser{Username: "alice"})
	if err != nil {
		t.Fatalf("CreateUser = %v", err)
	}
	issued, err := f.svc.IssueAdminCode(ctx, socket, alice.ID, account.AdminCodeOptions{Lost: account.LostEverything})
	if err != nil {
		t.Fatalf("IssueAdminCode = %v", err)
	}
	scan.secret("the admin code", issued.Code)
	scan.add("the admin code's canonical form", strings.ReplaceAll(issued.Code.Reveal(), "-", ""))
	redeemed, err := f.svc.RedeemAdminCode(ctx, other, issued.Code)
	if err != nil || redeemed.Pending == nil {
		t.Fatalf("RedeemAdminCode = %+v, %v; want a set-credential step", redeemed, err)
	}
	set := redeemed.Pending.Ticket
	scan.secret("the set-credential ticket", set)
	_, err = f.svc.SetCredentialPassword(ctx, other, set, issued.Code)
	scan.refused(t, "the admin code as the new password", err)
	chosen := `ch0sen "pass<&>/ word-staple`
	scan.add("alice's chosen password", chosen)
	if _, err := f.svc.SetCredentialPassword(ctx, other, set, access.NewSecret(chosen)); err != nil {
		t.Fatalf("SetCredentialPassword = %v", err)
	}
	byChosen, err := completed(f.svc.PasswordLogin(ctx, other, creds("alice", chosen)))
	if err != nil {
		t.Fatalf("PasswordLogin with the chosen password = %v", err)
	}
	scan.signedIn("a sign-in after the set-credential", byChosen)
	_, err = f.svc.RedeemAdminCode(ctx, other, issued.Code)
	scan.refused(t, "a spent admin code", err)

	created, err := f.svc.CreateAPIKey(ctx, socket, setup.User.ID, account.NewKey{Label: uniqueLabel(), Scopes: []string{"read"}})
	if err != nil {
		t.Fatalf("CreateAPIKey = %v", err)
	}
	scan.secret("an API key", created.Plaintext)
	rotated, err := f.svc.RotateAPIKey(ctx, socket, created.Key.ID)
	if err != nil {
		t.Fatalf("RotateAPIKey = %v", err)
	}
	scan.secret("a rotated API key", rotated.Plaintext)
	if _, err := f.bearer(t, rotated.Plaintext); err != nil {
		t.Fatalf("the rotated key = %v", err)
	}
	_, err = f.bearer(t, created.Plaintext)
	scan.refused(t, "a superseded key after the new one's first use", err)
	forged := []byte(rotated.Plaintext.Reveal())
	forged[len(forged)-1] ^= 1
	scan.add("a forged API key", string(forged))
	_, err = f.bearer(t, access.NewSecret(string(forged)))
	scan.refused(t, "a forged key", err)
	if err := f.svc.RevokeAnyAPIKey(ctx, socket, created.Key.ID); err != nil {
		t.Fatalf("RevokeAnyAPIKey = %v", err)
	}
	_, err = f.bearer(t, rotated.Plaintext)
	scan.refused(t, "a revoked key", err)

	if err := f.svc.Logout(ctx, access.SessionHash(byCode.Token.Reveal())); err != nil {
		t.Fatalf("Logout = %v", err)
	}
	_, err = f.authenticate(ctx, byCode.Token)
	scan.refused(t, "a logged-out session", err)

	records := printcheck.Records(t, defaults, f.logs)
	if len(records) == 0 {
		t.Fatal("no log record; the scan would read none")
	}
	scan.sinks(t, records, f.events.all(), logOf(t, f.mem))
	scan.Check(t)
}

// TestNoSecretInLogsSingleSignOn runs the single sign-on flows with their
// secrets: codes, states, flow and pending cookies in clear and tampered
// with, a replayed callback, a sign-in's session, and the credentials a
// token endpoint repeats in its error (RFC 6749 §5.2). No sink may hold one
// (OWASP Logging Cheat Sheet, "Data to exclude"). It swaps slog's default,
// so it is serial.
func TestNoSecretInLogsSingleSignOn(t *testing.T) {
	defaults := capture.Default(t)
	ctx := t.Context()
	f := newOIDCFixture(t, rigFor(t, "subject-s"), pwOptions{})
	mustOwner(t, f.mem, "root")
	alice := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
	echo := &printcheck.EchoTokens{}
	fe := newOIDCFixture(t, echoRig(t, echo), pwOptions{})
	var scan secretScan
	scan.add("the client secret", f.rig.idp.ClientSecret())
	flow := func(what string, cb callback) {
		scan.add(what+"'s code", cb.query.Code)
		scan.add(what+"'s state", cb.query.State)
		for _, c := range cb.r.Cookies() {
			scan.add(what+"'s flow cookie", c.Value)
		}
	}

	cb := f.signInFlow(t)
	flow("a sign-in no account is linked to", cb)
	pending := notLinked(t, f.svc, localClient, cb)
	scan.add("the pending cookie", pending.Value)
	forged := &http.Cookie{Name: pending.Name, Value: printcheck.Tampered(pending.Value)}
	scan.add("a tampered pending cookie", forged.Value)
	_, err := f.svc.PendingOIDC(localClient, pendingRequest(ctx, forged))
	scan.refused(t, "a tampered pending cookie's read", err)
	_, _, err = createPending(t, f.svc, localClient, forged, "picked")
	scan.refused(t, "a tampered pending cookie's creation", err)

	linkIdentity(t, f.mem, alice, f.rig.identity())
	cb = f.signInFlow(t)
	flow("a sign-in", cb)
	out, err := f.complete(t, localClient, cb)
	if err != nil || out.Kind != account.OutcomeSignedIn {
		t.Fatalf("OIDCFinish = %+v, %v; want alice signed in", out, err)
	}
	scan.signedIn("a single sign-on", out.SignedIn)
	_, err = f.complete(t, localClient, cb)
	scan.refused(t, "a replayed callback", err)

	cb = f.signInFlow(t)
	flow("a tampered flow", cb)
	r := httptest.NewRequestWithContext(ctx, http.MethodGet, cb.r.URL.String(), http.NoBody)
	for _, c := range cb.r.Cookies() {
		r.AddCookie(&http.Cookie{Name: c.Name, Value: printcheck.Tampered(c.Value)})
		scan.add("a tampered flow cookie", printcheck.Tampered(c.Value))
	}
	_, err = f.complete(t, localClient, callback{r: r, query: cb.query})
	scan.refused(t, "a tampered flow cookie", err)
	cb = f.signInFlow(t)
	flow("a tampered state's flow", cb)
	cb.query.State = printcheck.Tampered(cb.query.State)
	scan.add("a tampered state", cb.query.State)
	_, err = f.complete(t, localClient, cb)
	scan.refused(t, "a tampered state", err)

	cb = fe.signInFlow(t)
	flow("an echoed exchange", cb)
	_, err = fe.complete(t, localClient, cb)
	if !errors.Is(err, access.ErrOIDCExchange) {
		t.Fatalf("OIDCFinish over the echoing provider = %v, want ErrOIDCExchange", err)
	}
	scan.refused(t, "an echoed exchange", err)
	sent := echo.Sent()
	if len(sent) == 0 {
		t.Fatal("the token exchange sent the echoing provider nothing")
	}
	for _, v := range sent {
		scan.add("a credential the token request sent", v)
	}

	records := printcheck.Records(t, defaults, f.logs, fe.logs)
	if len(records) == 0 {
		t.Fatal("no log record; the scan would read none")
	}
	scan.sinks(t, records, slices.Concat(f.events.all(), fe.events.all()), slices.Concat(logOf(t, f.mem), logOf(t, fe.mem)))
	scan.Check(t)
}

// echoRig is a rig whose Provider makes its token requests through echo
// over the IdP's own client.
func echoRig(t testing.TB, echo *printcheck.EchoTokens) *oidcRig {
	t.Helper()
	idp := accesstest.NewIdP(t, accesstest.IdPOptions{URL: oidcIssuer})
	echo.Base = idp.Client().Transport
	p, err := oidc.NewProvider(t.Context(), oidc.Config{
		IssuerURL: idp.Issuer(), ClientID: idp.ClientID(), ClientSecret: access.NewSecret(idp.ClientSecret()),
		RedirectURL: oidcCallback, HTTPClient: &http.Client{Transport: echo}, Name: "Authelia",
	})
	if err != nil {
		t.Fatalf("oidc.NewProvider: %v", err)
	}
	return &oidcRig{idp: idp, provider: p, subject: accesstest.DefaultIdPSubject}
}

// secretScan is a printcheck.Scan reading account's results.
type secretScan struct{ printcheck.Scan }

func (s *secretScan) add(label, v string) { s.Add(label, v) }

func (s *secretScan) code(label, c string) { s.Code(label, c) }

func (s *secretScan) secret(label string, v access.Secret) {
	if !v.IsZero() {
		s.Add(label, v.Reveal())
	}
}

func (s *secretScan) signedIn(label string, in account.SignedIn) {
	s.secret(label+"'s session token", in.Token)
	s.secret(label+"'s device cookie", in.DeviceCookie)
	s.secret(label+"'s recovery code", in.RecoveryCode)
}

// sinks reads the log records, the delivered events and the security-log
// entries the store holds, failing when no event or stored entry is there
// to read.
func (s *secretScan) sinks(t *testing.T, records []string, events []account.Event, stored []account.LogEntry) {
	t.Helper()
	if len(events) == 0 || len(stored) == 0 {
		t.Fatalf("events %d, stored entries %d; the scan would miss a sink", len(events), len(stored))
	}
	s.Read("a log record", records...)
	for i := range events {
		s.Read("an event", fmt.Sprintf("%+v", events[i]), printcheck.JSON(t, events[i]))
	}
	for i := range stored {
		s.Read("a stored security-log entry", fmt.Sprintf("%+v", stored[i]), printcheck.JSON(t, stored[i]))
	}
}

// refused requires err and reads its text and its %+v form.
func (s *secretScan) refused(t *testing.T, what string, err error) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s was accepted, want a refusal", what)
	}
	s.Read("the error of "+what, err.Error(), fmt.Sprintf("%+v", err))
}
