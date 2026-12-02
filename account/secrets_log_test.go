package account_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/internal/capture"
	"github.com/cplieger/access/internal/printcheck"
	"github.com/cplieger/access/totp"
)

// TestNoSecretInLogs runs the account flows with dummy secrets: passwords
// right and wrong, a temporary password, session, ticket, device and key
// tokens, setup tokens, a TOTP secret and its codes, and recovery codes.
// No log record, error text, event or security-log entry may hold one in
// any form printcheck.Leak names (OWASP Logging Cheat Sheet, "Data to
// exclude"). It swaps slog's default to catch the loggers that fall back
// to it, so it does not run in parallel.
func TestNoSecretInLogs(t *testing.T) {
	defaults := capture.Default(t)
	f := issueFixture(t, account.Rules{}, access.PosturePerRequest, nil)
	ctx := t.Context()
	var scan secretScan
	plain := clientAt(2)
	plain.Secure = false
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
	scan.code(stale)
	_, err = f.svc.FinishTOTP(ctx, localClient, p, account.TOTPFinish{Ticket: e.Ticket, Code: stale})
	scan.refused(t, "a stale code", err)
	code := codeAt(secret, f.now())
	scan.code(code)
	enrolled, err := f.svc.FinishTOTP(ctx, localClient, p, account.TOTPFinish{Ticket: e.Ticket, Code: code})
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
	_, err = f.svc.SignInWithCode(ctx, localClient, tk, stale)
	scan.refused(t, "a stale code at sign-in", err)
	f.nextStep()
	code = codeAt(secret, f.now())
	scan.code(code)
	byCode, err := completed(f.svc.SignInWithCode(ctx, localClient, tk, code))
	if err != nil {
		t.Fatalf("SignInWithCode = %v", err)
	}
	scan.signedIn("a code sign-in", byCode)
	tk = ticket(localClient, "root", ownerPw)
	scan.add("a wrong recovery code", "7ZZZ-ZZZZ-ZZZZ-ZZZ7")
	_, err = f.svc.SignInWithRecoveryCode(ctx, localClient, tk, "7ZZZ-ZZZZ-ZZZZ-ZZZ7")
	scan.refused(t, "a wrong recovery code", err)
	out, err := f.svc.SignInWithRecoveryCode(ctx, localClient, tk, enrolled.RecoveryCode.Reveal())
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
	scan.code(code)
	re, err := f.svc.PendingTOTPFinish(ctx, localClient, out.Pending.Ticket, code)
	if err != nil {
		t.Fatalf("PendingTOTPFinish = %v", err)
	}
	byRecovery := re.SignedIn
	scan.signedIn("a recovered sign-in", byRecovery)
	_, err = f.svc.SignInWithRecoveryCode(ctx, localClient, ticket(localClient, "root", ownerPw), enrolled.RecoveryCode.Reveal())
	scan.refused(t, "a spent recovery code", err)

	alicePw := `al1ce "pass<&>/ word-horse`
	scan.add("alice's password", alicePw)
	alice, err := f.svc.CreateUser(ctx, socket, account.NewUser{Username: "alice", Password: access.NewSecret(alicePw)})
	if err != nil {
		t.Fatalf("CreateUser = %v", err)
	}
	issued, err := f.svc.SetTemporaryPassword(ctx, socket, alice.ID, account.TemporaryPasswordOptions{})
	if err != nil {
		t.Fatalf("SetTemporaryPassword = %v", err)
	}
	scan.secret("the temporary password", issued.Password)
	scan.add("the temporary password's canonical form", strings.ReplaceAll(issued.Password.Reveal(), "-", ""))
	set := ticket(plain, "alice", issued.Password.Reveal())
	_, err = f.svc.SetCredentialPassword(ctx, plain, set, issued.Password)
	scan.refused(t, "the temporary password as the new one", err)
	chosen := `ch0sen "pass<&>/ word-staple`
	scan.add("alice's chosen password", chosen)
	bySet, err := completed(f.svc.SetCredentialPassword(ctx, plain, set, access.NewSecret(chosen)))
	if err != nil {
		t.Fatalf("SetCredentialPassword = %v", err)
	}
	scan.signedIn("a plain set-credential", bySet)
	_, err = f.svc.PasswordLogin(ctx, plain, creds("alice", issued.Password.Reveal()))
	scan.refused(t, "a spent temporary password", err)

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

	owner, err := f.authenticate(ctx, byRecovery.Token)
	if err != nil {
		t.Fatalf("Authenticate(owner) = %v", err)
	}
	page, err := f.svc.SecurityLog(ctx, owner, account.LogFilter{})
	if err != nil || len(page.Entries) == 0 {
		t.Fatalf("SecurityLog = %d entries, %v; want the flows' entries", len(page.Entries), err)
	}
	events := f.events.all()
	records := printcheck.Records(t, defaults, f.logs)
	if len(events) == 0 || len(records) == 0 {
		t.Fatalf("events %d, log records %d; the scan would read nothing", len(events), len(records))
	}
	scan.Read("a log record", records...)
	for i := range events {
		scan.Read("an event", fmt.Sprintf("%+v", events[i]), printcheck.JSON(t, events[i]))
	}
	for i := range page.Entries {
		scan.Read("a security-log entry", fmt.Sprintf("%+v", page.Entries[i]), printcheck.JSON(t, page.Entries[i]))
	}
	scan.Check(t)
}

// secretScan is a printcheck.Scan reading account's results.
type secretScan struct{ printcheck.Scan }

func (s *secretScan) add(label, v string) { s.Add(label, v) }

func (s *secretScan) code(c string) { s.Code(c) }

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

// refused requires err and reads its text and its %+v form.
func (s *secretScan) refused(t *testing.T, what string, err error) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s was accepted, want a refusal", what)
	}
	s.Read("the error of "+what, err.Error(), fmt.Sprintf("%+v", err))
}
