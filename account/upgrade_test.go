package account_test

import (
	"encoding/base32"
	"encoding/json"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
	"github.com/cplieger/go/masked"
)

// upgradeFixture is testdata/upgrade/access-sealer-totp.json: alice as a
// store written before go/sealed holds her (testdata/upgrade/README.md).
type upgradeFixture struct {
	TOTPCreatedAt    time.Time `json:"totp_created_at"`
	SealerKey        string    `json:"sealer_key"`
	Username         string    `json:"username"`
	Password         string    `json:"password"`
	PasswordHash     string    `json:"password_hash"`
	TOTPSecret       string    `json:"totp_secret"`
	TOTPSealed       string    `json:"totp_sealed"`
	RecoveryCode     string    `json:"recovery_code"`
	RecoveryCodeHash string    `json:"recovery_code_hash"`
	UserID           int64     `json:"user_id"`
}

// loadUpgradeFixture stores the fixture's alice in f's store, with her
// recovery code when withCode, and answers her and the fixture.
func loadUpgradeFixture(t *testing.T, f *sfFixture, withCode bool) (*access.User, upgradeFixture) {
	t.Helper()
	raw, err := os.ReadFile("testdata/upgrade/access-sealer-totp.json")
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	var fx upgradeFixture
	if err := json.Unmarshal(raw, &fx); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	u := &access.User{Username: fx.Username, PasswordHash: access.NewHash(fx.PasswordHash), Role: access.RoleUser, Enabled: true, WebAuthnHandle: access.GenerateWebAuthnHandle(), CreatedAt: fx.TOTPCreatedAt}
	if err := f.mem.CreateUser(t.Context(), u); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	if u.ID != fx.UserID {
		t.Fatalf("alice's ID = %d, want the fixture's %d", u.ID, fx.UserID)
	}
	if err := f.mem.SetTOTP(t.Context(), access.TOTP{UserID: u.ID, Sealed: fx.TOTPSealed, CreatedAt: fx.TOTPCreatedAt}); err != nil {
		t.Fatalf("SetTOTP: %v", err)
	}
	if withCode {
		if err := f.mem.SetRecoveryCode(t.Context(), access.RecoveryCode{UserID: u.ID, Hash: access.NewHash(fx.RecoveryCodeHash), CreatedAt: fx.TOTPCreatedAt}); err != nil {
			t.Fatalf("SetRecoveryCode: %v", err)
		}
	}
	return u, fx
}

// oldSecret is the fixture's TOTP secret, the one its sealed record holds.
func (fx upgradeFixture) oldSecret(t *testing.T) []byte {
	t.Helper()
	b, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(fx.TOTPSecret)
	if err != nil {
		t.Fatalf("the fixture's TOTP secret: %v", err)
	}
	return b
}

// requireOldRecordUnavailable runs a password sign-in from c and checks
// that a correct code of the old app answers ErrSecondFactorUnavailable:
// the record opens under no key of Config.Sealer (docs/totp.md).
func requireOldRecordUnavailable(t *testing.T, f *sfFixture, c account.Client, fx upgradeFixture, methods ...access.Method) masked.Secret {
	t.Helper()
	out, err := f.step1(t.Context(), c, fx.Username, fx.Password)
	ticket := pending(t, out, err, account.NextSecondFactor, methods...).Ticket
	if _, err := f.svc.SignInWithCode(t.Context(), c, ticket, codeNow(fx.oldSecret(t))); !errors.Is(err, account.ErrSecondFactorUnavailable) {
		t.Fatalf("the old app's correct code = %v, want ErrSecondFactorUnavailable", err)
	}
	return ticket
}

// requireNewApp checks that u's TOTP record holds newSecret, sealed at rest
// on Config.Sealer under u's purpose, and that a password sign-in from c
// finished by a code of the new app signs u in.
func requireNewApp(t *testing.T, f *sfFixture, c account.Client, u *access.User, fx upgradeFixture, password string, newSecret []byte) {
	t.Helper()
	rec, found := totpRecord(t, f.mem, u.ID)
	if !found || rec.Sealed == fx.TOTPSealed {
		t.Fatalf("alice's TOTP record = %t, old %t; want the new app's", found, rec.Sealed == fx.TOTPSealed)
	}
	if opened, _, err := f.sealer.OpenAtRest(totpPurpose(u.ID), rec.Sealed); err != nil || string(opened) != string(newSecret) {
		t.Errorf("the new record opens as %v, %v; want the new app's secret", opened, err)
	}
	out, err := f.step1(t.Context(), c, fx.Username, password)
	ticket := pending(t, out, err, account.NextSecondFactor, access.MethodTOTP, access.MethodRecoveryCode).Ticket
	if _, err := completed(f.svc.SignInWithCode(t.Context(), c, ticket, codeAt(newSecret, f.nextStep()))); err != nil {
		t.Errorf("a sign-in with the new app = %v, want a session", err)
	}
}

// A TOTP secret sealed by access's own sealer before go/sealed opens under
// no key of Config.Sealer, so its record answers
// auth_second_factor_unavailable; the saved recovery code
// (NIST SP 800-63B-4 §4.2.1.1, the standard's rule 6.2) leads to the
// enrolment of a new authenticator app, and only that enrolment's finish
// replaces the old record (docs/totp.md, "The recovery code").
func TestAccessSealerTOTPRecordRecoversByRecoveryCode(t *testing.T) {
	t.Parallel()
	f := newSF(t, account.Rules{RequireSecondFactor: true, HTTPSOrigin: testHTTPSOrigin}, pwOptions{})
	u, fx := loadUpgradeFixture(t, f, true)
	ticket := requireOldRecordUnavailable(t, f, clientAt(1), fx, access.MethodTOTP, access.MethodRecoveryCode)
	out, err := f.svc.SignInWithRecoveryCode(t.Context(), clientAt(1), ticket, fx.RecoveryCode)
	next := recovered(t, out, err, access.MethodTOTP, access.MethodPasskey).Ticket
	e, err := f.svc.PendingTOTPBegin(t.Context(), clientAt(1), next)
	if err != nil {
		t.Fatalf("PendingTOTPBegin = %v", err)
	}
	if rec, found := totpRecord(t, f.mem, u.ID); !found || rec.Sealed != fx.TOTPSealed {
		t.Error("the enrolment's begin replaced the old record; only its finish may")
	}
	newSecret := secretOf(t, account.TOTPEnrolment{URI: e.URI, Text: e.Text})
	fin, err := f.svc.PendingTOTPFinish(t.Context(), clientAt(1), next, codeNow(newSecret))
	if in := signedInOf(t, fin); err != nil || in.User == nil || in.User.ID != u.ID {
		t.Fatalf("PendingTOTPFinish = %v, want alice signed in", err)
	}
	requireNewApp(t, f, clientAt(2), u, fx, fx.Password, newSecret)
}

// A user holding such a record and no recovery code, on a browser no
// sign-in sealed a device cookie for, comes back through the admin
// channel: the second-factor reset deletes the record (docs/totp.md, "The
// admin's reset"), the temporary password leads to a chosen password and,
// under RequireSecondFactor, a new authenticator app (account recovery,
// NIST SP 800-63B-4 §4.2), and then a normal sign-in.
func TestAccessSealerTOTPRecordWithoutRecoveryCode(t *testing.T) {
	t.Parallel()
	f := newSF(t, account.Rules{RequireSecondFactor: true, HTTPSOrigin: testHTTPSOrigin}, pwOptions{})
	u, fx := loadUpgradeFixture(t, f, false)
	mustOwner(t, f.mem, "root")
	requireOldRecordUnavailable(t, f, clientAt(1), fx, access.MethodTOTP)
	if err := f.svc.ResetSecondFactor(t.Context(), account.OutOfBand("cli"), u.ID); err != nil {
		t.Fatalf("ResetSecondFactor = %v", err)
	}
	if !secondFactorGone(t, f.mem, u) {
		t.Fatal("the reset left the old TOTP record")
	}
	if _, err := f.step1(t.Context(), clientAt(1), fx.Username, fx.Password); !errors.Is(err, account.ErrEnrolNeedsKnownDevice) {
		t.Fatalf("a password sign-in from a new browser after the reset = %v, want ErrEnrolNeedsKnownDevice", err)
	}
	temp := issueTemp(t, f, account.OutOfBand("cli"), u)
	out, err := f.step1(t.Context(), clientAt(1), fx.Username, temp)
	ticket := pending(t, out, err, account.NextSetCredential, access.MethodPassword, access.MethodPasskey).Ticket
	out, err = f.svc.SetCredentialPassword(t.Context(), clientAt(1), ticket, masked.NewSecret(chosenPassword))
	next := pending(t, out, err, account.NextEnrol, access.MethodTOTP, access.MethodPasskey).Ticket
	e, err := f.svc.PendingTOTPBegin(t.Context(), clientAt(1), next)
	if err != nil {
		t.Fatalf("PendingTOTPBegin = %v", err)
	}
	newSecret := secretOf(t, account.TOTPEnrolment{URI: e.URI, Text: e.Text})
	fin, err := f.svc.PendingTOTPFinish(t.Context(), clientAt(1), next, codeNow(newSecret))
	if err != nil || fin.CredentialSet == nil || fin.CredentialSet.RecoveryCode.IsZero() {
		t.Fatalf("PendingTOTPFinish = %+v, %v; want the credential set with a recovery code", fin, err)
	}
	requireNewApp(t, f, clientAt(2), u, fx, chosenPassword, newSecret)
}
