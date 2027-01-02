package account_test

import (
	"encoding/base32"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/totp"
	"github.com/cplieger/go/core/sealed"
)

// testIssuer is the TOTPConfig.Issuer every TOTP fixture wires.
const testIssuer = "Example"

// sealTOTP stores a fresh TOTP record for u, its secret sealed at rest
// under sealer with the purpose "access/totp:" + the user's ID, and
// returns the secret.
func sealTOTP(t testing.TB, s account.Store, sealer *sealed.Sealer, u *access.User) []byte {
	t.Helper()
	secret := totp.NewSecret()
	value, err := sealer.SealAtRest(sealed.Purpose("access/totp:"+strconv.FormatInt(u.ID, 10)), secret)
	if err != nil {
		t.Fatalf("SealAtRest: %v", err)
	}
	created := time.Now().Add(-time.Minute) // before any enrolment the test then begins
	if err := accesstest.Direct(s).SetTOTP(t.Context(), access.TOTP{UserID: u.ID, Sealed: value, CreatedAt: created}); err != nil {
		t.Fatalf("SetTOTP: %v", err)
	}
	return secret
}

// replaceTOTP stores a new enrolment's record for u in place of its own: a
// new secret, created now, no step used.
func replaceTOTP(t testing.TB, s account.Store, sealer *sealed.Sealer, u *access.User) {
	t.Helper()
	value, err := sealer.SealAtRest(sealed.Purpose("access/totp:"+strconv.FormatInt(u.ID, 10)), totp.NewSecret())
	if err != nil {
		t.Fatalf("SealAtRest: %v", err)
	}
	if err := accesstest.Direct(s).SetTOTP(t.Context(), access.TOTP{UserID: u.ID, Sealed: value, CreatedAt: time.Now()}); err != nil {
		t.Fatalf("SetTOTP: %v", err)
	}
}

// codeAt is secret's code for the RFC 6238 §4.2 step of at.
func codeAt(secret []byte, at time.Time) string { return totp.Code(secret, totp.Step(at)) }

// codeNow is secret's code for the current step.
func codeNow(secret []byte) string { return codeAt(secret, time.Now()) }

// wrongCodeAt is a code secret matches at no step within two of at's, so a
// test whose Service clock stands at at has a wrong code by construction.
func wrongCodeAt(secret []byte, at time.Time) string {
	near := map[string]bool{}
	for d := -2; d <= 2; d++ {
		near[codeAt(secret, at.Add(time.Duration(d)*totp.Period))] = true
	}
	for i := 0; ; i++ {
		if code := strings.Repeat(strconv.Itoa(i), 6); !near[code] {
			return code
		}
	}
}

// secretOf decodes an enrolment's text key, RFC 4648 §6 base32 without
// padding, back to the secret.
func secretOf(t testing.TB, e account.TOTPEnrolment) []byte {
	t.Helper()
	b, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(e.Text.Reveal())
	if err != nil {
		t.Fatalf("the enrolment's text key %q is not RFC 4648 base32: %v", e.Text.Reveal(), err)
	}
	return b
}

// totpRecord is u's stored TOTP record.
func totpRecord(t testing.TB, s account.Store, userID int64) (access.TOTP, bool) {
	t.Helper()
	rec, found, err := accesstest.Direct(s).TOTPByUserID(t.Context(), userID)
	if err != nil {
		t.Fatalf("TOTPByUserID: %v", err)
	}
	return rec, found
}

// totpFailures is u's TOTP failure record in one trust context.
func totpFailures(t testing.TB, s account.Store, svc *account.Service, name string) (account.FailureCount, bool) {
	t.Helper()
	rec, found, err := accesstest.Direct(s).AuthFailure(t.Context(), account.FailureRef{Name: account.FailureName(svc, name), Method: access.MethodTOTP})
	if err != nil {
		t.Fatalf("AuthFailure: %v", err)
	}
	return rec, found
}
