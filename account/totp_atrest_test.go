package account_test

import (
	"bytes"
	"errors"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
)

// The standard's rule 7.4 binds a sealed secret to its row: each TOTP
// secret is sealed at rest on Config.Sealer under "access/totp/" and its
// user's ID (go/sealed's README, "Values": a purpose's variable part), so
// alice's record opens there, and the same sealed text copied onto bob's
// row verifies none of bob's codes.
func TestTOTPSealedAtRestPerUser(t *testing.T) {
	t.Parallel()
	f := newSF(t, account.Rules{}, pwOptions{})
	alice, ticket, secret := codeTicket(t, f, clientAt(1))
	if _, err := completed(f.svc.SignInWithCode(t.Context(), clientAt(1), ticket, codeNow(secret))); err != nil {
		t.Fatalf("alice's code over her own record = %v, want a session", err)
	}
	rec, _ := totpRecord(t, f.mem, alice.ID)
	opened, current, err := f.sealer.OpenAtRest(totpPurpose(alice.ID), rec.Sealed)
	if err != nil || !current || !bytes.Equal(opened, secret) {
		t.Errorf("alice's record under access/totp/%d on Config.Sealer opens as %v, %t, %v; want her secret under the current key", alice.ID, opened, current, err)
	}
	bob := passwordUser(t, f.mem, f.hasher, "bob", goodPassword)
	copied := rec
	copied.UserID, copied.LastStep = bob.ID, 0
	if err := f.mem.SetTOTP(t.Context(), copied); err != nil {
		t.Fatalf("SetTOTP: %v", err)
	}
	out, err := f.step1(t.Context(), clientAt(2), "bob", goodPassword)
	ticket = pending(t, out, err, account.NextSecondFactor, access.MethodTOTP).Ticket
	if _, err := f.svc.SignInWithCode(t.Context(), clientAt(2), ticket, codeNow(secret)); !errors.Is(err, account.ErrSecondFactorUnavailable) {
		t.Errorf("bob's code over alice's copied record = %v, want ErrSecondFactorUnavailable", err)
	}
}
