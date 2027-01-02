package account_test

import (
	"bytes"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
	"github.com/cplieger/go/core/masked"
)

// TestANewPasswordLeavesTheKeys: no way to a new password, or to a passkey in its place,
// ends an API key or an invite of its person.
func TestANewPasswordLeavesTheKeys(t *testing.T) {
	t.Parallel()
	change := func(t *testing.T, w *linkWorld, current masked.Secret) {
		t.Helper()
		p := w.sessionPrincipalAt(t, w.alice, w.now(), w.now())
		if _, err := w.svc.SetPassword(t.Context(), localClient, p, account.PasswordChange{Current: current, Password: masked.NewSecret(chosenPassword)}); err != nil {
			t.Fatalf("SetPassword = %v", err)
		}
	}
	// redeem signs in with temp, as far as the step for a credential of her own.
	redeem := func(t *testing.T, w *linkWorld, temp masked.Secret) masked.Secret {
		t.Helper()
		out, err := w.step1(t.Context(), clientAt(71), "alice@home", temp.Reveal())
		return pending(t, out, err, account.NextSetCredential, access.MethodPassword, access.MethodPasskey).Ticket
	}
	password := func(t *testing.T, w *linkWorld, ticket masked.Secret) account.LoginResult {
		t.Helper()
		out, err := w.svc.SetCredentialPassword(t.Context(), localClient, ticket, masked.NewSecret(chosenPassword))
		if err != nil {
			t.Fatalf("SetCredentialPassword = %v", err)
		}
		return out
	}
	for name, tc := range map[string]struct {
		rules   func(r *account.Rules)
		run     func(t *testing.T, w *linkWorld)
		passkey bool // in place of a password
	}{
		"changed": {run: func(t *testing.T, w *linkWorld) { change(t, w, masked.NewSecret(goodPassword)) }},
		"the_first": {run: func(t *testing.T, w *linkWorld) {
			w.change(t, w.alice, func(u *access.User) { u.PasswordHash = access.Hash{} })
			change(t, w, masked.Secret{})
		}},
		"given_by_an_admin": {run: func(t *testing.T, w *linkWorld) {
			issued, err := w.svc.GiveTemporaryPassword(t.Context(), w.giver(t), w.alice.ID)
			if err != nil {
				t.Fatalf("GiveTemporaryPassword = %v", err)
			}
			password(t, w, redeem(t, w, issued.Password))
		}},
		"given_on_the_server_then_a_passkey": {passkey: true, run: func(t *testing.T, w *linkWorld) {
			issued, err := w.svc.SetTemporaryPassword(t.Context(), account.OutOfBand("cli"), w.alice.ID, account.TemporaryPasswordOptions{ResetSecondFactor: true})
			if err != nil {
				t.Fatalf("SetTemporaryPassword = %v", err)
			}
			pc, err := w.svc.SetCredentialPasskeyBegin(t.Context(), localClient, redeem(t, w, issued.Password))
			if err != nil {
				t.Fatalf("SetCredentialPasskeyBegin = %v", err)
			}
			if _, err := w.svc.SetCredentialPasskeyFinish(t.Context(), localClient, pc.ID, bytes.NewReader(accesstest.NewPasskeyDevice(t).Register(pc.Options))); err != nil {
				t.Fatalf("SetCredentialPasskeyFinish = %v", err)
			}
		}},
		"by_a_link_with_a_passkey_beside_it": {rules: func(r *account.Rules) { r.RequireSecondFactor = true }, run: func(t *testing.T, w *linkWorld) {
			out := password(t, w, w.open(t, w.link(t), account.NextSetCredential, access.MethodPassword, access.MethodPasskey).Ticket)
			ticket := pending(t, out, nil, account.NextEnrol, access.MethodTOTP, access.MethodPasskey).Ticket
			pc, err := w.svc.PendingPasskeyBegin(t.Context(), localClient, ticket)
			if err != nil {
				t.Fatalf("PendingPasskeyBegin = %v", err)
			}
			if _, err := w.svc.PendingPasskeyFinish(t.Context(), localClient, pc.ID, bytes.NewReader(accesstest.NewPasskeyDevice(t).Register(pc.Options))); err != nil {
				t.Fatalf("PendingPasskeyFinish = %v", err)
			}
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := linkRules()
			if tc.rules != nil {
				tc.rules(&r)
			}
			w := newLinkWorld(t, r)
			w.owned(t)
			tc.run(t, w)
			if got := w.left(t); got["keys"] != 1 || got["invites"] != 1 {
				t.Errorf("afterwards alice has %d API keys and %d invites, want the one of each", got["keys"], got["invites"])
			}
			if w.verifies(t, w.alice, goodPassword) || w.verifies(t, w.alice, chosenPassword) == tc.passkey {
				t.Errorf("the old password works: %t, the new one: %t", w.verifies(t, w.alice, goodPassword), w.verifies(t, w.alice, chosenPassword))
			}
		})
	}
}
