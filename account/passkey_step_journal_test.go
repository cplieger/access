package account_test

import (
	"bytes"
	"errors"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/webauthn"
	"github.com/cplieger/go/errcode"
)

// TestPasskeyStepRefusalJournalsFirst checks that a refused passkey second
// step commits its second_factor_failed entry before it answers, so its
// code cannot promise errcode's NoEffect ("the refused request changed
// nothing"): a device never registered (auth_unknown_credential) and a
// ceremony begun under a relying-party ID the app has since moved from
// (auth_ceremony_invalid, WebAuthn Level 3 sec. 7.2 step 15).
func TestPasskeyStepRefusalJournalsFirst(t *testing.T) {
	t.Parallel()
	moved, err := webauthn.New(webauthn.RPConfig{ID: foreignRP, DisplayName: "Example", Origins: []string{"https://" + foreignRP}})
	if err != nil {
		t.Fatalf("webauthn.New: %v", err)
	}
	for _, tc := range []struct {
		want   error
		before func(rp *atomicRP)
		name   string
		code   access.Code
		other  bool
	}{
		{name: "unknown_device", want: access.ErrUnknownCredential, code: access.CodeUnknownCredential, other: true},
		{name: "relying_party_moved", want: access.ErrCeremonyInvalid, code: access.CodeCeremonyInvalid, before: func(rp *atomicRP) { rp.set(moved) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var rp atomicRP
			f := newSF(t, secondFactorRule(true), pwOptions{edit: func(c *account.Config) { c.Passkeys = webauthn.Method(rp.get) }})
			rp.set(f.rp)
			alice := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
			dev := accesstest.NewPasskeyDevice(t)
			f.enrol(t, alice, dev)
			out, err := f.step1(t.Context(), clientAt(1), "alice", goodPassword)
			ticket := pending(t, out, err, account.NextSecondFactor, access.MethodPasskey, access.MethodRecoveryCode).Ticket
			pc, err := f.svc.SecondFactorPasskeyBegin(t.Context(), clientAt(1), ticket, f.origin)
			if err != nil {
				t.Fatalf("SecondFactorPasskeyBegin = %v", err)
			}
			if tc.other {
				dev = accesstest.NewPasskeyDevice(t)
			}
			if tc.before != nil {
				tc.before(&rp)
			}
			_, err = f.svc.SecondFactorPasskeyFinish(t.Context(), clientAt(1), pc.ID, bytes.NewReader(dev.Assert(pc.Options)))
			if !errors.Is(err, tc.want) {
				t.Fatalf("SecondFactorPasskeyFinish = %v, want %v", err, tc.want)
			}
			if evs := eventsOf(f.events, account.EventSecondFactorFailed); len(evs) != 1 || evs[0].UserID != alice.ID {
				t.Errorf("second_factor_failed = %+v, want one entry for alice", evs)
			}
			if access.CodeSpecs()[errcode.Code(tc.code)].NoEffect {
				t.Errorf("CodeSpecs()[%s].NoEffect = true after a committed entry", tc.code)
			}
		})
	}
}
