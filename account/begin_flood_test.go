package account_test

import (
	"bytes"
	"errors"
	"fmt"
	"testing"

	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/ratelimit"
)

// TestBeginFloodDoesNotEvictLiveCeremony checks that begins from any number
// of addresses never void a ceremony already handed out
// (WebAuthn L3 §13.4.3: the challenge stays valid for its timeout): a
// sign-in's is sealed into its ID, so no begin holds a place another can
// take, and a full table of registration ceremonies refuses a newcomer.
func TestBeginFloodDoesNotEvictLiveCeremony(t *testing.T) {
	t.Parallel()
	const maxPending = 2
	t.Run("sign_in", func(t *testing.T) {
		t.Parallel()
		p := newPK(t, pwOptions{edit: func(c *account.Config) { c.MaxPending = maxPending }})
		alice, dev := passkeyHolder(t, p, "alice@home")
		pc, err := p.svc.PasskeyLoginBegin(t.Context(), localClient)
		if err != nil {
			t.Fatalf("PasskeyLoginBegin = %v", err)
		}
		for i := range 4 * maxPending {
			if _, err := p.svc.PasskeyLoginBegin(t.Context(), clientAt(i)); err != nil {
				t.Fatalf("begin %d from its own address = %v, want admitted", i, err)
			}
		}
		out, err := p.svc.PasskeyLoginFinish(t.Context(), localClient, pc.ID, bytes.NewReader(dev.Assert(pc.Options)))
		if err != nil || out.User == nil || out.User.ID != alice.ID {
			t.Errorf("the first ceremony's finish after the flood = %+v, %v; want alice signed in", out.User, err)
		}
	})
	t.Run("registration", func(t *testing.T) {
		t.Parallel()
		f := newRegSF(t, regRules(account.RegistrationOpen, false), pwOptions{edit: func(c *account.Config) { c.MaxPending = maxPending }})
		pc, err := f.svc.RegisterPasskeyBegin(t.Context(), localClient, account.RegistrationPasskey{Username: "newcomer@home"})
		if err != nil {
			t.Fatalf("RegisterPasskeyBegin = %v", err)
		}
		admitted := 1
		for i := range 4 * maxPending {
			_, err := f.svc.RegisterPasskeyBegin(t.Context(), clientAt(i), account.RegistrationPasskey{Username: fmt.Sprintf("flood%d@home", i)})
			switch {
			case err == nil:
				admitted++
			case !errors.Is(err, ratelimit.ErrRefused):
				t.Fatalf("flood begin %d = %v, want admitted or a *ratelimit.RefusedError", i, err)
			}
		}
		if admitted != maxPending {
			t.Errorf("registration begins admitted = %d, want the table's %d", admitted, maxPending)
		}
		out, err := f.svc.RegisterPasskeyFinish(t.Context(), localClient, pc.ID, bytes.NewReader(accesstest.NewPasskeyDevice(t).Register(pc.Options)))
		if err != nil || out.SignedIn.User == nil || out.SignedIn.User.Username != "newcomer@home" {
			t.Errorf("the first registration's finish after the flood = %+v, %v; want newcomer signed in", out, err)
		}
	})
}
