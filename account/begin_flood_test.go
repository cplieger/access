package account_test

import (
	"bytes"
	"testing"

	"github.com/cplieger/access/account"
)

// TestBeginFloodDoesNotEvictLiveCeremony checks that begins from any number
// of addresses never void a sign-in ceremony already handed out: the
// ceremony is sealed into its ID, so no begin holds a place another can
// take (WebAuthn L3 §13.4.3: the challenge stays valid for its timeout).
func TestBeginFloodDoesNotEvictLiveCeremony(t *testing.T) {
	t.Parallel()
	const maxPending = 2
	t.Run("sign_in", func(t *testing.T) {
		t.Parallel()
		p := newPK(t, pwOptions{edit: func(c *account.Config) { c.MaxPending = maxPending }})
		alice, dev := passkeyHolder(t, p, "alice")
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
}
