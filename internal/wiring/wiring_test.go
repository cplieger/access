package wiring_test

import (
	"testing"
	"time"

	"github.com/cplieger/access/internal/wiring"
)

// The zero carrier is an app without the method. One over no operation set is a
// method that is off now: wired, and resolving to nothing.
func TestCarriers(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		p         wiring.Passkeys
		o         wiring.OIDC
		wired, on bool
	}{
		"zero":    {},
		"off_now": {p: wiring.NewPasskeys(nil), o: wiring.NewOIDC(nil), wired: true},
		"on": {
			p: wiring.NewPasskeys(&wiring.PasskeyOps{ID: "example.com"}), o: wiring.NewOIDC(&wiring.OIDCOps{Issuer: "https://idp.example", Name: "Authelia"}),
			wired: true, on: true,
		},
	} {
		if wiring.PasskeysWired(tc.p) != tc.wired || wiring.OIDCWired(tc.o) != tc.wired {
			t.Errorf("%s: wired %t and %t, want %t", name, wiring.PasskeysWired(tc.p), wiring.OIDCWired(tc.o), tc.wired)
		}
		keys, keysOn := wiring.ResolvePasskeys(tc.p)
		sso, ssoOn := wiring.ResolveOIDC(tc.o)
		if keysOn != tc.on || ssoOn != tc.on {
			t.Errorf("%s: resolve to %t and %t, want %t", name, keysOn, ssoOn, tc.on)
		}
		if tc.on && (keys.ID != "example.com" || sso.Issuer != "https://idp.example" || sso.Name != "Authelia") {
			t.Errorf("%s: resolve to %q and %q %q", name, keys.ID, sso.Issuer, sso.Name)
		}
	}
}

type engineState struct{ n int }

type otherState struct{ n int }

// Go spec, Type assertions: a ceremony opens only as the type it was sealed
// as, and the zero Ceremony, holding a nil interface value, opens as none.
func TestCeremonySeal(t *testing.T) {
	t.Parallel()
	st := &engineState{n: 7}
	issued := time.Date(2001, 2, 3, 4, 5, 6, 0, time.UTC)
	c := wiring.SealCeremony(st, issued)
	got, ok := wiring.OpenCeremony[*engineState](c)
	if !ok || got != st {
		t.Errorf("OpenCeremony(SealCeremony(st)) = %p, %t; want %p, true", got, ok, st)
	}
	if !c.Issued().Equal(issued) || !(wiring.Ceremony{}).Issued().IsZero() {
		t.Errorf("Issued() = %v and %v for the zero Ceremony, want %v and zero", c.Issued(), (wiring.Ceremony{}).Issued(), issued)
	}
	if got, ok := wiring.OpenCeremony[*engineState](wiring.SealCeremony(&otherState{n: 7}, issued)); ok || got != nil {
		t.Errorf("a ceremony sealed as another type opened as %v, %t", got, ok)
	}
	if got, ok := wiring.OpenCeremony[*engineState](wiring.Ceremony{}); ok || got != nil {
		t.Errorf("the zero Ceremony opened as %v, %t", got, ok)
	}
	if got, ok := wiring.OpenCeremony[any](wiring.Ceremony{}); ok || got != nil {
		t.Errorf("the zero Ceremony opened as any: %v, %t", got, ok)
	}
}

// guard: the flow cookie seals an intent's value, so a flow begun before an
// upgrade must read the same value after it.
func TestGuardOIDCIntentValues(t *testing.T) {
	t.Parallel()
	for got, want := range map[wiring.OIDCIntent]string{
		wiring.OIDCSignIn: "signin",
		wiring.OIDCLink:   "link",
		wiring.OIDCStepUp: "stepup",
		wiring.OIDCInvite: "invite",
	} {
		if string(got) != want {
			t.Errorf("intent %q, want %q", got, want)
		}
	}
}
