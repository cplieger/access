package wiring_test

import (
	"reflect"
	"testing"
	"time"

	"github.com/cplieger/access/internal/wiring"
)

// Go spec, Comparison operators: a struct holding a func is not comparable,
// so the zero value is checked with reflect.DeepEqual, under which two nil
// funcs are equal and a non-nil func equals nothing.
func TestNilResolveIsTheZeroValue(t *testing.T) {
	t.Parallel()
	if p := wiring.NewPasskeys(nil); !reflect.DeepEqual(p, wiring.Passkeys{}) || wiring.PasskeysWired(p) {
		t.Errorf("NewPasskeys(nil) = %+v, wired %t; want the zero value, unwired", p, wiring.PasskeysWired(p))
	}
	if o := wiring.NewOIDC(nil); !reflect.DeepEqual(o, wiring.OIDC{}) || wiring.OIDCWired(o) {
		t.Errorf("NewOIDC(nil) = %+v, wired %t; want the zero value, unwired", o, wiring.OIDCWired(o))
	}
	if wiring.PasskeysWired(wiring.Passkeys{}) || wiring.OIDCWired(wiring.OIDC{}) {
		t.Error("a zero carrier reads as wired")
	}
}

// Go spec, Function types: a non-nil resolve wires the method, and reading
// that never calls it, so a method that is off now still reads as wired.
func TestWiredDoesNotResolve(t *testing.T) {
	t.Parallel()
	p := wiring.NewPasskeys(func() (wiring.PasskeyOps, bool) {
		t.Error("PasskeysWired called resolve")
		return wiring.PasskeyOps{}, false
	})
	if !wiring.PasskeysWired(p) || reflect.DeepEqual(p, wiring.Passkeys{}) {
		t.Error("NewPasskeys over a resolve reads unwired or zero")
	}
	o := wiring.NewOIDC(func() (wiring.OIDCOps, bool) {
		t.Error("OIDCWired called resolve")
		return wiring.OIDCOps{}, false
	})
	if !wiring.OIDCWired(o) || reflect.DeepEqual(o, wiring.OIDC{}) {
		t.Error("NewOIDC over a resolve reads unwired or zero")
	}
}

// Go spec, Function types: Resolve answers what the engine's resolve answers
// now, calling it once, and false for the zero carrier.
func TestResolve(t *testing.T) {
	t.Parallel()
	t.Run("passkeys", func(t *testing.T) {
		t.Parallel()
		if _, ok := wiring.ResolvePasskeys(wiring.Passkeys{}); ok {
			t.Error("ResolvePasskeys(zero) = true")
		}
		for _, on := range []bool{false, true} {
			calls := 0
			p := wiring.NewPasskeys(func() (wiring.PasskeyOps, bool) {
				calls++
				if !on {
					return wiring.PasskeyOps{}, false
				}
				return wiring.PasskeyOps{ID: "example.com"}, true
			})
			ops, ok := wiring.ResolvePasskeys(p)
			if ok != on || (on && ops.ID != "example.com") || calls != 1 {
				t.Errorf("on %t: ResolvePasskeys = ID %q, %t after %d calls; want %t after 1", on, ops.ID, ok, calls, on)
			}
		}
	})
	t.Run("oidc", func(t *testing.T) {
		t.Parallel()
		if _, ok := wiring.ResolveOIDC(wiring.OIDC{}); ok {
			t.Error("ResolveOIDC(zero) = true")
		}
		for _, on := range []bool{false, true} {
			calls := 0
			o := wiring.NewOIDC(func() (wiring.OIDCOps, bool) {
				calls++
				if !on {
					return wiring.OIDCOps{}, false
				}
				return wiring.OIDCOps{Issuer: "https://idp.example", Name: "Authelia"}, true
			})
			ops, ok := wiring.ResolveOIDC(o)
			if ok != on || (on && (ops.Issuer != "https://idp.example" || ops.Name != "Authelia")) || calls != 1 {
				t.Errorf("on %t: ResolveOIDC = %q %q, %t after %d calls; want %t after 1", on, ops.Issuer, ops.Name, ok, calls, on)
			}
		}
	})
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
