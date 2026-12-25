package wiring_test

import (
	"net/http"
	"reflect"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/internal/wiring"
)

// Go spec, Comparison operators: a struct holding a func is not comparable,
// so the zero value is checked with reflect.DeepEqual, under which two nil
// funcs are equal and a non-nil func equals nothing.
func TestNilResolveIsTheZeroValue(t *testing.T) {
	t.Parallel()
	if p := wiring.NewPasskeys(nil); !reflect.DeepEqual(p, wiring.Passkeys{}) {
		t.Errorf("NewPasskeys(nil) = %+v, want the zero value", p)
	}
	if o := wiring.NewOIDC(nil); !reflect.DeepEqual(o, wiring.OIDC{}) {
		t.Errorf("NewOIDC(nil) = %+v, want the zero value", o)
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
				return wiring.OIDCOps{Begin: func(http.ResponseWriter, *http.Request, access.CookieConfig, wiring.OIDCBegin) (string, error) {
					return "", nil
				}}, true
			})
			ops, ok := wiring.ResolveOIDC(o)
			if ok != on || (ops.Begin != nil) != on || calls != 1 {
				t.Errorf("on %t: ResolveOIDC = Begin set %t, %t after %d calls; want %t after 1", on, ops.Begin != nil, ok, calls, on)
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
	c := wiring.SealCeremony(st)
	got, ok := wiring.OpenCeremony[*engineState](c)
	if !ok || got != st {
		t.Errorf("OpenCeremony(SealCeremony(st)) = %p, %t; want %p, true", got, ok, st)
	}
	if got, ok := wiring.OpenCeremony[*engineState](wiring.SealCeremony(&otherState{n: 7})); ok || got != nil {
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
