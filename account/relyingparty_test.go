package account_test

import (
	"encoding/json"
	"errors"
	"slices"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
)

// TestRelyingPartyRead checks the read W3C "A Well-Known URL for Relying
// Party Passkey Endpoints" §3.1 serves: the relying party ID and the
// algorithms of a registration's pubKeyCredParams, in its order (WebAuthn L3
// §5.4), and nothing while passkeys do not work.
func TestRelyingPartyRead(t *testing.T) {
	t.Parallel()
	t.Run("ready", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, account.Rules{}, pwOptions{})
		rp, ok, err := f.svc.RelyingParty(t.Context())
		if err != nil || !ok {
			t.Fatalf("RelyingParty = %v, %v", ok, err)
		}
		if rp.ID != rpID {
			t.Errorf("ID %q, want %q", rp.ID, rpID)
		}
		pr, _ := f.signedInVia(t, passwordUser(t, f.mem, f.hasher, "carol", goodPassword), access.MethodPassword)
		pc, err := f.svc.PasskeyRegisterBegin(t.Context(), localClient, pr, f.origin, account.SecondFactorProof{})
		if err != nil {
			t.Fatalf("PasskeyRegisterBegin: %v", err)
		}
		var options struct {
			Params []struct {
				Alg int `json:"alg"`
			} `json:"pubKeyCredParams"`
		}
		if err := json.Unmarshal(pc.Options, &options); err != nil {
			t.Fatal(err)
		}
		var offered []int
		for _, p := range options.Params {
			offered = append(offered, p.Alg)
		}
		if len(offered) == 0 || !slices.Equal(rp.Algorithms, offered) {
			t.Errorf("Algorithms %v, a registration offers %v", rp.Algorithms, offered)
		}
		rp.Algorithms[0] = 0
		if again, _, _ := f.svc.RelyingParty(t.Context()); again.Algorithms[0] == 0 {
			t.Error("Algorithms shares its backing array with the engine's")
		}
	})
	for name, edit := range map[string]func(*account.Config){"unwired": nil, "unresolved": unresolvedPasskeys} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newPW(t, pwOptions{edit: edit})
			if rp, ok, err := f.svc.RelyingParty(t.Context()); ok || err != nil || rp.ID != "" {
				t.Errorf("RelyingParty = %+v, %v, %v, want nothing", rp, ok, err)
			}
		})
	}
	t.Run("invalid_rules", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, account.Rules{}, pwOptions{})
		f.set(account.Rules{Breach: account.BreachFailClosed})
		if _, _, err := f.svc.RelyingParty(t.Context()); !errors.Is(err, account.ErrRulesInvalid) {
			t.Errorf("RelyingParty under invalid rules = %v, want ErrRulesInvalid", err)
		}
	})
	t.Run("closed", func(t *testing.T) {
		t.Parallel()
		f := newPK(t, pwOptions{})
		if err := f.svc.Shutdown(t.Context()); err != nil {
			t.Fatalf("Shutdown: %v", err)
		}
		if _, _, err := f.svc.RelyingParty(t.Context()); !errors.Is(err, account.ErrServiceClosed) {
			t.Errorf("RelyingParty after Shutdown = %v, want ErrServiceClosed", err)
		}
	})
}
