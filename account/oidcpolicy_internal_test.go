package account

import (
	"errors"
	"testing"

	"github.com/cplieger/access/internal/wiring"
)

// TestAssuredNeedsANamedClaim: the standard's rule 1.4 refuses weaker
// evidence wherever a second factor is required, so with no multi-factor
// claim named no token carries the evidence, whatever its amr or acr says;
// with the rule off, no token needs any.
func TestAssuredNeedsANamedClaim(t *testing.T) {
	t.Parallel()
	claims := wiring.OIDCClaims{Strings: map[string][]string{"amr": {"pwd", "mfa"}, "acr": {"gold"}}}
	if err := (&Rules{}).assured(claims); !errors.Is(err, ErrOIDCAssurance) {
		t.Errorf("assured with the rule on and no claim named = %v, want ErrOIDCAssurance", err)
	}
	if err := (&Rules{SecondFactorOptional: true}).assured(wiring.OIDCClaims{}); err != nil {
		t.Errorf("assured with the rule off = %v, want nil", err)
	}
}
