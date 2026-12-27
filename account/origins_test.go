package account_test

import (
	"slices"
	"testing"
	"time"

	"github.com/cplieger/access/account"
)

// TestServiceOrigins follows the standard's rule 11.3: the configured
// origins an unsafe request may name in its Origin header are
// Rules.HTTPSOrigin and every Rules.Origins entry, as the rules read now,
// and none while the rules are invalid, so a bad reload leaves only
// Sec-Fetch-Site same-origin to pass.
func TestServiceOrigins(t *testing.T) {
	t.Parallel()
	f := newSF(t, account.Rules{SecondFactorOptional: true}, pwOptions{})
	const ip, public = "https://192.0.2.10:8443", "https://grelot.example"
	for _, tc := range []struct {
		name  string
		rules account.Rules
		want  []string
	}{
		{name: "none", rules: account.Rules{SecondFactorOptional: true}},
		{name: "https_address", rules: account.Rules{HTTPSOrigin: ip, SecondFactorOptional: true}, want: []string{ip}},
		{name: "public_addresses", rules: account.Rules{Origins: []string{public, "https://grelot.example:8443"}, SecondFactorOptional: true}, want: []string{public, "https://grelot.example:8443"}},
		{name: "both", rules: account.Rules{HTTPSOrigin: ip, Origins: []string{public}, SecondFactorOptional: true}, want: []string{ip, public}},
		{name: "invalid_rules", rules: account.Rules{HTTPSOrigin: ip, Origins: []string{public}, RecentAuth: time.Second, SecondFactorOptional: true}},
	} {
		f.set(tc.rules)
		var got []string
		for _, o := range f.svc.Origins() {
			got = append(got, o.String())
		}
		slices.Sort(got)
		slices.Sort(tc.want)
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s: Origins() = %q, want %q", tc.name, got, tc.want)
		}
	}
}
