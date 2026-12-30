package account_test

import (
	"errors"
	"sync/atomic"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
)

// docs/configuration.md, account.New, and CWE-367 (time-of-check,
// time-of-use): New takes one Rules value, so a reload during New never
// validates one value and starts under another. first answers New's read
// and later every read after it.
func TestNewReadsRulesOnce(t *testing.T) {
	t.Parallel()
	plainHere := plain(localClient)
	off := account.Rules{RequireSecondFactor: true, HTTPSOrigin: testHTTPSOrigin, DisableTOTP: true}
	for name, tc := range map[string]struct {
		first, later account.Rules
		wantDetail   string
	}{
		"first_leaves_no_path": {first: off, wantDetail: account.LogDetailOwnerNeedsBreakGlass},
		"later_leaves_no_path": {later: off},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var reads atomic.Int32
			rules := func() account.Rules {
				if reads.Add(1) == 1 {
					return tc.first
				}
				return tc.later
			}
			store := newFaultStore()
			storeUser(t, store.mem, access.User{Username: "admin@home", Rights: adminRights, Enabled: true, PasswordHash: someHash, CreatedAt: t0})
			f := newFixture(t, options{store: store, rules: rules, edit: func(c *account.Config) {
				c.TOTP = account.TOTPConfig{Sealer: access.NewEphemeralSealer(), Issuer: testIssuer}
			}})
			entries := ownerEntries(t, f.mem)
			if len(entries) != 1 || entries[0].Event.Kind != account.EventOwnerSet || entries[0].Detail != tc.wantDetail {
				t.Errorf("owner entries = %+v, want one owner_set with detail %q", entries, tc.wantDetail)
			}
			st, err := f.svc.State(t.Context(), plainHere)
			if err != nil || st.HTTPSOrigin != tc.later.HTTPSOrigin {
				t.Errorf("State after New names %q, %v; want the later value read by the operation", st.HTTPSOrigin, err)
			}
		})
	}
	// Guard: an operation after New reads the source again, so a value that
	// turns invalid later refuses there.
	t.Run("later_invalid_refuses_at_use", func(t *testing.T) {
		t.Parallel()
		var reads atomic.Int32
		rules := func() account.Rules {
			if reads.Add(1) == 1 {
				return account.Rules{}
			}
			return account.Rules{RequireSecondFactor: true}
		}
		f := newFixture(t, options{rules: rules})
		var re *account.RulesError
		if _, err := f.svc.State(t.Context(), localClient); !errors.As(err, &re) || re.Field != "RequireSecondFactor" {
			t.Errorf("State under the later value = %v, want a RulesError on RequireSecondFactor", err)
		}
	})
}
