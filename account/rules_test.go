package account_test

import (
	"errors"
	"log/slog"
	"strings"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
)

// requireOriginRefusal fails unless err is Validate's refusal of
// RequireSecondFactor with no HTTPSOrigin: a *RulesError on that field
// whose Reason names the fix, matching ErrRulesInvalid.
func requireOriginRefusal(t *testing.T, what string, err error) {
	t.Helper()
	var re *account.RulesError
	if !errors.As(err, &re) || re.Field != "RequireSecondFactor" || !strings.Contains(re.Reason, "Rules.HTTPSOrigin") || !errors.Is(err, account.ErrRulesInvalid) {
		t.Errorf("%s = %v, want a *RulesError for RequireSecondFactor naming Rules.HTTPSOrigin, matching ErrRulesInvalid", what, err)
	}
}

// NIST SP 800-63B-4 §2.2.2: at AAL2 the claimant and the verifier talk over
// an authenticated protected channel, so the second-factor rule needs the
// app's HTTPS address declared, at every place a Rules value is checked.
func TestRulesSecondFactorNeedsHTTPSOrigin(t *testing.T) {
	t.Parallel()
	t.Run("validate", func(t *testing.T) {
		t.Parallel()
		if err := (account.Rules{}).Validate(); err != nil {
			t.Errorf("Validate() of the zero Rules = %v, want nil", err)
		}
		requireOriginRefusal(t, "Validate() of RequireSecondFactor with no HTTPSOrigin", account.Rules{RequireSecondFactor: true}.Validate())
		if err := (account.Rules{RequireSecondFactor: true, HTTPSOrigin: testHTTPSOrigin}).Validate(); err != nil {
			t.Errorf("Validate() of RequireSecondFactor with HTTPSOrigin %s = %v, want nil", testHTTPSOrigin, err)
		}
	})
	t.Run("check_rules_and_new", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, account.Rules{}, pwOptions{})
		requireOriginRefusal(t, "CheckRules(RequireSecondFactor, no HTTPSOrigin)", f.svc.CheckRules(t.Context(), account.Rules{RequireSecondFactor: true}))
		if err := f.svc.CheckRules(t.Context(), account.Rules{RequireSecondFactor: true, HTTPSOrigin: testHTTPSOrigin}); err != nil {
			t.Errorf("CheckRules(RequireSecondFactor, HTTPSOrigin set) = %v, want nil", err)
		}
		cfg := ownAuthenticator(t, f.cfg)
		cfg.Rules = func() account.Rules { return account.Rules{RequireSecondFactor: true} }
		svc, err := account.New(t.Context(), cfg)
		requireOriginRefusal(t, "New(RequireSecondFactor, no HTTPSOrigin)", err)
		if svc != nil {
			t.Error("New returned a Service with the refusal, want nil")
			_ = svc.Shutdown(t.Context())
		}
	})
	// A value turned on by a reload refuses the operations that read it,
	// each logged at ERROR, until the address is set.
	t.Run("reload", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, account.Rules{}, pwOptions{posture: access.PosturePerRequest})
		passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
		f.set(account.Rules{RequireSecondFactor: true})
		_, err := f.step1(t.Context(), localClient, "alice", goodPassword)
		requireOriginRefusal(t, "PasswordLogin after the reload", err)
		_, err = f.svc.State(t.Context(), plain(localClient))
		requireOriginRefusal(t, "State after the reload", err)
		named := 0
		for _, r := range f.logs.Records("") {
			if r.Level == slog.LevelError && strings.Contains(recordText(r), "Rules.HTTPSOrigin") {
				named++
			}
		}
		if n := errorLogs(f.logs); n != 2 || named != 2 {
			t.Errorf("ERROR lines = %d, %d naming Rules.HTTPSOrigin; want 2 and 2", n, named)
		}
		f.set(account.Rules{RequireSecondFactor: true, HTTPSOrigin: testHTTPSOrigin})
		st, err := f.svc.State(t.Context(), plain(localClient))
		if err != nil || st.HTTPSOrigin != testHTTPSOrigin {
			t.Errorf("plain State with the address set = %+v, %v; want HTTPSOrigin %s and nil", st, err, testHTTPSOrigin)
		}
		if _, err := f.step1(t.Context(), localClient, "alice", goodPassword); errors.Is(err, account.ErrRulesInvalid) {
			t.Errorf("PasswordLogin with the address set = %v, want the rules admitted", err)
		}
	})
}
