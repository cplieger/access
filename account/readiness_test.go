package account_test

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/oidc"
	"github.com/cplieger/access/webauthn"
)

// readyAt answers MethodReadiness keyed by method.
func readyAt(t *testing.T, svc *account.Service) map[access.Method]account.MethodReady {
	t.Helper()
	got, err := svc.MethodReadiness(t.Context())
	if err != nil {
		t.Fatalf("MethodReadiness = %v", err)
	}
	order := []access.Method{access.MethodPassword, access.MethodTOTP, access.MethodPasskey, access.MethodOIDC}
	if len(got) != len(order) {
		t.Fatalf("MethodReadiness answered %d methods, want %d", len(got), len(order))
	}
	out := map[access.Method]account.MethodReady{}
	for i, m := range got {
		if m.Method != order[i] {
			t.Errorf("MethodReadiness[%d] = %s, want %s", i, m.Method, order[i])
		}
		out[m.Method] = m
	}
	return out
}

// unresolvedPasskeys wires a passkey engine that resolves no relying party.
func unresolvedPasskeys(c *account.Config) {
	c.Passkeys = webauthn.Method(func() *webauthn.RelyingParty { return nil })
}

// unresolvedOIDC wires a provider func that answers none now.
func unresolvedOIDC(c *account.Config) {
	c.OIDC = oidc.Method(func() *oidc.Provider { return nil })
}

// TestReadinessCauses checks the standard's rule 12.5: a method that is
// configured but cannot work now reports why, one fixed cause per state,
// and ready once the cause is gone; Since moves only when the state does.
func TestReadinessCauses(t *testing.T) {
	t.Parallel()
	rig := newOIDCRig(t, accesstest.IdPOptions{})
	claim := account.OIDCAdmission{Claim: "amr", AllowedValues: []string{"mfa"}}
	for name, tc := range map[string]struct {
		rules  account.Rules
		edit   func(*account.Config)
		plain  bool // newPW: no TOTP, no passkeys
		method access.Method
		cause  account.ReadyCause
		fixed  *account.Rules // rules under which the method is ready again; nil skips
	}{
		"totp_unwired":        {plain: true, method: access.MethodTOTP, cause: account.CauseUnwired},
		"passkeys_unwired":    {plain: true, method: access.MethodPasskey, cause: account.CauseUnwired},
		"oidc_unwired":        {plain: true, method: access.MethodOIDC, cause: account.CauseUnwired},
		"password_off":        {rules: account.Rules{DisablePasswordLogin: true}, method: access.MethodPassword, cause: account.CauseOff, fixed: &account.Rules{}},
		"totp_off":            {rules: account.Rules{DisableTOTP: true}, method: access.MethodTOTP, cause: account.CauseOff, fixed: &account.Rules{}},
		"passkeys_unresolved": {edit: unresolvedPasskeys, method: access.MethodPasskey, cause: account.CauseUnresolved},
		"oidc_unresolved":     {edit: unresolvedOIDC, method: access.MethodOIDC, cause: account.CauseUnresolved},
		"multi_factor_unset": {
			rules: account.Rules{RequireSecondFactor: true}, edit: rig.withOIDC, method: access.MethodOIDC,
			cause: account.CauseMultiFactorUnset, fixed: &account.Rules{RequireSecondFactor: true, OIDCMultiFactor: claim},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if tc.plain {
				f := newPW(t, pwOptions{})
				got := readyAt(t, f.svc)[tc.method]
				if got.State != account.ReadyStateUnavailable || got.Cause != tc.cause {
					t.Errorf("%s = %s %q, want unavailable %q", tc.method, got.State, got.Cause, tc.cause)
				}
				if ready := readyAt(t, f.svc)[access.MethodPassword]; ready.State != account.ReadyStateReady || ready.Cause != "" {
					t.Errorf("password = %s %q, want ready with no cause", ready.State, ready.Cause)
				}
				return
			}
			clock := newTestClock(time.Now())
			built := clock.now()
			f := newSF(t, tc.rules, pwOptions{edit: func(c *account.Config) {
				if tc.edit != nil {
					tc.edit(c)
				}
				c.Now = clock.now
			}})
			clock.add(time.Minute)
			first := readyAt(t, f.svc)[tc.method]
			if first.State != account.ReadyStateUnavailable || first.Cause != tc.cause {
				t.Fatalf("%s = %s %q, want unavailable %q", tc.method, first.State, first.Cause, tc.cause)
			}
			if !first.Since.Equal(built) {
				t.Errorf("Since = %v, want %v, the Service clock's instant at New", first.Since, built)
			}
			clock.add(time.Minute)
			later := clock.now()
			if again := readyAt(t, f.svc)[tc.method]; !again.Since.Equal(first.Since) {
				t.Errorf("Since after an unchanged read = %v, want %v", again.Since, first.Since)
			}
			if tc.fixed == nil {
				return
			}
			f.set(*tc.fixed)
			fixed := readyAt(t, f.svc)[tc.method]
			if fixed.State != account.ReadyStateReady || fixed.Cause != "" || !fixed.Since.Equal(later) {
				t.Errorf("%s once fixed = %s %q since %v, want ready since %v", tc.method, fixed.State, fixed.Cause, fixed.Since, later)
			}
		})
	}
	t.Run("all_ready", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, account.Rules{}, pwOptions{edit: rig.withOIDC})
		for m, got := range readyAt(t, f.svc) {
			if got.State != account.ReadyStateReady || got.Cause != "" {
				t.Errorf("%s = %s %q, want ready", m, got.State, got.Cause)
			}
		}
	})
	t.Run("invalid_rules", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, account.Rules{}, pwOptions{})
		f.set(account.Rules{Breach: account.BreachFailClosed})
		if _, err := f.svc.MethodReadiness(t.Context()); !errors.Is(err, account.ErrRulesInvalid) {
			t.Errorf("MethodReadiness under invalid rules = %v, want ErrRulesInvalid", err)
		}
	})
	t.Run("closed", func(t *testing.T) {
		t.Parallel()
		f := newPW(t, pwOptions{})
		if err := f.svc.Shutdown(t.Context()); err != nil {
			t.Fatalf("Shutdown: %v", err)
		}
		if _, err := f.svc.MethodReadiness(t.Context()); !errors.Is(err, account.ErrServiceClosed) {
			t.Errorf("MethodReadiness after Shutdown = %v, want ErrServiceClosed", err)
		}
	})
}

// TestReadinessRaceKeepsTheLaterRead checks a method's Since under a
// reload: a read that took the old Rules and finishes after a read of the
// new ones does not replace the newer observation, so the next read keeps
// the newer read's Since.
func TestReadinessRaceKeepsTheLaterRead(t *testing.T) {
	t.Parallel()
	var (
		rules   atomic.Pointer[account.Rules]
		armed   atomic.Bool
		entered = make(chan struct{})
		release = make(chan struct{})
	)
	rules.Store(&account.Rules{})
	f := newSF(t, account.Rules{}, pwOptions{edit: func(c *account.Config) {
		c.Rules = func() account.Rules {
			r := *rules.Load()
			if armed.CompareAndSwap(true, false) {
				close(entered)
				<-release
			}
			return r
		}
	}})
	f.nextStep()
	armed.Store(true)
	type answer struct {
		got []account.MethodReady
		err error
	}
	older, newer := make(chan answer, 1), make(chan answer, 1)
	go func() {
		got, err := f.svc.MethodReadiness(t.Context())
		older <- answer{got, err}
	}()
	<-entered // the older read holds the old Rules
	rules.Store(&account.Rules{DisableTOTP: true})
	f.nextStep()
	go func() {
		got, err := f.svc.MethodReadiness(t.Context())
		newer <- answer{got, err}
	}()
	select { // without the fix the newer read finishes first
	case a := <-newer:
		newer <- a
	case <-time.After(200 * time.Millisecond):
	}
	close(release)
	a, b := <-older, <-newer
	if a.err != nil || b.err != nil {
		t.Fatalf("MethodReadiness = %v, %v", a.err, b.err)
	}
	f.nextStep()
	last := readyAt(t, f.svc)[access.MethodTOTP]
	if last.Cause != account.CauseOff || !last.Since.Equal(b.got[1].Since) {
		t.Errorf("TOTP after the race = %q since %v, want %q since the newer read's %v", last.Cause, last.Since, account.CauseOff, b.got[1].Since)
	}
}

// TestReadinessStateString checks the wire names a settings screen reads.
func TestReadinessStateString(t *testing.T) {
	t.Parallel()
	for s, want := range map[account.ReadyState]string{
		account.ReadyStateReady: "ready", account.ReadyStateUnavailable: "unavailable", 0: "ReadyState(0)", 3: "ReadyState(3)",
	} {
		if got := s.String(); got != want {
			t.Errorf("ReadyState(%d).String() = %q, want %q", int(s), got, want)
		}
	}
}

// TestReadinessAgreesWithOperations checks the standard's rule 12.5 against
// what the sign-in screen and the operations answer: over every wiring and
// Rules value of the table, State offers exactly the methods the read calls
// ready, and a passkey or single sign-on begin is refused with that
// method's own error exactly where the read calls it unavailable.
func TestReadinessAgreesWithOperations(t *testing.T) {
	t.Parallel()
	rig := newOIDCRig(t, accesstest.IdPOptions{})
	claim := account.OIDCAdmission{Claim: "amr", AllowedValues: []string{"mfa"}}
	wirings := map[string]func(*account.Config){
		"oidc":                rig.withOIDC,
		"oidc_unresolved":     unresolvedOIDC,
		"passkeys_unresolved": func(c *account.Config) { unresolvedPasskeys(c); rig.withOIDC(c) },
		"no_oidc":             nil,
	}
	rules := map[string]account.Rules{
		"zero":                   {},
		"password_off":           {DisablePasswordLogin: true},
		"totp_off":               {DisableTOTP: true},
		"second_factor":          {RequireSecondFactor: true},
		"second_factor_claim":    {RequireSecondFactor: true, OIDCMultiFactor: claim},
		"second_factor_pw_off":   {RequireSecondFactor: true, DisablePasswordLogin: true},
		"claim_without_the_rule": {OIDCMultiFactor: claim},
		"everything_off_but_sso": {DisablePasswordLogin: true, DisableTOTP: true},
	}
	for wn, edit := range wirings {
		for rn, r := range rules {
			t.Run(wn+"_"+rn, func(t *testing.T) {
				t.Parallel()
				f := newSF(t, r, pwOptions{edit: edit})
				got := readyAt(t, f.svc)
				st, err := f.svc.State(t.Context(), clientAt(1))
				if err != nil {
					t.Fatalf("State = %v", err)
				}
				if st.PasswordLogin != (got[access.MethodPassword].State == account.ReadyStateReady) {
					t.Errorf("password read %s, State.PasswordLogin %t", got[access.MethodPassword].State, st.PasswordLogin)
				}
				if st.TOTP != (got[access.MethodTOTP].State == account.ReadyStateReady) {
					t.Errorf("TOTP read %s, State.TOTP %t", got[access.MethodTOTP].State, st.TOTP)
				}
				_, err = f.svc.PasskeyLoginBegin(t.Context(), clientAt(2))
				if off := errors.Is(err, account.ErrPasskeysUnavailable); off != (got[access.MethodPasskey].State == account.ReadyStateUnavailable) {
					t.Errorf("passkey read %s, PasskeyLoginBegin = %v", got[access.MethodPasskey].State, err)
				}
				_, err = f.svc.OIDCStart(clientAt(3), httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "https://"+rpID+"/", nil), "/")
				sso := got[access.MethodOIDC]
				if off := errors.Is(err, account.ErrOIDCUnavailable); off != (sso.State == account.ReadyStateUnavailable) {
					t.Errorf("single sign-on read %s %q, OIDCStart = %v", sso.State, sso.Cause, err)
				}
				if unset := errors.Is(err, account.ErrOIDCMultiFactorUnset); unset != (sso.Cause == account.CauseMultiFactorUnset) {
					t.Errorf("single sign-on cause %q, OIDCStart = %v", sso.Cause, err)
				}
			})
		}
	}
}

// TestCheckRulesInCallersTx checks the standard's rule 1.4 "inside the
// change that commits it" at a rules save: CheckRules reads every stored
// fact through the caller's transaction, so an owner's factor removal
// earlier in that transaction (as a store grouping commits, bbolt's
// Batch, runs a racing removal and save) refuses the save on its field.
func TestCheckRulesInCallersTx(t *testing.T) {
	t.Parallel()
	refusedOn := func(err error, field string) bool {
		re, ok := errors.AsType[*account.RulesError](err)
		return ok && re.Field == field
	}
	t.Run("removal_earlier_in_the_write", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, secondFactorRule(false), pwOptions{})
		root := storeHolding(t, f, "root", true, access.MethodPassword, access.MethodTOTP)
		err := f.mem.Update(t.Context(), func(tx account.Tx) error {
			if err := tx.DeleteTOTP(t.Context(), root.u.ID); err != nil {
				return err
			}
			return f.svc.CheckRules(t.Context(), tx, secondFactorRule(true))
		})
		if !refusedOn(err, "RequireSecondFactor") {
			t.Errorf("a save after its own write removed the owner's TOTP = %v, want a RulesError on RequireSecondFactor", err)
		}
		if err := f.svc.CheckRules(t.Context(), f.mem, secondFactorRule(true)); err != nil {
			t.Errorf("the rolled-back write left the owner without TOTP: CheckRules = %v", err)
		}
	})
	t.Run("every_read_in_tx", func(t *testing.T) {
		t.Parallel()
		fs := newFaultStore()
		f := newSF(t, secondFactorRule(false), pwOptions{store: fs})
		storeHolding(t, f, "root", true, access.MethodPassword, access.MethodTOTP)
		fs.resetRecord()
		save := secondFactorRule(true)
		save.Registration = account.RegistrationOpen
		err := fs.Update(t.Context(), func(tx account.Tx) error { return f.svc.CheckRules(t.Context(), tx, save) })
		if err != nil {
			t.Fatalf("CheckRules = %v", err)
		}
		calls := fs.recorded()
		if len(calls) < 2 {
			t.Fatalf("CheckRules read nothing: %v", calls)
		}
		for _, c := range calls {
			if c.update == 0 {
				t.Errorf("CheckRules read %s outside the caller's transaction", c.name)
			}
		}
	})
}
