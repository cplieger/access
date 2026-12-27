package account_test

import (
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/oidc"
	"github.com/cplieger/access/webauthn"
)

// noPathReason is CheckRules' Reason for rules under which no owner could
// hold the break-glass path.
const noPathReason = "no owner could hold the break-glass path: a password that signs in, with an authenticator app or a recovery code under RequireSecondFactor"

// ruled is the break-glass tests' rules with the second-factor rule off,
// then each edit.
func ruled(edits ...func(*account.Rules)) account.Rules {
	r := secondFactorRule(false)
	for _, edit := range edits {
		edit(&r)
	}
	return r
}

func offPassword(r *account.Rules) { r.DisablePasswordLogin = true }
func onRule(r *account.Rules)      { r.RequireSecondFactor = true }
func offTOTP(r *account.Rules)     { r.DisableTOTP = true }
func capSessions(r *account.Rules) { r.MaxSessionsPerUser = 3 }

// unwiredTOTP is pwOptions leaving Config.TOTP unset, passkeys wired.
var unwiredTOTP = pwOptions{edit: func(c *account.Config) { c.TOTP = account.TOTPConfig{} }}

// TestCheckRulesRefusesRulesWithNoPath checks the standard's rule 1.4
// ("every owner MUST keep an enabled local password with TOTP or a saved
// recovery code"; "TOTP MUST be wired in every app") at a save: rules no
// owner could hold the path under are refused, an owner or none, on
// DisablePasswordLogin, or RequireSecondFactor with TOTP off (DisableTOTP)
// or unwired (RequireSecondFactor); of two, the one the save turns on,
// else DisablePasswordLogin, then DisableTOTP.
func TestCheckRulesRefusesRulesWithNoPath(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name      string
		cur, next account.Rules
		o         pwOptions
		owner     bool // a passkey-only owner is stored
		want      string
	}{
		{name: "password_off_saved_again", cur: ruled(offPassword), next: ruled(offPassword, capSessions), owner: true, want: "DisablePasswordLogin"},
		{name: "password_off_no_owner", cur: ruled(), next: ruled(offPassword), want: "DisablePasswordLogin"},
		{name: "totp_off_saved_again", cur: ruled(onRule, offTOTP), next: ruled(onRule, offTOTP, capSessions), owner: true, want: "DisableTOTP"},
		{name: "totp_unwired_saved_again", cur: ruled(onRule), next: ruled(onRule, capSessions), o: unwiredTOTP, owner: true, want: "RequireSecondFactor"},
		{name: "rule_and_totp_off_turned_on", cur: ruled(), next: ruled(onRule, offTOTP), want: "RequireSecondFactor"},
		{name: "password_off_turned_on_under_totp_off", cur: ruled(onRule, offTOTP), next: ruled(onRule, offTOTP, offPassword), want: "DisablePasswordLogin"},
		{name: "totp_off_turned_on_under_password_off", cur: ruled(onRule, offPassword), next: ruled(onRule, offPassword, offTOTP), want: "DisableTOTP"},
		{name: "both_legs_saved_again", cur: ruled(onRule, offTOTP, offPassword), next: ruled(onRule, offTOTP, offPassword, capSessions), want: "DisablePasswordLogin"},
		{name: "rule_on_with_totp", cur: ruled(), next: ruled(onRule)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newSF(t, tc.cur, tc.o)
			if tc.owner {
				storeHolding(t, f, "pk", true, access.MethodPasskey)
			}
			err := f.svc.CheckRules(t.Context(), f.mem, tc.next)
			if tc.want == "" {
				if err != nil {
					t.Errorf("CheckRules = %v, want nil", err)
				}
				return
			}
			if re, ok := errors.AsType[*account.RulesError](err); !ok || re.Field != tc.want || re.Reason != noPathReason {
				t.Errorf("CheckRules = %v, want a RulesError on %s with Reason %q", err, tc.want, noPathReason)
			}
		})
	}
}

// noPathFields is the field of each ERROR record logging that the rules
// leave no owner the break-glass path.
func noPathFields(f *sfFixture) []string {
	var fields []string
	for _, r := range f.logs.Records("") {
		if r.Level != slog.LevelError || !strings.Contains(r.Message, "the rules leave no owner the break-glass path") {
			continue
		}
		r.Attrs(func(a slog.Attr) bool {
			if a.Key == "field" {
				fields = append(fields, a.Value.String())
			}
			return true
		})
	}
	return fields
}

// TestNewLogsRulesWithNoPath checks that New starts under rules that leave
// no owner the break-glass path and logs one ERROR naming the field, and
// none under rules that leave it.
func TestNewLogsRulesWithNoPath(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		r    account.Rules
		o    pwOptions
		want []string
	}{
		{name: "password_off", r: ruled(offPassword), want: []string{"DisablePasswordLogin"}},
		{name: "totp_off", r: ruled(onRule, offTOTP), want: []string{"DisableTOTP"}},
		{name: "totp_unwired", r: ruled(onRule), o: unwiredTOTP, want: []string{"RequireSecondFactor"}},
		{name: "a_path", r: ruled(onRule)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newSF(t, tc.r, tc.o)
			if got := noPathFields(f); !slices.Equal(got, tc.want) {
				t.Errorf("ERROR fields = %v, want %v", got, tc.want)
			}
		})
	}
}

// TestRemediationNamesTheRulesFix checks the host remediation New's owner
// marking and the held second-factor rule log: an admin code while the
// rules leave an owner the break-glass path, else the rules fix, naming
// the field, since no code can then give the path.
func TestRemediationNamesTheRulesFix(t *testing.T) {
	t.Parallel()
	t.Run("owner_marking", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, ruled(), pwOptions{edit: func(c *account.Config) { c.Policy = account.SingleOwnerPolicy{} }})
		admin := storeHolding(t, f, "a", false, access.MethodPasskey).u
		codes := remediationErrors(f.logs, admin.ID)
		f.set(ruled(offPassword))
		if _, err := restart(t, f.fixture); err != nil {
			t.Fatalf("New = %v", err)
		}
		if n := remediationErrors(f.logs, admin.ID) - codes; n != 0 {
			t.Errorf("ERRORs naming an admin code = %d, want 0", n)
		}
		if n := rulesFixErrors(f, "the owner lacks", admin.ID, "DisablePasswordLogin"); n != 1 {
			t.Errorf("ERRORs naming the rules fix = %d, want 1", n)
		}
	})
	t.Run("rule_held", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, ruled(), pwOptions{})
		root := storeHolding(t, f, "root", true, access.MethodPassword)
		passwordUser(t, f.mem, f.hasher, "bob", goodPassword)
		weak, err := f.login(t.Context(), localClient, "bob", goodPassword)
		if err != nil {
			t.Fatalf("bob's password sign-in = %v", err)
		}
		f.set(ruled(onRule, offTOTP))
		if err := verify(t, f.fixture, weak.Token); err != nil {
			t.Errorf("bob's session while the rule waits = %v, want it kept", err)
		}
		if n := ruleHeldErrors(f, root.u.ID); n != 1 {
			t.Errorf("ERRORs naming root = %d, want 1", n)
		}
		if n := rulesFixErrors(f, "second-factor rule waits", root.u.ID, "DisableTOTP"); n != 1 {
			t.Errorf("ERRORs naming the rules fix = %d, want 1", n)
		}
	})
}

// rulesFixErrors counts the ERROR records holding what, naming userID, the
// rules fix and field, and no admin code.
func rulesFixErrors(f *sfFixture, what string, userID int64, field string) int {
	n := 0
	for _, r := range f.logs.Records("") {
		text := recordText(r)
		if r.Level == slog.LevelError && strings.Contains(text, what) && strings.Contains(text, "change the rules") &&
			!strings.Contains(text, "admin code") && strings.Contains(text, fmt.Sprintf(" user_id=%d", userID)) && strings.Contains(text, " field="+field) {
			n++
		}
	}
	return n
}

// TestCheckRulesNoPathResolvesNoProvider: rules that leave no owner the
// break-glass path are refused from the two Rules values and the TOTP
// wiring alone, resolving neither provider; rules past that check resolve
// both.
func TestCheckRulesNoPathResolvesNoProvider(t *testing.T) {
	t.Parallel()
	var passkeys, sso atomic.Int64
	count := func(c *account.Config) {
		c.Passkeys = webauthn.Method(func() *webauthn.RelyingParty {
			passkeys.Add(1)
			return nil
		})
		c.OIDC = oidc.Method(func() *oidc.Provider {
			sso.Add(1)
			return nil
		})
	}
	f := newSF(t, ruled(), pwOptions{edit: count})
	passkeys.Store(0)
	sso.Store(0)
	err := f.svc.CheckRules(t.Context(), f.mem, ruled(onRule, offTOTP))
	if re, ok := errors.AsType[*account.RulesError](err); !ok || re.Reason != noPathReason {
		t.Fatalf("CheckRules = %v, want the no-path RulesError", err)
	}
	if p, o := passkeys.Load(), sso.Load(); p != 0 || o != 0 {
		t.Errorf("the no-path refusal resolved the passkey provider %d times and the single sign-on provider %d times, want neither", p, o)
	}
	if err := f.svc.CheckRules(t.Context(), f.mem, ruled()); err != nil {
		t.Fatalf("CheckRules with a path = %v, want nil", err)
	}
	if p, o := passkeys.Load(), sso.Load(); p == 0 || o == 0 {
		t.Errorf("rules past the no-path check resolved the passkey provider %d times and the single sign-on provider %d times, want both", p, o)
	}
}
