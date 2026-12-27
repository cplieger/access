package account_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
)

// TestSecondFactorRequiredFromFirstStart: the standard's rule 1.4, a second
// factor is required of every account by one setting that is on from first
// start. A zero Rules requires it, so first setup enrols the owner's second
// factor before the account exists, and only SecondFactorOptional lifts it.
func TestSecondFactorRequiredFromFirstStart(t *testing.T) {
	t.Parallel()
	t.Run("zero_rules_ask_a_password_sign_in", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, account.Rules{}, pwOptions{})
		u := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
		addPasskey(t, f.mem, u, f.rp.ID())
		out, err := f.step1(t.Context(), clientAt(1), "alice", goodPassword)
		pending(t, out, err, account.NextSecondFactor, access.MethodPasskey)
	})
	t.Run("optional_signs_in_on_the_password", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, account.Rules{SecondFactorOptional: true}, pwOptions{})
		u := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
		addPasskey(t, f.mem, u, f.rp.ID())
		out, err := f.step1(t.Context(), clientAt(1), "alice", goodPassword)
		if err != nil || out.Pending != nil || out.SignedIn.Token.IsZero() {
			t.Fatalf("PasswordLogin = %+v, %v; want a session on the password alone", out.Pending, err)
		}
	})
	t.Run("zero_rules_refused_with_nothing_wired", func(t *testing.T) {
		t.Parallel()
		f := newPW(t, pwOptions{rules: func() account.Rules { return account.Rules{SecondFactorOptional: true} }})
		cfg := f.cfg
		cfg.Rules = func() account.Rules { return account.Rules{} }
		_, err := account.New(t.Context(), otherProcess(t, cfg))
		var re *account.RulesError
		if !errors.Is(err, account.ErrRulesInvalid) || !errors.As(err, &re) || re.Field != "SecondFactorOptional" || !strings.Contains(re.Reason, "no second factor is wired") {
			t.Fatalf("New(zero Rules, nothing wired) = %v, want a *RulesError for SecondFactorOptional naming the unwired second factor", err)
		}
	})
	t.Run("setup_enrols_before_the_owner_exists", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, account.Rules{}, pwOptions{})
		ticket := setupDraft(t, f, localClient, tokened(t, f.svc, setupIn("owner")), access.MethodTOTP, access.MethodPasskey)
		requireNoUsers(t, f.mem)
		in, _, err := pendingEnrolTOTP(t, f, localClient, ticket)
		if err != nil || in.User == nil || !in.User.Owner {
			t.Fatalf("PendingTOTPFinish = %+v, %v; want the owner signed in", in.User, err)
		}
		pr, err := f.authenticate(t.Context(), in.Token)
		if err != nil || pr.User == nil || pr.User.ID != in.User.ID {
			t.Fatalf("Authenticate(the enrolled owner's session) = %+v, %v", pr.User, err)
		}
		if !mustStored(t, f.fixture, in.Token).MultiFactor {
			t.Error("the owner's session did not prove two factors")
		}
	})
}
