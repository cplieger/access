package account_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
)

// refusePassword is a Rules.MethodUsable that refuses passwords alone.
func refusePassword(_ context.Context, _ account.Tx, _ *access.User, m access.Method) bool {
	return m != access.MethodPassword
}

// wantOwnerPathRefusal fails unless err is setup's refusal of an owner
// without the break-glass path.
func wantOwnerPathRefusal(t *testing.T, err error) {
	t.Helper()
	var pe *account.PolicyError
	if !errors.As(err, &pe) || pe.Op != account.OpCreateUser || pe.Reason != account.ReasonOwnerNeedsBreakGlass || !errors.Is(err, account.ErrPolicyRefused) {
		t.Fatalf("setup = %v, want a PolicyError of OpCreateUser with reason %q", err, account.ReasonOwnerNeedsBreakGlass)
	}
}

// TestSetupOwnerHoldsBreakGlass checks the standard's rule 1.4 "at first
// setup": setup creates its owner only when the account will hold the
// break-glass path, a password that signs in and, under the second-factor
// rule, a factor usable on an IP address (TOTP on, since a passkey never
// counts: WebAuthn Level 3, RP ID); otherwise it refuses before any write,
// leaving no account and the token live.
func TestSetupOwnerHoldsBreakGlass(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		rules account.Rules
		name  string
	}{
		{name: "password_login_disabled", rules: account.Rules{DisablePasswordLogin: true, HTTPSOrigin: testHTTPSOrigin, SecondFactorOptional: true}},
		{name: "password_unusable", rules: account.Rules{MethodUsable: refusePassword, HTTPSOrigin: testHTTPSOrigin, SecondFactorOptional: true}},
		{name: "rule_on_totp_off", rules: account.Rules{DisableTOTP: true, HTTPSOrigin: testHTTPSOrigin}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			fs := newFaultStore()
			f := newSF(t, tc.rules, pwOptions{store: fs})
			in := tokened(t, f.svc, setupIn("owner"))
			before := fs.updates.Load()
			_, err := f.svc.SetupWithPassword(t.Context(), localClient, in)
			wantOwnerPathRefusal(t, err)
			if n := fs.updates.Load() - before; n != 0 {
				t.Errorf("a refused setup ran %d Updates, want none", n)
			}
			requireNoUsers(t, f.mem)
			if !tokenLive(t, f.mem, tokenHashOf(in.Token)) {
				t.Error("a refused setup spent the setup token")
			}
		})
	}
	t.Run("finish_rechecks", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, ruleOn, pwOptions{})
		in := tokened(t, f.svc, setupIn("owner"))
		ticket := setupDraft(t, f, localClient, in, access.MethodTOTP, access.MethodPasskey)
		next := ruleOn
		next.MethodUsable = refusePassword
		f.set(next)
		_, _, err := pendingEnrolTOTP(t, f, localClient, ticket)
		wantOwnerPathRefusal(t, err)
		requireNoUsers(t, f.mem)
		if !tokenLive(t, f.mem, tokenHashOf(in.Token)) {
			t.Error("a refused finish spent the setup token")
		}
	})
	for _, tc := range []struct {
		rules account.Rules
		name  string
	}{
		{name: "rule_off", rules: account.Rules{HTTPSOrigin: testHTTPSOrigin, SecondFactorOptional: true}},
		{name: "rule_on", rules: ruleOn},
	} {
		t.Run("holds_"+tc.name, func(t *testing.T) {
			t.Parallel()
			f := newSF(t, tc.rules, pwOptions{})
			in := tokened(t, f.svc, setupIn("owner"))
			var u *access.User
			if !tc.rules.SecondFactorOptional {
				got, _, err := pendingEnrolTOTP(t, f, localClient, setupDraft(t, f, localClient, in, access.MethodTOTP, access.MethodPasskey))
				if err != nil {
					t.Fatalf("PendingTOTPFinish = %v", err)
				}
				u = got.User
			} else {
				got, err := completed(f.svc.SetupWithPassword(t.Context(), localClient, in))
				if err != nil {
					t.Fatalf("SetupWithPassword = %v", err)
				}
				u = got.User
			}
			if lacking, err := f.svc.BreakGlass(t.Context(), f.mem); err != nil || len(lacking) != 0 || !u.Owner {
				t.Errorf("owner %t, BreakGlass = %v, %v; want an owner holding the path", u.Owner, lacking, err)
			}
		})
	}
}

// TestSetupOwnerInOneWrite: setup creates the
// account with its owner flag in the one Update that spends the token and
// journals the change, and no later user write in it clears the flag.
func TestSetupOwnerInOneWrite(t *testing.T) {
	t.Parallel()
	fs := newFaultStore()
	f := newFixture(t, options{store: fs})
	in := tokened(t, f.svc, setupIn("owner"))
	logged := len(logOf(t, f.mem))
	fs.resetRecord()
	got, err := completed(f.svc.SetupWithPassword(t.Context(), localClient, in))
	if err != nil {
		t.Fatalf("SetupWithPassword = %v", err)
	}
	updates := map[int]bool{}
	for _, c := range fs.recorded() {
		if slices.Contains(writeCalls, c.name) {
			updates[c.update] = true
		}
		if (c.name == "CreateInitialUser" || c.name == "UpdateUser") && c.arg != "owner=true" {
			t.Errorf("setup's %s wrote %s, want the owner flag from creation on", c.name, c.arg)
		}
	}
	if len(updates) != 1 || !stored(t, f, got.User.ID).Owner {
		t.Errorf("setup wrote in %d Updates, owner %t; want one Update creating an owner", len(updates), stored(t, f, got.User.ID).Owner)
	}
	entries := logOf(t, f.mem)[logged:]
	if len(entries) == 0 || entries[0].Event.Kind != account.EventUserCreated || entries[0].Event.UserID != got.User.ID {
		t.Errorf("setup's entries = %+v, want user_created first", entries)
	}
}

// TestNewMarksNoOwner: New writes no owner flag. A multi-user store with
// users and no owner starts as it is; a single-user store whose one enabled
// admin lacks the flag is refused, naming the store repair; a flag left on
// a disabled account counts for nothing and is not cleared.
func TestNewMarksNoOwner(t *testing.T) {
	t.Parallel()
	t.Run("multi_user_ownerless", func(t *testing.T) {
		t.Parallel()
		fs := newFaultStore()
		f := newFixture(t, options{store: fs})
		storeUser(t, f.mem, access.User{Username: "a", Role: access.RoleAdmin, Enabled: true, PasswordHash: someHash, CreatedAt: t0})
		storeUser(t, f.mem, access.User{Username: "b", Role: access.RoleAdmin, Enabled: true, CreatedAt: t0})
		fs.resetRecord()
		errs := errorLogs(f.logs)
		if _, err := restart(t, f); err != nil {
			t.Fatalf("New = %v", err)
		}
		if ws := writesOf(fs); slices.Contains(ws, "UpdateUser") || len(ownerNames(t, f.mem)) != 0 || len(ownerEntries(t, f.mem)) != 0 {
			t.Errorf("New wrote %v, owners %v; want no owner written", ws, ownerNames(t, f.mem))
		}
		if n := errorLogs(f.logs) - errs; n != 0 {
			t.Errorf("New logged %d ERROR records, want none", n)
		}
	})
	t.Run("single_user_flag_missing", func(t *testing.T) {
		t.Parallel()
		f := newFixture(t, options{edit: func(c *account.Config) { c.Policy = account.SingleOwnerPolicy{} }})
		storeUser(t, f.mem, access.User{Username: "a", Role: access.RoleAdmin, Enabled: true, PasswordHash: someHash, CreatedAt: t0})
		_, err := restart(t, f)
		if !errors.Is(err, account.ErrNoOwner) || !strings.Contains(err.Error(), "owner flag") || !strings.Contains(err.Error(), "in the store") {
			t.Errorf("New = %v, want ErrNoOwner naming the owner flag's store repair", err)
		}
		if len(ownerNames(t, f.mem)) != 0 {
			t.Errorf("a refused New marked %v", ownerNames(t, f.mem))
		}
	})
	t.Run("single_user_disabled_flag", func(t *testing.T) {
		t.Parallel()
		fs := newFaultStore()
		f := newFixture(t, options{store: fs, edit: func(c *account.Config) { c.Policy = account.SingleOwnerPolicy{} }})
		storeUser(t, f.mem, access.User{Username: "old", Role: access.RoleAdmin, Owner: true, PasswordHash: someHash, CreatedAt: t0})
		now := storeUser(t, f.mem, access.User{Username: "now", Role: access.RoleAdmin, Enabled: true, Owner: true, PasswordHash: someHash, CreatedAt: t0})
		fs.resetRecord()
		svc, err := restart(t, f)
		if err != nil {
			t.Fatalf("New = %v", err)
		}
		if ws := writesOf(fs); slices.Contains(ws, "UpdateUser") {
			t.Errorf("New wrote %v, want no user write", ws)
		}
		if u, err := svc.Owner(t.Context()); err != nil || u.ID != now.ID {
			t.Errorf("Owner = %v, %v; want the enabled admin", u, err)
		}
	})
}
