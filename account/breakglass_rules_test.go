package account_test

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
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
// marking and the held second-factor rule log: a temporary
// password while the rules leave an owner the break-glass path, else the
// rules fix, naming the field, since no temporary password can then give
// the path.
func TestRemediationNamesTheRulesFix(t *testing.T) {
	t.Parallel()
	t.Run("owner_marking", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, ruled(), pwOptions{edit: func(c *account.Config) { c.Policy = account.SingleOwnerPolicy{} }})
		admin := storeHolding(t, f, "a", false, access.MethodPasskey).u
		issues := remediationErrors(f.logs, admin.ID)
		f.set(ruled(offPassword))
		if _, err := restart(t, f.fixture); err != nil {
			t.Fatalf("New = %v", err)
		}
		if n := remediationErrors(f.logs, admin.ID) - issues; n != 0 {
			t.Errorf("ERRORs naming a temporary password = %d, want 0", n)
		}
		if n := rulesFixErrors(f, "the owner lacks", admin.ID, "DisablePasswordLogin"); n != 1 {
			t.Errorf("ERRORs naming the rules fix = %d, want 1", n)
		}
	})
	t.Run("rule_held", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, ruled(), pwOptions{})
		root := storeHolding(t, f, "root@home", true, access.MethodPassword)
		passwordUser(t, f.mem, f.hasher, "bob@home", goodPassword)
		weak, err := f.login(t.Context(), localClient, "bob@home", goodPassword)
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
// rules fix and field, and no temporary password.
func rulesFixErrors(f *sfFixture, what string, userID int64, field string) int {
	n := 0
	for _, r := range f.logs.Records("") {
		text := recordText(r)
		if r.Level == slog.LevelError && strings.Contains(text, what) && strings.Contains(text, "change the rules") &&
			!strings.Contains(text, "temporary password") && strings.Contains(text, fmt.Sprintf(" user_id=%d", userID)) && strings.Contains(text, " field="+field) {
			n++
		}
	}
	return n
}

// TestTemporaryPasswordLeadsSomewhere: an issue clears the account, so one
// whose next step could offer no method is refused with nothing written: for
// an owner while password sign-in is off, since a passkey never replaces an
// owner's credential, and for anyone where passkeys are off too or the
// second-factor rule leaves nothing to enrol. A disabled owner is judged as
// the owner it is once enabled.
func TestTemporaryPasswordLeadsSomewhere(t *testing.T) {
	t.Parallel()
	const kept = "$argon2id$kept"
	for _, tc := range []struct {
		name            string
		r               account.Rules
		o               pwOptions
		owner, disabled bool
		refused         bool
	}{
		{name: "owner@home", r: ruled(), owner: true},
		{name: "owner_password_off", r: ruled(offPassword), owner: true, refused: true},
		{name: "disabled_owner_password_off", r: ruled(offPassword), owner: true, disabled: true, refused: true},
		{name: "owner_rule_on", r: ruled(onRule), owner: true},
		{name: "user_password_off", r: ruled(offPassword)},
		{name: "user_password_and_passkeys_off", r: ruled(offPassword, noPasskeys), refused: true},
		{name: "user_rule_on_nothing_to_enrol", r: ruled(onRule, offTOTP, noPasskeys), refused: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newSF(t, tc.r, tc.o)
			mustOwner(t, f.mem, "root@home")
			u := mustUser(t, f.mem, "ann@home", access.RoleUser)
			if tc.owner {
				u.Role, u.Owner = access.RoleAdmin, true
			}
			u.Enabled, u.PasswordHash = !tc.disabled, access.NewHash(kept)
			if err := f.mem.UpdateUser(t.Context(), u); err != nil {
				t.Fatalf("UpdateUser: %v", err)
			}
			earlier := access.TemporaryPassword{UserID: u.ID, Hash: access.NewHash("$argon2id$earlier"), CreatedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour)}
			if err := f.mem.SetTemporaryPassword(t.Context(), earlier); err != nil {
				t.Fatalf("SetTemporaryPassword: %v", err)
			}
			mark := logOf(t, f.mem)
			issued, err := f.svc.SetTemporaryPassword(t.Context(), socket, u.ID, account.TemporaryPasswordOptions{})
			if !tc.refused {
				if err != nil {
					t.Errorf("SetTemporaryPassword = %v, want it issued", err)
				}
				return
			}
			if !errors.Is(err, account.ErrNoUsableMethod) || !issued.Password.IsZero() {
				t.Errorf("SetTemporaryPassword = %v, secret answered %t; want ErrNoUsableMethod and none", err, !issued.Password.IsZero())
			}
			if got := storedUser(t, f.mem, u.ID); !got.PasswordHash.Equal(access.NewHash(kept)) || got.RecoveryGeneration != u.RecoveryGeneration {
				t.Error("the refused issue changed the account")
			}
			if got, found, err := f.mem.TemporaryPasswordByUserID(t.Context(), u.ID); err != nil || !found || !got.Hash.Equal(earlier.Hash) {
				t.Errorf("the refused issue left the earlier temporary password %t, %v; want it kept", found, err)
			}
			if entries := logSince(t, f.mem, mark); len(entries) != 0 {
				t.Errorf("the refused issue logged %+v", entries)
			}
		})
	}
}

func noPasskeys(r *account.Rules) {
	r.MethodUsable = func(_ context.Context, _ account.Tx, _ *access.User, m access.Method) bool {
		return m != access.MethodPasskey
	}
}

// TestTemporaryPasswordAsThePath: a live temporary password is an owner's
// break-glass path only while it signs in and its next step offers a
// password, since no passkey works at the break-glass address.
func TestTemporaryPasswordAsThePath(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		r      account.Rules
		o      pwOptions
		locked []bool // the trust contexts the password's record is locked in
		holds  bool
	}{
		{name: "live", r: ruled(), holds: true},
		{name: "rule_on", r: ruled(onRule), holds: true},
		{name: "password_off", r: ruled(offPassword)},
		{name: "rule_on_totp_off", r: ruled(onRule, offTOTP)},
		{name: "locked_in_one_context", r: ruled(), locked: []bool{false}, holds: true},
		{name: "locked_in_both", r: ruled(), locked: []bool{false, true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newSF(t, ruled(), tc.o)
			root := mustOwner(t, f.mem, "root@home")
			if _, err := f.svc.SetTemporaryPassword(t.Context(), socket, root.ID, account.TemporaryPasswordOptions{}); err != nil {
				t.Fatalf("SetTemporaryPassword = %v", err)
			}
			for _, trusted := range tc.locked {
				rec := account.FailureCount{
					Name: account.FailureName(f.svc, "root@home"), Method: access.MethodPassword, Trusted: trusted,
					Count: account.FailureCap, Locked: true, LockedAt: time.Now().Truncate(time.Millisecond),
				}
				if err := f.mem.PutAuthFailure(t.Context(), rec); err != nil {
					t.Fatalf("PutAuthFailure: %v", err)
				}
			}
			f.set(tc.r)
			lacking, err := f.svc.BreakGlass(t.Context(), f.mem)
			if err != nil || slices.Contains(lacking, root.ID) == tc.holds {
				t.Errorf("BreakGlass = %v, %v; want root to hold the path: %t", lacking, err, tc.holds)
			}
		})
	}
}

// TestDisabledOwnerIsHelpedAsAnOwner: under single sign-on only, a disabled
// owner gets a temporary password that signs in, not an admin link's, so it
// can be enabled again.
func TestDisabledOwnerIsHelpedAsAnOwner(t *testing.T) {
	t.Parallel()
	f := newSF(t, ruled(), pwOptions{})
	root := storeHolding(t, f, "root@home", true, access.MethodPassword)
	ann := mustOwner(t, f.mem, "ann@home")
	ann.Enabled = false
	if err := f.mem.UpdateUser(t.Context(), ann); err != nil {
		t.Fatalf("UpdateUser: %v", err)
	}
	if err := f.mem.SetSSOMode(t.Context(), account.SSOOnly); err != nil {
		t.Fatalf("SetSSOMode: %v", err)
	}
	issued, err := f.svc.SetTemporaryPassword(t.Context(), socket, ann.ID, account.TemporaryPasswordOptions{})
	if err != nil || issued.Dormant {
		t.Fatalf("SetTemporaryPassword for a disabled owner = dormant %t, %v; want one that signs in", issued.Dormant, err)
	}
	// Nobody gets in before an owner enables the account, and the try spends nothing.
	if out, err := f.step1(t.Context(), localClient, "ann@home", issued.Password.Reveal()); err == nil {
		t.Fatalf("a disabled owner's temporary password answered %+v, want a refusal", out)
	}
	if _, err := f.svc.UpdateUser(t.Context(), f.sessionPrincipal(t, root.u, time.Now()), ann.ID, account.UserChange{Enabled: new(true)}); err != nil {
		t.Errorf("enabling the owner who holds it = %v", err)
	}
	out, err := f.step1(t.Context(), localClient, "ann@home", issued.Password.Reveal())
	step := pending(t, out, err, account.NextSetCredential, access.MethodPassword)
	set, err := f.svc.SetCredentialPassword(t.Context(), localClient, step.Ticket, access.NewSecret(chosenPassword))
	if err != nil || set.CredentialSet == nil {
		t.Fatalf("SetCredentialPassword = %+v, %v; want the password set", set, err)
	}
	if in, err := f.step1(t.Context(), localClient, "ann@home", chosenPassword); err != nil || in.Pending != nil {
		t.Errorf("signing in with the chosen password = %+v, %v; want a session", in, err)
	}
}

// TestLinkedDisabledOwnerIsHelped: a linked owner signs in locally once
// enabled, so a disabled one is issued a temporary password where a linked
// account that is no owner's is refused.
func TestLinkedDisabledOwnerIsHelped(t *testing.T) {
	t.Parallel()
	for _, mode := range []account.SSOMode{account.SSOForLinked, account.SSOOnly} {
		t.Run(mode.String(), func(t *testing.T) {
			t.Parallel()
			f := newSF(t, ruled(), pwOptions{})
			mustOwner(t, f.mem, "root@home")
			ann := mustOwner(t, f.mem, "ann@home")
			ann.Enabled = false
			linkIdentity(t, f.mem, ann, access.OIDCIdentity{Issuer: oidcIssuer, Subject: "ann@home"})
			bob := mustUser(t, f.mem, "bob@home", access.RoleUser)
			linkIdentity(t, f.mem, bob, access.OIDCIdentity{Issuer: oidcIssuer, Subject: "bob@home"})
			if err := f.mem.SetSSOMode(t.Context(), mode); err != nil {
				t.Fatalf("SetSSOMode: %v", err)
			}
			if issued, err := f.svc.SetTemporaryPassword(t.Context(), socket, ann.ID, account.TemporaryPasswordOptions{}); err != nil || issued.Dormant {
				t.Errorf("the issue to a linked disabled owner = dormant %t, %v; want one that signs in", issued.Dormant, err)
			}
			if _, err := f.svc.SetTemporaryPassword(t.Context(), socket, bob.ID, account.TemporaryPasswordOptions{}); !errors.Is(err, account.ErrSSOLinked) {
				t.Errorf("the issue to a linked user = %v, want ErrSSOLinked", err)
			}
		})
	}
}

// TestRelinkThatLeadsNowhere: a relink whose temporary password could set
// nothing is refused, and the link stays.
func TestRelinkThatLeadsNowhere(t *testing.T) {
	t.Parallel()
	f := newSF(t, ruled(offPassword), pwOptions{})
	mustOwner(t, f.mem, "root@home")
	ann := mustOwner(t, f.mem, "ann@home")
	id := access.OIDCIdentity{Issuer: oidcIssuer, Subject: "ann@home"}
	linkIdentity(t, f.mem, ann, id)
	if _, err := f.svc.AdminRelinkOIDC(t.Context(), socket, ann.ID, account.TemporaryPasswordOptions{}); !errors.Is(err, account.ErrNoUsableMethod) {
		t.Errorf("AdminRelinkOIDC = %v, want ErrNoUsableMethod", err)
	}
	if got := storedUser(t, f.mem, ann.ID).OIDC; got != id {
		t.Errorf("the link after the refused relink = %+v, want %+v", got, id)
	}
}

// TestIssueJudgesAfterItsRevocations: an app that offers a passkey only
// beside one the user holds leaves nothing once the issue revoked the
// passkeys, with password sign-in off.
func TestIssueJudgesAfterItsRevocations(t *testing.T) {
	t.Parallel()
	r := ruled(offPassword, func(r *account.Rules) {
		r.MethodUsable = func(ctx context.Context, tx account.Tx, u *access.User, m access.Method) bool {
			held, err := tx.PasskeysByUserID(ctx, u.ID)
			return m != access.MethodPasskey || err == nil && len(held) > 0
		}
	})
	f := newSF(t, r, pwOptions{})
	mustOwner(t, f.mem, "root@home")
	bob := mustUser(t, f.mem, "bob@home", access.RoleUser)
	addPasskey(t, f.mem, bob, f.rp.ID())
	if _, err := f.svc.SetTemporaryPassword(t.Context(), socket, bob.ID, account.TemporaryPasswordOptions{ResetSecondFactor: true}); !errors.Is(err, account.ErrNoUsableMethod) {
		t.Errorf("an issue that revokes the last passkey = %v, want ErrNoUsableMethod", err)
	}
	if n := len(passkeysOf(t, f.mem, bob.ID)); n != 1 {
		t.Errorf("bob holds %d passkeys after the refused issue, want 1", n)
	}
	if _, err := f.svc.SetTemporaryPassword(t.Context(), socket, bob.ID, account.TemporaryPasswordOptions{}); err != nil {
		t.Errorf("an issue that keeps the passkey = %v, want it", err)
	}
}
