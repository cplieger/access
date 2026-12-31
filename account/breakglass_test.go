package account_test

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
	"github.com/cplieger/go/core/masked"
	"github.com/cplieger/go/core/sealed"
)

// heldAccount is an admin a break-glass test stored, with the TOTP secret
// and the passkey it was given.
type heldAccount struct {
	u       *access.User
	secret  []byte
	passkey int64
}

// storeHolding stores an enabled admin named name, an owner when owner,
// holding each method of holds: a password of goodPassword, a TOTP record,
// a recovery code, a passkey under the fixture's relying party, a single
// sign-on link.
func storeHolding(t *testing.T, f *sfFixture, name string, owner bool, holds ...access.Method) heldAccount {
	t.Helper()
	pw := f.hasher
	if !slices.Contains(holds, access.MethodPassword) {
		pw = nil
	}
	u := passwordUser(t, f.mem, pw, name, goodPassword)
	u.Rights, u.Owner = adminRights, owner
	if slices.Contains(holds, access.MethodOIDC) {
		u.OIDC = access.OIDCIdentity{Issuer: "https://idp.example", Subject: name}
	}
	if err := f.mem.UpdateUser(t.Context(), u); err != nil {
		t.Fatalf("UpdateUser: %v", err)
	}
	h := heldAccount{u: u}
	if slices.Contains(holds, access.MethodTOTP) {
		h.secret = sealTOTP(t, f.mem, f.sealer, u)
	}
	if slices.Contains(holds, access.MethodRecoveryCode) {
		storeRecoveryCode(t, f.mem, u)
	}
	if slices.Contains(holds, access.MethodPasskey) {
		h.passkey = addPasskey(t, f.mem, u, f.rp.ID()).ID
	}
	return h
}

// lacking is BreakGlass read through the fixture's Store.
func lacking(t *testing.T, f *sfFixture) []int64 {
	t.Helper()
	ids, err := f.svc.BreakGlass(t.Context(), f.mem)
	if err != nil {
		t.Fatalf("BreakGlass = %v", err)
	}
	return ids
}

// secondFactorRule is the rules a break-glass test runs under: the
// second-factor rule on or off.
func secondFactorRule(on bool) account.Rules {
	return account.Rules{RequireSecondFactor: on, HTTPSOrigin: testHTTPSOrigin}
}

// TestOwnerKeepsBreakGlass checks the standard's rule 1.4 and 5.2:
// WebAuthn Level 3 refuses an IP address as a relying-party ID, so on the
// break-glass address only a password signs an owner in, with an
// authenticator app or a recovery code while a second factor is required.
// A change that would take that path from an owner is refused inside its
// change, writing nothing, whatever passkeys the owner holds; the same
// change on an admin who is no owner passes, so a non-owner may go
// passkey-only.
func TestOwnerKeepsBreakGlass(t *testing.T) {
	t.Parallel()
	all := []access.Method{access.MethodPassword, access.MethodTOTP, access.MethodPasskey}
	for _, tc := range []struct {
		remove    func(t *testing.T, f *sfFixture, h heldAccount) error
		name      string
		holds     []access.Method
		refusedOn bool // refused with the second-factor rule on
		refused   bool // refused with it off as well
	}{
		{name: "remove_password", holds: all, refused: true, refusedOn: true, remove: func(t *testing.T, f *sfFixture, h heldAccount) error {
			_, err := f.svc.RemovePassword(t.Context(), localClient, f.sessionPrincipal(t, h.u, time.Now()), masked.NewSecret(goodPassword))
			return err
		}},
		{name: "remove_totp_with_no_code", holds: all, refusedOn: true, remove: func(t *testing.T, f *sfFixture, h heldAccount) error {
			return f.svc.RemoveTOTP(t.Context(), clientAt(1), f.sessionPrincipal(t, h.u, time.Now()), account.Removal{Proof: account.ProofCode(codeNow(h.secret))})
		}},
		{name: "remove_totp_keeping_a_code", holds: append([]access.Method{access.MethodRecoveryCode}, all...), remove: func(t *testing.T, f *sfFixture, h heldAccount) error {
			return f.svc.RemoveTOTP(t.Context(), clientAt(1), f.sessionPrincipal(t, h.u, time.Now()), account.Removal{Proof: account.ProofCode(codeNow(h.secret))})
		}},
		{name: "host_second_factor_reset", holds: append([]access.Method{access.MethodRecoveryCode}, all...), refusedOn: true, remove: func(t *testing.T, f *sfFixture, h heldAccount) error {
			return f.svc.ResetSecondFactor(t.Context(), socket, h.u.ID)
		}},
		{name: "remove_passkey", holds: all, remove: func(t *testing.T, f *sfFixture, h heldAccount) error {
			return f.svc.RemovePasskey(t.Context(), clientAt(1), f.sessionPrincipal(t, h.u, time.Now()), h.passkey, account.Removal{Proof: account.ProofCode(codeNow(h.secret))})
		}},
		{name: "host_unlink", holds: append([]access.Method{access.MethodOIDC}, all...), remove: func(t *testing.T, f *sfFixture, h heldAccount) error {
			return f.svc.AdminUnlinkOIDC(t.Context(), socket, h.u.ID)
		}},
	} {
		for _, on := range []bool{false, true} {
			for _, owner := range []bool{true, false} {
				name := tc.name
				if on {
					name += "_rule_on"
				}
				if !owner {
					name += "_not_owner"
				}
				t.Run(name, func(t *testing.T) {
					t.Parallel()
					f := newSF(t, secondFactorRule(on), pwOptions{})
					if !owner {
						storeHolding(t, f, "root@home", true, access.MethodPassword, access.MethodTOTP)
					}
					h := storeHolding(t, f, "ann@home", owner, tc.holds...)
					before := len(logOf(t, f.mem))
					err := tc.remove(t, f, h)
					want := owner && (tc.refused || on && tc.refusedOn)
					switch {
					case !want && err != nil:
						t.Fatalf("the change = %v, want it made", err)
					case !want:
						return
					case !errors.Is(err, account.ErrOwnerNeedsBreakGlass) || !errors.Is(err, account.ErrLastMethod):
						t.Fatalf("the change = %v, want ErrOwnerNeedsBreakGlass matching ErrLastMethod", err)
					}
					if after := len(logOf(t, f.mem)); after != before {
						t.Errorf("a refused change journalled %d entries", after-before)
					}
					if u := storedUser(t, f.mem, h.u.ID); u.PasswordHash.IsZero() {
						t.Error("a refused change removed the password")
					}
					if _, found := totpRecord(t, f.mem, h.u.ID); !found {
						t.Error("a refused change removed the TOTP record")
					}
				})
			}
		}
	}
}

// TestOwnerNeedsBreakGlassToBeMade checks the standard's rule 1.4 for
// ownership: a promotion grants the break-glass duty, so an admin is made
// an owner only while it holds a password that signs in, with an
// authenticator app or a recovery code while a second factor is required;
// a passkey counts for nothing (WebAuthn Level 3, RP ID).
func TestOwnerNeedsBreakGlassToBeMade(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name               string
		holds              []access.Method
		refusedOff, refuse bool
	}{
		{name: "passkey_only", holds: []access.Method{access.MethodPasskey}, refusedOff: true, refuse: true},
		{name: "password_only", holds: []access.Method{access.MethodPassword}, refuse: true},
		{name: "password_and_passkey", holds: []access.Method{access.MethodPassword, access.MethodPasskey}, refuse: true},
		{name: "password_and_code", holds: []access.Method{access.MethodPassword, access.MethodRecoveryCode}},
		{name: "password_and_totp", holds: []access.Method{access.MethodPassword, access.MethodTOTP}},
	} {
		for _, on := range []bool{false, true} {
			name := tc.name
			if on {
				name += "_rule_on"
			}
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				f := newSF(t, secondFactorRule(on), pwOptions{})
				h := storeHolding(t, f, "ann@home", false, tc.holds...)
				got, err := f.svc.SetOwner(t.Context(), socket, h.u.ID, true)
				if want := tc.refusedOff || on && tc.refuse; !want {
					if err != nil || !got.Owner {
						t.Errorf("SetOwner = %v, %v; want an owner", got, err)
					}
					return
				}
				if reason(err) != account.ReasonOwnerNeedsBreakGlass {
					t.Errorf("SetOwner = %v, want owner_needs_break_glass", err)
				}
				if storedUser(t, f.mem, h.u.ID).Owner {
					t.Error("a refused SetOwner wrote the flag")
				}
			})
		}
	}
}

// TestOwnerLackingPathMayAddCredentials checks the standard's rule 1.4 for
// an install whose owner lacks the break-glass path: the check refuses
// only a change that takes the path from an owner who holds it, so the
// owner adds a password and then a second factor one change at a time,
// BreakGlass reporting it until the path is whole, and a removal from it
// is decided by the last-method guard alone.
func TestOwnerLackingPathMayAddCredentials(t *testing.T) {
	t.Parallel()
	t.Run("password_then_totp", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, secondFactorRule(true), pwOptions{})
		h := storeHolding(t, f, "root@home", true, access.MethodOIDC)
		if got := lacking(t, f); !slices.Equal(got, []int64{h.u.ID}) {
			t.Fatalf("BreakGlass = %v, want the owner with no password", got)
		}
		pr := f.sessionPrincipal(t, h.u, time.Now())
		if _, err := f.svc.SetPassword(t.Context(), localClient, pr, toPassword("", goodPassword)); err != nil {
			t.Fatalf("SetPassword = %v, want the first password set", err)
		}
		if got := lacking(t, f); !slices.Equal(got, []int64{h.u.ID}) {
			t.Fatalf("BreakGlass after the password = %v, want the owner, who has no second factor yet", got)
		}
		pr = f.sessionPrincipal(t, h.u, time.Now())
		e, err := f.svc.BeginTOTP(t.Context(), account.Client{}, pr)
		if err != nil {
			t.Fatalf("BeginTOTP = %v", err)
		}
		if _, err := f.svc.FinishTOTP(t.Context(), clientAt(1), pr, account.TOTPFinish{Ticket: e.Ticket, Code: codeNow(secretOf(t, e))}); err != nil {
			t.Fatalf("FinishTOTP = %v", err)
		}
		if got := lacking(t, f); len(got) != 0 {
			t.Errorf("BreakGlass after the enrolment = %v, want none", got)
		}
	})
	t.Run("removal_left_to_the_last_method_guard", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, secondFactorRule(true), pwOptions{})
		h := storeHolding(t, f, "root@home", true, access.MethodPassword, access.MethodPasskey)
		if got := lacking(t, f); !slices.Equal(got, []int64{h.u.ID}) {
			t.Fatalf("BreakGlass = %v, want the owner with a password and no second factor usable at an IP address", got)
		}
		pr := f.sessionPrincipal(t, h.u, time.Now())
		if _, err := f.svc.RemovePassword(t.Context(), localClient, pr, masked.NewSecret(goodPassword)); err != nil {
			t.Fatalf("RemovePassword of an owner already lacking the path = %v, want it removed", err)
		}
		pr = f.sessionPrincipal(t, h.u, time.Now())
		err := f.svc.RemovePasskey(t.Context(), clientAt(1), pr, h.passkey, account.Removal{})
		if !errors.Is(err, account.ErrLastMethod) || errors.Is(err, account.ErrOwnerNeedsBreakGlass) {
			t.Errorf("RemovePasskey of the last method = %v, want ErrLastMethod alone", err)
		}
	})
}

// TestBreakGlassReportsOwners checks the read behind the standard's rule
// 1.4 "MUST show the host remediation": BreakGlass names each enabled
// owner without a password that signs in plus, while a second factor is
// required or an authenticator app is on record, an app its sealer opens or
// a recovery code, unlocked or with a browser the owner knows; a live temporary password
// counts while its sign-in can be finished there, and a passkey, an
// admin who is no owner and a disabled owner never count. It reads
// through the Store or the caller's own Update alike.
func TestBreakGlassReportsOwners(t *testing.T) {
	t.Parallel()
	f := newSF(t, secondFactorRule(true), pwOptions{})
	root := storeHolding(t, f, "root@home", true, access.MethodPassword, access.MethodTOTP)
	pk := storeHolding(t, f, "pk", true, access.MethodPasskey)
	locked := storeHolding(t, f, "locked", true, access.MethodPassword, access.MethodTOTP)
	unopenable := storeHolding(t, f, "unopenable", true, access.MethodPassword)
	withCode := storeHolding(t, f, "withcode", true, access.MethodPassword, access.MethodRecoveryCode)
	for _, h := range []heldAccount{unopenable, withCode} {
		sealTOTP(t, f.mem, sealed.NewEphemeral(), h.u)
	}
	lockedPW := storeHolding(t, f, "lockedpw", true, access.MethodPassword, access.MethodTOTP, access.MethodRecoveryCode)
	temp := storeHolding(t, f, "temp", true, access.MethodPasskey)
	storeHolding(t, f, "admin", false, access.MethodPasskey)
	off := storeHolding(t, f, "off", true, access.MethodPasskey)
	off.u.Enabled = false
	if err := f.mem.UpdateUser(t.Context(), off.u); err != nil {
		t.Fatalf("UpdateUser: %v", err)
	}
	lockMethod(t, f, locked.u.Username, access.MethodTOTP)
	lockPassword(t, f.mem, f.svc, lockedPW.u)
	// A lock is the new browsers' alone: root still gets in on one it knows.
	lockMethod(t, f, root.u.Username, access.MethodTOTP)
	knownCookie(t, f.mem, root.u)
	if _, err := f.svc.SetTemporaryPassword(t.Context(), socket, temp.u.ID, account.TemporaryPasswordOptions{ResetSecondFactor: true}); err != nil {
		t.Fatalf("SetTemporaryPassword = %v", err)
	}
	// Its sign-in asks for the passkey, which works at no IP address.
	kept := storeHolding(t, f, "kept", true, access.MethodPasskey)
	issueTemp(t, f, socket, kept.u)
	want := []int64{pk.u.ID, locked.u.ID, unopenable.u.ID, lockedPW.u.ID, kept.u.ID}
	slices.Sort(want)
	if got := lacking(t, f); !slices.Equal(got, want) {
		t.Errorf("BreakGlass = %v, want %v", got, want)
	}
	var inside []int64
	err := f.mem.Update(t.Context(), func(tx account.Tx) error {
		var readErr error
		inside, readErr = f.svc.BreakGlass(t.Context(), tx)
		return readErr
	})
	if err != nil || !slices.Equal(inside, want) {
		t.Errorf("BreakGlass inside an Update = %v, %v; want %v", inside, err, want)
	}
	f.set(secondFactorRule(false))
	// A password alone is the path now, but its sign-in still asks for the
	// code of an authenticator app on record, and a temporary password for a
	// kept passkey.
	if got := lacking(t, f); !slices.Equal(got, want) {
		t.Errorf("BreakGlass with the rule off = %v, want %v", got, want)
	}
	if err := f.mem.DeleteTOTP(t.Context(), unopenable.u.ID); err != nil {
		t.Fatalf("DeleteTOTP: %v", err)
	}
	want = slices.DeleteFunc(want, func(id int64) bool { return id == unopenable.u.ID })
	if got := lacking(t, f); !slices.Equal(got, want) {
		t.Errorf("BreakGlass once the unopenable TOTP is gone = %v, want %v", got, want)
	}
}

// TestSSOOnlyNeedsAnAnswerableCode: with only a provider left for everybody
// else, an owner whose authenticator app no sealer key opens could not sign
// in at the break-glass address, unless a recovery code stands in.
func TestSSOOnlyNeedsAnAnswerableCode(t *testing.T) {
	t.Parallel()
	f, root := modeFixture(t, pwOptions{edit: func(c *account.Config) {
		c.TOTP = account.TOTPConfig{Sealer: sealed.NewEphemeral(), Issuer: testIssuer}
	}})
	sealTOTP(t, f.mem, sealed.NewEphemeral(), root)
	apply := func() error {
		return f.svc.ApplySSO(t.Context(), account.As(f.sessionPrincipal(t, root, time.Now())), account.SSOOnly)
	}
	if pe, ok := errors.AsType[*account.PolicyError](apply()); !ok || pe.Reason != account.ReasonOwnerNeedsBreakGlass {
		t.Fatalf("ApplySSO(SSOOnly) by an owner whose TOTP no key opens = %v, want owner_needs_break_glass", pe)
	}
	storeRecoveryCode(t, f.mem, root)
	if err := apply(); err != nil {
		t.Errorf("ApplySSO(SSOOnly) once the owner holds a recovery code = %v, want it applied", err)
	}
}

// TestCheckRulesKeepsBreakGlass checks the standard's rule 1.4 at a
// settings save: turning RequireSecondFactor on checks every owner, not
// only the one saving, for a password with an authenticator app or a
// recovery code, a passkey not counting, and a save that takes the path
// from an owner who holds it is refused naming the field; a save of an
// install whose owner already lacks it, with the rule already on, passes.
func TestCheckRulesKeepsBreakGlass(t *testing.T) {
	t.Parallel()
	f := newSF(t, secondFactorRule(false), pwOptions{})
	root := storeHolding(t, f, "root@home", true, access.MethodPassword, access.MethodPasskey)
	field := func(err error) string {
		if re, ok := errors.AsType[*account.RulesError](err); ok {
			return re.Field
		}
		return ""
	}
	if err := f.svc.CheckRules(t.Context(), f.mem, f.next(secondFactorRule(true))); field(err) != "RequireSecondFactor" {
		t.Errorf("turning the rule on while the owner holds no second factor usable at an IP address = %v, want a RulesError on RequireSecondFactor", err)
	}
	sealTOTP(t, f.mem, f.sealer, root.u)
	if err := f.svc.CheckRules(t.Context(), f.mem, f.next(secondFactorRule(true))); err != nil {
		t.Errorf("turning the rule on once the owner holds TOTP = %v, want nil", err)
	}
	f.set(secondFactorRule(true))
	noTOTP := secondFactorRule(true)
	noTOTP.DisableTOTP = true
	if err := f.svc.CheckRules(t.Context(), f.mem, f.next(noTOTP)); field(err) != "DisableTOTP" {
		t.Errorf("turning TOTP off under the rule = %v, want a RulesError on DisableTOTP", err)
	}
	storeHolding(t, f, "pk", true, access.MethodPasskey)
	other := secondFactorRule(true)
	other.MaxSessionsPerUser = 3
	if err := f.svc.CheckRules(t.Context(), f.mem, f.next(other)); err != nil {
		t.Errorf("an unrelated save while an owner already lacks the path = %v, want nil", err)
	}
	f.set(secondFactorRule(false))
	if err := f.svc.CheckRules(t.Context(), f.mem, f.next(secondFactorRule(true))); field(err) != "RequireSecondFactor" {
		t.Errorf("turning the rule on while another owner is passkey-only = %v, want a RulesError on RequireSecondFactor", err)
	}
}

// TestBreakGlassDecidedInTheCommit checks the standard's rule 1.4 "inside
// the change that commits it": a removal admitted before its proof is
// verified is decided again in its own Update, so an owner who gained the
// path meanwhile keeps it.
func TestBreakGlassDecidedInTheCommit(t *testing.T) {
	t.Parallel()
	t.Run("password_after_totp_enrolled", func(t *testing.T) {
		t.Parallel()
		var meanwhile func()
		f := newSF(t, secondFactorRule(true), pwOptions{hooks: account.Hooks{AfterVerify: func(context.Context) { meanwhile() }}})
		h := storeHolding(t, f, "root@home", true, access.MethodPassword, access.MethodPasskey)
		meanwhile = func() { sealTOTP(t, f.mem, f.sealer, h.u) }
		_, err := f.svc.RemovePassword(t.Context(), localClient, f.sessionPrincipal(t, h.u, time.Now()), masked.NewSecret(goodPassword))
		if !errors.Is(err, account.ErrOwnerNeedsBreakGlass) {
			t.Errorf("RemovePassword once a TOTP was enrolled during it = %v, want ErrOwnerNeedsBreakGlass", err)
		}
		if storedUser(t, f.mem, h.u.ID).PasswordHash.IsZero() {
			t.Error("the removal committed")
		}
	})
	t.Run("totp_after_code_gone", func(t *testing.T) {
		t.Parallel()
		var meanwhile func()
		f := newSF(t, secondFactorRule(true), pwOptions{hooks: account.Hooks{CodeCounted: func(context.Context) { meanwhile() }}})
		h := storeHolding(t, f, "root@home", true, access.MethodPassword, access.MethodTOTP, access.MethodRecoveryCode, access.MethodPasskey)
		meanwhile = func() {
			if err := f.mem.DeleteRecoveryCode(t.Context(), h.u.ID); err != nil {
				t.Errorf("DeleteRecoveryCode: %v", err)
			}
		}
		err := f.svc.RemoveTOTP(t.Context(), clientAt(1), f.sessionPrincipal(t, h.u, time.Now()), account.Removal{Proof: account.ProofCode(codeNow(h.secret))})
		if !errors.Is(err, account.ErrOwnerNeedsBreakGlass) {
			t.Errorf("RemoveTOTP once the recovery code went during it = %v, want ErrOwnerNeedsBreakGlass", err)
		}
		if _, found := totpRecord(t, f.mem, h.u.ID); !found {
			t.Error("the removal committed")
		}
	})
}

// TestOwnerTOTPRemovableReadsBreakGlass checks that an owner's own view
// tells the truth the removal will answer (the standard's rule 1.4): an
// authenticator app that is the owner's one second factor usable at an IP
// address reads as not removable, and one beside a recovery code does.
func TestOwnerTOTPRemovableReadsBreakGlass(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		holds []access.Method
		want  bool
	}{
		{name: "totp_alone", holds: []access.Method{access.MethodPassword, access.MethodTOTP, access.MethodPasskey}},
		{name: "totp_beside_a_code", holds: []access.Method{access.MethodPassword, access.MethodTOTP, access.MethodPasskey, access.MethodRecoveryCode}, want: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newSF(t, secondFactorRule(true), pwOptions{})
			h := storeHolding(t, f, "root@home", true, tc.holds...)
			me, err := f.svc.Me(t.Context(), localClient, f.sessionPrincipal(t, h.u, time.Now()))
			if err != nil || me.Methods.TOTP.Removable != tc.want {
				t.Errorf("Me().Methods.TOTP.Removable = %t, %v; want %t", me.Methods.TOTP.Removable, err, tc.want)
			}
		})
	}
}

// ruleHeldErrors are the ERROR records naming userID as the owner the
// second-factor rule waits for.
func ruleHeldErrors(f *sfFixture, userID int64) int {
	n := 0
	for _, r := range f.logs.Records("") {
		if text := recordText(r); r.Level == slog.LevelError && strings.Contains(text, "access.second_factor.waits") && strings.Contains(text, fmt.Sprintf("user_id=%d", userID)) {
			n++
		}
	}
	return n
}

// TestRuleOnWaitsForTheOwnersPath: the standard's rule 1.4, its break-glass
// paragraph ("The app MUST check, inside the change that commits it, that
// every owner keeps that path ... when the setting is turned on"). The write
// that applies the rule reads every enabled owner; while one lacks the path
// it commits the rest of the policy with the rule off, logs an ERROR naming
// the owner and keeps every session, and verifications do not write again.
// The next sweep retries, and applies the rule once the owner holds the
// path.
func TestRuleOnWaitsForTheOwnersPath(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		src := newTimeoutSource(time.Hour, 24*time.Hour)
		store := newFaultStore()
		f := newSF(t, secondFactorRule(false), pwOptions{timeouts: src.get, store: store, edit: withInterval})
		root := storeHolding(t, f, "root@home", true, access.MethodPassword, access.MethodTOTP)
		bob := passwordUser(t, f.mem, f.hasher, "bob@home", goodPassword)
		weak, err := f.login(t.Context(), localClient, "bob@home", goodPassword)
		if err != nil {
			t.Fatalf("bob's password sign-in = %v", err)
		}
		if err := f.svc.ResetSecondFactor(t.Context(), socket, root.u.ID); err != nil {
			t.Fatalf("the host reset of root's second factor with the rule off = %v, want it", err)
		}
		f.set(secondFactorRule(true))
		src.set(30*time.Minute, 24*time.Hour)
		if err := verify(t, f.fixture, weak.Token); err != nil {
			t.Errorf("bob's session while the rule waits for root = %v, want it kept", err)
		}
		p, set := storedPolicy(t, f.fixture)
		if want := (account.SessionPolicy{Timeouts: access.SessionTimeouts{Idle: 30 * time.Minute, TrustedIdle: 24 * time.Hour}}); !set || p != want {
			t.Errorf("the stored policy while root lacks the path = %+v (set %t), want %+v", p, set, want)
		}
		if n := ruleHeldErrors(f, root.u.ID); n != 1 {
			t.Errorf("ERRORs naming root = %d, want 1", n)
		}
		if got := lacking(t, f); !slices.Equal(got, []int64{root.u.ID}) {
			t.Errorf("BreakGlass = %v, want root", got)
		}
		before := store.updates.Load()
		if err := verify(t, f.fixture, weak.Token); err != nil {
			t.Errorf("bob's session at the second verification = %v, want it kept", err)
		}
		if n := store.updates.Load() - before; n != 0 {
			t.Errorf("the second verification ran %d Updates, want none: the held rule waits for the sweep", n)
		}
		tick()
		if n := ruleHeldErrors(f, root.u.ID); n != 2 {
			t.Errorf("ERRORs naming root after a sweep = %d, want 2: the sweep retries", n)
		}
		if _, found := storedOf(t, f.fixture, weak.Token); !found {
			t.Error("bob's session after the sweep that still waits for root is gone, want it kept")
		}
		sealTOTP(t, f.mem, f.sealer, root.u)
		tick()
		if p, _ := storedPolicy(t, f.fixture); !p.RequireSecondFactor {
			t.Errorf("the stored policy once root holds the path and a sweep ran = %+v, want the rule on", p)
		}
		if _, found := storedOf(t, f.fixture, weak.Token); found {
			t.Error("bob's password-only session is stored after the rule applied, want it ended")
		}
		if n := len(sessionsOf(t, f.mem, bob.ID)); n != 0 {
			t.Errorf("bob's sessions = %d, want none", n)
		}
	})
}

// TestCredentialChangeReadsTheAppliedRule: the standard's rule 1.4, its
// break-glass paragraph ("at every credential or ownership change"). A
// credential change decides under the rule on while the store records it
// or Config.Rules answers it: a host reset of an owner's only second factor
// is refused and writes nothing under either, and passes once both are off.
func TestCredentialChangeReadsTheAppliedRule(t *testing.T) {
	t.Parallel()
	t.Run("recorded_on_configured_off", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, secondFactorRule(true), pwOptions{})
		root := storeHolding(t, f, "root@home", true, access.MethodPassword, access.MethodTOTP)
		_, token := twoFactorSession(t, f.fixture, mustUser(t, f.mem, "ann@home", userRights))
		f.set(secondFactorRule(false))
		err := f.svc.ResetSecondFactor(t.Context(), socket, root.u.ID)
		if !errors.Is(err, account.ErrOwnerNeedsBreakGlass) {
			t.Fatalf("the host reset under the recorded rule = %v, want ErrOwnerNeedsBreakGlass", err)
		}
		if _, found, err := f.mem.TOTPByUserID(t.Context(), root.u.ID); err != nil || !found {
			t.Fatalf("root's TOTP record after the refused reset: found %t, %v; want it kept", found, err)
		}
		if err := verify(t, f.fixture, token); err != nil {
			t.Fatalf("the verification that applies the rule off = %v", err)
		}
		if err := f.svc.ResetSecondFactor(t.Context(), socket, root.u.ID); err != nil {
			t.Errorf("the host reset once the rule off is recorded = %v, want it", err)
		}
	})
	// Sign-in asks what Config.Rules asks, so a rule configured on and not
	// yet recorded already needs the owner's second factor at break-glass.
	t.Run("configured_on_recorded_off", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, secondFactorRule(false), pwOptions{})
		root := storeHolding(t, f, "root@home", true, access.MethodPassword, access.MethodTOTP)
		f.set(secondFactorRule(true))
		if err := f.svc.ResetSecondFactor(t.Context(), socket, root.u.ID); !errors.Is(err, account.ErrOwnerNeedsBreakGlass) {
			t.Fatalf("the host reset under the configured rule = %v, want ErrOwnerNeedsBreakGlass", err)
		}
		if p, set := storedPolicy(t, f.fixture); !set || p.RequireSecondFactor {
			t.Fatalf("recorded policy = %+v, %t; want the rule still recorded off", p, set)
		}
	})
}

// TestEnablingAnOwnerChecksItsPath checks the standard's rule 1.4, "at
// every credential or ownership change": enabling an owner again grants
// owner authority as a promotion does, so either grant is refused inside
// its change, writing nothing, while the account lacks the break-glass
// path. The path is judged under the second-factor rule while Config.Rules
// or the store's record holds it on, since sign-in asks what Config.Rules
// asks and the record is what the change is ordered against. Either grant
// judges the row it wrote, read back through its change's tx.
func TestEnablingAnOwnerChecksItsPath(t *testing.T) {
	t.Parallel()
	grants := map[string]struct {
		owner bool // ann is an owner before the grant, and disabled
		grant func(t *testing.T, f *sfFixture, by access.Principal, ann *access.User) error
	}{
		"enable": {owner: true, grant: func(t *testing.T, f *sfFixture, by access.Principal, ann *access.User) error {
			on := true
			_, err := f.svc.UpdateUser(t.Context(), by, ann.ID, account.UserChange{Enabled: &on})
			return err
		}},
		"promote": {grant: func(t *testing.T, f *sfFixture, _ access.Principal, ann *access.User) error {
			_, err := f.svc.SetOwner(t.Context(), socket, ann.ID, true)
			return err
		}},
	}
	for _, tc := range []struct {
		name                 string
		holds                []access.Method
		usable               func(ctx context.Context, tx account.Tx, u *access.User, m access.Method) bool
		recorded, configured bool
		refused              bool
	}{
		{name: "password_rule_off", holds: []access.Method{access.MethodPassword}},
		{name: "password_rule_on", holds: []access.Method{access.MethodPassword}, recorded: true, configured: true, refused: true},
		{name: "password_rule_configured_on", holds: []access.Method{access.MethodPassword}, configured: true, refused: true},
		{name: "password_rule_recorded_on", holds: []access.Method{access.MethodPassword}, recorded: true, refused: true},
		{name: "password_and_totp_rule_on", holds: []access.Method{access.MethodPassword, access.MethodTOTP}, recorded: true, configured: true},
		{name: "passkey_rule_off", holds: []access.Method{access.MethodPasskey}, refused: true},
		{name: "password_usable_on_the_written_row", holds: []access.Method{access.MethodPassword}, usable: func(ctx context.Context, tx account.Tx, u *access.User, _ access.Method) bool {
			stored, found, err := tx.UserByID(ctx, u.ID)
			return err == nil && found && stored.Enabled && stored.Owner
		}},
		{name: "password_refused_on_the_written_row", holds: []access.Method{access.MethodPassword}, refused: true, usable: func(ctx context.Context, tx account.Tx, u *access.User, _ access.Method) bool {
			stored, found, err := tx.UserByID(ctx, u.ID)
			return err == nil && found && (!stored.Enabled || !stored.Owner)
		}},
	} {
		for name, g := range grants {
			t.Run(name+"_"+tc.name, func(t *testing.T) {
				t.Parallel()
				f := newSF(t, secondFactorRule(tc.recorded), pwOptions{})
				root := storeHolding(t, f, "root@home", true, access.MethodPassword, access.MethodTOTP)
				ann := storeHolding(t, f, "ann@home", g.owner, tc.holds...).u
				if g.owner {
					ann.Enabled = false
					if err := f.mem.UpdateUser(t.Context(), ann); err != nil {
						t.Fatalf("UpdateUser: %v", err)
					}
				}
				by := f.sessionPrincipal(t, root.u, time.Now())
				r := secondFactorRule(tc.configured)
				r.MethodUsable = tc.usable
				f.set(r)
				before, emitted := len(logOf(t, f.mem)), len(f.events.all())
				err := g.grant(t, f, by, ann)
				stored := storedUser(t, f.mem, ann.ID)
				if !tc.refused {
					if err != nil || !stored.Owner || !stored.Enabled {
						t.Errorf("the grant = %v, stored %+v; want an enabled owner", err, stored)
					}
					return
				}
				if pe, ok := errors.AsType[*account.PolicyError](err); !ok || pe.Reason != account.ReasonOwnerNeedsBreakGlass {
					t.Fatalf("the grant = %v, want a *PolicyError with reason owner_needs_break_glass", err)
				}
				if stored.Owner != g.owner || stored.Enabled != !g.owner {
					t.Errorf("a refused grant stored owner %t, enabled %t", stored.Owner, stored.Enabled)
				}
				if after := len(logOf(t, f.mem)); after != before {
					t.Errorf("a refused grant journalled %d entries", after-before)
				}
				if n := len(f.events.all()) - emitted; n != 0 {
					t.Errorf("a refused grant emitted %d events", n)
				}
			})
		}
	}
}

// TestResetAndRuleOnConcurrent: the standard's rule 1.4, its break-glass
// paragraph. A host reset of an owner's second factor, begun under the rule
// off and written after the write that turns the rule on commits, is
// refused: the store never records the rule on while an enabled owner
// lacks the path.
func TestResetAndRuleOnConcurrent(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		owner bool
		want  error
	}{
		"owner": {owner: true, want: account.ErrOwnerNeedsBreakGlass},
		"user":  {want: account.ErrResetLeavesEnrolment},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			fs := newFaultStore()
			f := newSF(t, secondFactorRule(false), pwOptions{store: fs})
			held := storeHolding(t, f, "root@home", true, access.MethodPassword, access.MethodTOTP)
			if !tc.owner {
				held = storeHolding(t, f, "bob@home", false, access.MethodPassword, access.MethodTOTP)
			}
			_, token := twoFactorSession(t, f.fixture, mustUser(t, f.mem, "ann@home", userRights))
			entered, release := fs.holdUpdate()
			reset := make(chan error, 1)
			go func() { reset <- f.svc.ResetSecondFactor(t.Context(), socket, held.u.ID) }()
			select {
			case <-entered:
			case err := <-reset:
				release()
				t.Fatalf("the host reset = %v without writing", err)
			}
			f.set(secondFactorRule(true))
			if err := verify(t, f.fixture, token); err != nil {
				release()
				t.Fatalf("the verification that applies the rule = %v", err)
			}
			release()
			if err := <-reset; !errors.Is(err, tc.want) {
				t.Errorf("the host reset written after the rule on = %v, want %v", err, tc.want)
			}
			if p, _ := storedPolicy(t, f.fixture); !p.RequireSecondFactor {
				t.Fatalf("recorded policy = %+v, want the rule on", p)
			}
			if got := lacking(t, f); len(got) > 0 {
				t.Errorf("the store records the rule on while owners %v lack the path", got)
			}
		})
	}
}

// A lock is for new browsers, which share one count of tries; a browser the
// account knows has its own. So a locked method is a way in while the account
// knows a browser, for an owner or anybody.
func TestALockLeavesTheKnownBrowsersTheirWay(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		password, code, known bool // what is locked, and whether the account knows a browser
		walks                 bool
	}{
		"nothing_locked":                  {walks: true},
		"password_locked":                 {password: true},
		"code_locked":                     {code: true},
		"both_locked":                     {password: true, code: true},
		"password_locked_a_known_browser": {password: true, known: true, walks: true},
		"code_locked_a_known_browser":     {code: true, known: true, walks: true},
		"both_locked_a_known_browser":     {password: true, code: true, known: true, walks: true},
		"nothing_locked_and_a_known_ones": {known: true, walks: true},
	} {
		for _, required := range []bool{false, true} {
			for _, m := range []access.Method{access.MethodTOTP, access.MethodRecoveryCode} {
				if m == access.MethodRecoveryCode && !required {
					continue // no sign-in asks for it
				}
				t.Run(fmt.Sprintf("%s/%s/required_%t", name, m, required), func(t *testing.T) {
					t.Parallel()
					f := newSF(t, secondFactorRule(required), pwOptions{})
					u := storeHolding(t, f, "root@home", true, access.MethodPassword, m).u
					if tc.password {
						lockMethod(t, f, u.Username, access.MethodPassword)
					}
					if tc.code {
						lockMethod(t, f, u.Username, m)
					}
					if tc.known {
						knownCookie(t, f.mem, u)
					}
					if ids := lacking(t, f); slices.Contains(ids, u.ID) == tc.walks {
						t.Errorf("BreakGlass lists %v; want the owner listed %t", ids, !tc.walks)
					}
					avail, err := f.svc.UsableMethods(t.Context(), f.mem, u.ID, *f.rules.Load())
					if err != nil || avail.HasPassword != tc.walks {
						t.Errorf("UsableMethods counts the password %t, %v; want %t", avail.HasPassword, err, tc.walks)
					}
				})
			}
		}
	}
}

// A browser that ended by failed tries, or by time, is no way past a lock.
func TestAnEndedBrowserIsNoWayPastALock(t *testing.T) {
	t.Parallel()
	for name, end := range map[string]func(*access.Browser){
		"failed_tries": func(b *access.Browser) { b.Failures = access.BrowserFailures },
		"unused":       func(b *access.Browser) { b.LastUsed = b.LastUsed.Add(-access.BrowserLifetime) },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newSF(t, account.Rules{}, pwOptions{})
			u := storeHolding(t, f, "root@home", true, access.MethodPassword, access.MethodTOTP).u
			lockMethod(t, f, u.Username, access.MethodPassword)
			b := browserOf(t, f.mem, knownCookie(t, f.mem, u))
			if ids := lacking(t, f); slices.Contains(ids, u.ID) {
				t.Fatalf("BreakGlass lists %v with a known browser, want the owner off it", ids)
			}
			end(b)
			if err := accesstest.Direct(f.mem).UpdateBrowser(t.Context(), *b); err != nil {
				t.Fatalf("UpdateBrowser: %v", err)
			}
			if ids := lacking(t, f); !slices.Contains(ids, u.ID) {
				t.Errorf("BreakGlass lists %v, want the owner whose browser ended", ids)
			}
		})
	}
}

// Under the rule somebody without a second factor enrols one at their next
// password sign-in, which only a browser they signed in on since their last
// reset may do: without one their password is no way in.
func TestAPasswordThatMustEnrolNeedsAKnownBrowser(t *testing.T) {
	t.Parallel()
	const none, current, older = "none", "current", "older"
	for name, tc := range map[string]struct {
		browser                  string
		required, locked, counts bool
	}{
		"rule_on_no_browser":               {browser: none, required: true},
		"rule_on_a_known_browser":          {browser: current, required: true, counts: true},
		"rule_on_locked_a_known_browser":   {browser: current, required: true, locked: true, counts: true},
		"rule_on_a_browser_before_a_reset": {browser: older, required: true},
		"rule_off_no_browser":              {browser: none, counts: true},
		"rule_off_locked_no_browser":       {browser: none, locked: true},
		"rule_off_locked_an_older_browser": {browser: older, locked: true, counts: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newSF(t, secondFactorRule(tc.required), pwOptions{})
			u := storeHolding(t, f, "alice@home", false, access.MethodPassword).u
			if tc.locked {
				lockMethod(t, f, u.Username, access.MethodPassword)
			}
			if tc.browser != none {
				knownCookie(t, f.mem, u)
			}
			if tc.browser == older {
				u.RecoveryGeneration++
				if err := f.mem.UpdateUser(t.Context(), u); err != nil {
					t.Fatalf("UpdateUser: %v", err)
				}
			}
			avail, err := f.svc.UsableMethods(t.Context(), f.mem, u.ID, *f.rules.Load())
			if err != nil || avail.HasPassword != tc.counts {
				t.Errorf("the password counts %t, %v; want %t", avail.HasPassword, err, tc.counts)
			}
		})
	}
}
