package account_test

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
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
	u.Role, u.Owner = access.RoleAdmin, owner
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

// removeOwnTOTP is h's own RemoveTOTP from its session p, proved by a code
// of its TOTP secret. p is taken before a test changes Config.Rules, since
// the verification that makes a principal applies the configured rule.
func removeOwnTOTP(t *testing.T, f *sfFixture, h heldAccount, p access.Principal) error {
	t.Helper()
	return f.svc.RemoveTOTP(t.Context(), clientAt(1), p, account.Removal{Proof: account.ProofCode(access.NewSecret(codeNow(h.secret)))})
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
			_, err := f.svc.RemovePassword(t.Context(), localClient, f.sessionPrincipal(t, h.u, time.Now()), access.NewSecret(goodPassword))
			return err
		}},
		{name: "remove_totp_with_no_code", holds: all, refusedOn: true, remove: func(t *testing.T, f *sfFixture, h heldAccount) error {
			return f.svc.RemoveTOTP(t.Context(), clientAt(1), f.sessionPrincipal(t, h.u, time.Now()), account.Removal{Proof: account.ProofCode(access.NewSecret(codeNow(h.secret)))})
		}},
		{name: "remove_totp_keeping_a_code", holds: append([]access.Method{access.MethodRecoveryCode}, all...), remove: func(t *testing.T, f *sfFixture, h heldAccount) error {
			return f.svc.RemoveTOTP(t.Context(), clientAt(1), f.sessionPrincipal(t, h.u, time.Now()), account.Removal{Proof: account.ProofCode(access.NewSecret(codeNow(h.secret)))})
		}},
		{name: "remove_passkey", holds: all, remove: func(t *testing.T, f *sfFixture, h heldAccount) error {
			return f.svc.RemovePasskey(t.Context(), clientAt(1), f.sessionPrincipal(t, h.u, time.Now()), h.passkey, account.Removal{Proof: account.ProofCode(access.NewSecret(codeNow(h.secret)))})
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
						storeHolding(t, f, "root", true, access.MethodPassword, access.MethodTOTP)
					}
					h := storeHolding(t, f, "ann", owner, tc.holds...)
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

// TestBreakGlassJudgesTheCodeAfterTheRemoval: the guard judges an owner's
// live code on the account as a password removal leaves it. A second_factor
// code opens a password sign-in while the password stays and the
// set-credential step once it is gone, so under rules that give that step
// no method (a MethodUsable that allows a password only while one is held)
// the code no longer gives the path, and the removal is refused though a
// passkey keeps the account a way in.
func TestBreakGlassJudgesTheCodeAfterTheRemoval(t *testing.T) {
	t.Parallel()
	rules := secondFactorRule(false)
	rules.MethodUsable = func(_ context.Context, _ account.Tx, u *access.User, m access.Method) bool {
		return m != access.MethodPassword || !u.PasswordHash.IsZero()
	}
	f := newSF(t, rules, pwOptions{})
	h := storeHolding(t, f, "ann", true, access.MethodPassword)
	if _, err := f.svc.IssueAdminCode(t.Context(), socket, h.u.ID, account.AdminCodeOptions{Lost: account.LostSecondFactor}); err != nil {
		t.Fatalf("IssueAdminCode = %v", err)
	}
	u := storedUser(t, f.mem, h.u.ID)
	addPasskey(t, f.mem, u, f.rp.ID())
	_, err := f.svc.RemovePassword(t.Context(), localClient, f.sessionPrincipal(t, u, time.Now()), access.NewSecret(goodPassword))
	if !errors.Is(err, account.ErrOwnerNeedsBreakGlass) {
		t.Fatalf("RemovePassword while only the code's password sign-in gives the path = %v, want ErrOwnerNeedsBreakGlass", err)
	}
	if stored := storedUser(t, f.mem, u.ID); stored.PasswordHash.IsZero() {
		t.Error("the refused removal removed the password")
	}
}

// TestBreakGlassJudgesTheCodeAfterTOTPRemoval: the guard judges an owner's
// live second_factor code on the factors a TOTP removal leaves. The owner
// enrolled a TOTP, and in most rows a passkey, after the code's issue, so
// the code opens a password sign-in that asks a second factor; once the
// TOTP is gone that step offers only what is left. With nothing left at
// the break-glass address the removal is refused, though the passkey
// satisfies the second-factor guard; a recovery code keeps the path,
// unless it is locked in both trust contexts, so in the trusted one the
// code's sign-in runs in. With no passkey the TOTP is the last second
// factor: the code's sign-in would ask enrolment, which keeps the path, so
// the second-factor guard is the one that refuses.
func TestBreakGlassJudgesTheCodeAfterTOTPRemoval(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		want                      error
		name                      string
		passkey, recovery, locked bool
	}{
		{name: "no_other_factor", passkey: true, want: account.ErrOwnerNeedsBreakGlass},
		{name: "recovery_code", passkey: true, recovery: true},
		{name: "locked_recovery_code", passkey: true, recovery: true, locked: true, want: account.ErrOwnerNeedsBreakGlass},
		{name: "last_totp_with_live_code", want: account.ErrLastSecondFactor},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newSF(t, secondFactorRule(true), pwOptions{})
			h := storeHolding(t, f, "ann", true, access.MethodPassword)
			if _, err := f.svc.IssueAdminCode(t.Context(), socket, h.u.ID, account.AdminCodeOptions{Lost: account.LostSecondFactor}); err != nil {
				t.Fatalf("IssueAdminCode = %v", err)
			}
			u := storedUser(t, f.mem, h.u.ID)
			h = heldAccount{u: u, secret: sealTOTP(t, f.mem, f.sealer, u)}
			if tc.passkey {
				h.passkey = addPasskey(t, f.mem, u, f.rp.ID()).ID
			}
			if tc.recovery {
				storeRecoveryCode(t, f.mem, u)
			}
			if tc.locked {
				for _, trusted := range []bool{false, true} {
					lockMethod(t, f, u.Username, access.MethodRecoveryCode, trusted)
				}
			}
			err := removeOwnTOTP(t, f, h, f.sessionPrincipal(t, u, time.Now()))
			if tc.want == nil {
				if err != nil {
					t.Fatalf("RemoveTOTP beside a recovery code = %v, want it made", err)
				}
				return
			}
			if !errors.Is(err, tc.want) {
				t.Fatalf("RemoveTOTP = %v, want %v", err, tc.want)
			}
			if _, kept := totpRecord(t, f.mem, u.ID); !kept {
				t.Error("the refused removal removed the TOTP record")
			}
		})
	}
}

// TestBreakGlassRefusesInTheRemovalsWrite: the guard runs again in the
// removal's own write. An owner whose live second_factor code gives the
// path once the password is gone passes the check before the proof; when
// the code expires as the removal's write starts, that write refuses
// (ErrOwnerNeedsBreakGlass) and keeps the password, and while it stays
// live the removal is made.
func TestBreakGlassRefusesInTheRemovalsWrite(t *testing.T) {
	t.Parallel()
	for _, expire := range []bool{true, false} {
		t.Run(fmt.Sprintf("expire_%t", expire), func(t *testing.T) {
			t.Parallel()
			fs := newFaultStore()
			var verified, ran atomic.Bool
			f := newSF(t, secondFactorRule(false), pwOptions{store: fs, hooks: account.Hooks{AfterVerify: func(context.Context) { verified.Store(true) }}})
			h := storeHolding(t, f, "ann", true, access.MethodPassword)
			issued, err := f.svc.IssueAdminCode(t.Context(), socket, h.u.ID, account.AdminCodeOptions{Lost: account.LostSecondFactor})
			if err != nil {
				t.Fatalf("IssueAdminCode = %v", err)
			}
			u := storedUser(t, f.mem, h.u.ID)
			addPasskey(t, f.mem, u, f.rp.ID())
			pr := f.sessionPrincipal(t, u, time.Now())
			fs.onUpdate(func(context.Context, int) {
				if !verified.Swap(false) {
					return
				}
				ran.Store(true)
				if expire {
					at := issued.ExpiresAt
					f.at.Store(&at)
				}
			})
			_, err = f.svc.RemovePassword(t.Context(), localClient, pr, access.NewSecret(goodPassword))
			if !ran.Load() {
				t.Fatalf("RemovePassword = %v with no Update after its proof, want its write reached", err)
			}
			removed := storedUser(t, f.mem, u.ID).PasswordHash.IsZero()
			switch {
			case !expire && (err != nil || !removed):
				t.Errorf("RemovePassword while the code stays live = %v, password removed %t; want it made", err, removed)
			case expire && !errors.Is(err, account.ErrOwnerNeedsBreakGlass):
				t.Errorf("RemovePassword whose code expired after the check = %v, want ErrOwnerNeedsBreakGlass", err)
			case expire && removed:
				t.Error("the refused removal removed the password")
			}
		})
	}
}

// TestBreakGlassHandsTheHostItsTransaction: Rules.MethodUsable may
// type-assert tx, so the break-glass probe judges a TOTP removal on what it
// projects and hands the host the store or the Update it was handed, in
// the account view, before the proof and in the removal's own write.
func TestBreakGlassHandsTheHostItsTransaction(t *testing.T) {
	t.Parallel()
	fs := newFaultStore()
	var foreign atomic.Int64
	rules := secondFactorRule(true)
	rules.MethodUsable = func(_ context.Context, tx account.Tx, _ *access.User, _ access.Method) bool {
		switch tx.(type) {
		case *faultStore, *faultTx:
		default:
			foreign.Add(1)
		}
		return true
	}
	f := newSF(t, rules, pwOptions{store: fs})
	h := storeHolding(t, f, "ann", true, access.MethodPassword)
	if _, err := f.svc.IssueAdminCode(t.Context(), socket, h.u.ID, account.AdminCodeOptions{Lost: account.LostSecondFactor}); err != nil {
		t.Fatalf("IssueAdminCode = %v", err)
	}
	u := storedUser(t, f.mem, h.u.ID)
	h = heldAccount{u: u, secret: sealTOTP(t, f.mem, f.sealer, u), passkey: addPasskey(t, f.mem, u, f.rp.ID()).ID}
	storeRecoveryCode(t, f.mem, u)
	p := f.sessionPrincipal(t, u, time.Now())
	if _, err := f.svc.Me(t.Context(), clientAt(1), p); err != nil {
		t.Fatalf("Me = %v", err)
	}
	if err := removeOwnTOTP(t, f, h, p); err != nil {
		t.Fatalf("RemoveTOTP beside a recovery code = %v, want it made", err)
	}
	if n := foreign.Load(); n != 0 {
		t.Errorf("MethodUsable met %d transactions of a type the host never handed access", n)
	}
}

// TestBreakGlassCodeReadFault: a store fault while the probe judges an
// owner's live code is the probe's error, never a refusal that falls
// through to the password arm, though that arm would give the path.
func TestBreakGlassCodeReadFault(t *testing.T) {
	t.Parallel()
	fs := newFaultStore()
	f := newSF(t, secondFactorRule(true), pwOptions{store: fs})
	h := storeHolding(t, f, "ann", true, access.MethodPassword)
	if _, err := f.svc.IssueAdminCode(t.Context(), socket, h.u.ID, account.AdminCodeOptions{Lost: account.LostSecondFactor}); err != nil {
		t.Fatalf("IssueAdminCode = %v", err)
	}
	storeRecoveryCode(t, f.mem, h.u)
	if ids := lacking(t, f); len(ids) != 0 {
		t.Fatalf("BreakGlass before the fault = %v, want no owner lacking the path", ids)
	}
	fs.refuseCall("RecoveryCodeByUserID", errFault)
	err := fs.Update(t.Context(), func(tx account.Tx) error {
		_, err := f.svc.BreakGlass(t.Context(), tx)
		return err
	})
	if !errors.Is(err, errFault) {
		t.Errorf("BreakGlass whose code's second step read failed = %v, want the store's fault", err)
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
				h := storeHolding(t, f, "ann", false, tc.holds...)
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
		h := storeHolding(t, f, "root", true, access.MethodOIDC)
		if got := lacking(t, f); !slices.Equal(got, []int64{h.u.ID}) {
			t.Fatalf("BreakGlass = %v, want the owner with no password", got)
		}
		pr := f.sessionPrincipal(t, h.u, time.Now())
		if _, err := f.svc.SetPassword(t.Context(), localClient, pr, access.Secret{}, access.NewSecret(goodPassword)); err != nil {
			t.Fatalf("SetPassword = %v, want the first password set", err)
		}
		if got := lacking(t, f); !slices.Equal(got, []int64{h.u.ID}) {
			t.Fatalf("BreakGlass after the password = %v, want the owner, who has no second factor yet", got)
		}
		pr = f.sessionPrincipal(t, h.u, time.Now())
		e, err := f.svc.BeginTOTP(t.Context(), pr)
		if err != nil {
			t.Fatalf("BeginTOTP = %v", err)
		}
		if _, err := f.svc.FinishTOTP(t.Context(), clientAt(1), pr, account.TOTPFinish{Ticket: e.Ticket, Code: access.NewSecret(codeNow(secretOf(t, e)))}); err != nil {
			t.Fatalf("FinishTOTP = %v", err)
		}
		if got := lacking(t, f); len(got) != 0 {
			t.Errorf("BreakGlass after the enrolment = %v, want none", got)
		}
	})
	t.Run("removal_left_to_the_last_method_guard", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, secondFactorRule(true), pwOptions{})
		h := storeHolding(t, f, "root", true, access.MethodPassword, access.MethodPasskey)
		if got := lacking(t, f); !slices.Equal(got, []int64{h.u.ID}) {
			t.Fatalf("BreakGlass = %v, want the owner with a password and no second factor usable at an IP address", got)
		}
		pr := f.sessionPrincipal(t, h.u, time.Now())
		if _, err := f.svc.RemovePassword(t.Context(), localClient, pr, access.NewSecret(goodPassword)); err != nil {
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
// required, an authenticator app or a recovery code unlocked in a trust
// context; a live second_factor or everything admin code counts whole, and
// a passkey, an admin who is no owner and a disabled owner never count. It
// reads through the Store or the caller's own Update alike.
func TestBreakGlassReportsOwners(t *testing.T) {
	t.Parallel()
	f := newSF(t, secondFactorRule(true), pwOptions{})
	root := storeHolding(t, f, "root", true, access.MethodPassword, access.MethodTOTP)
	pk := storeHolding(t, f, "pk", true, access.MethodPasskey)
	locked := storeHolding(t, f, "locked", true, access.MethodPassword, access.MethodTOTP)
	lockedPW := storeHolding(t, f, "lockedpw", true, access.MethodPassword, access.MethodTOTP, access.MethodRecoveryCode)
	coded := storeHolding(t, f, "coded", true, access.MethodPasskey)
	storeHolding(t, f, "admin", false, access.MethodPasskey)
	off := storeHolding(t, f, "off", true, access.MethodPasskey)
	off.u.Enabled = false
	if err := f.mem.UpdateUser(t.Context(), off.u); err != nil {
		t.Fatalf("UpdateUser: %v", err)
	}
	for _, trusted := range []bool{false, true} {
		lockMethod(t, f, locked.u.Username, access.MethodTOTP, trusted)
		lockPassword(t, f.mem, f.svc, lockedPW.u, trusted)
	}
	lockMethod(t, f, root.u.Username, access.MethodTOTP, false)
	issueCode(t, f, coded.u, account.AdminCodeOptions{Lost: account.LostSecondFactor})
	want := []int64{pk.u.ID, locked.u.ID, lockedPW.u.ID}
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
	if want := []int64{pk.u.ID, lockedPW.u.ID}; !slices.Equal(lacking(t, f), want) {
		t.Errorf("BreakGlass with the rule off = %v, want %v, a password alone being the path", lacking(t, f), want)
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
	root := storeHolding(t, f, "root", true, access.MethodPassword, access.MethodPasskey)
	field := func(err error) string {
		if re, ok := errors.AsType[*account.RulesError](err); ok {
			return re.Field
		}
		return ""
	}
	if err := f.svc.CheckRules(t.Context(), f.mem, secondFactorRule(true)); field(err) != "RequireSecondFactor" {
		t.Errorf("turning the rule on while the owner holds no second factor usable at an IP address = %v, want a RulesError on RequireSecondFactor", err)
	}
	off := secondFactorRule(false)
	off.DisablePasswordLogin = true
	if err := f.svc.CheckRules(t.Context(), f.mem, off); field(err) != "DisablePasswordLogin" {
		t.Errorf("turning password sign-in off = %v, want a RulesError on DisablePasswordLogin", err)
	}
	sealTOTP(t, f.mem, f.sealer, root.u)
	if err := f.svc.CheckRules(t.Context(), f.mem, secondFactorRule(true)); err != nil {
		t.Errorf("turning the rule on once the owner holds TOTP = %v, want nil", err)
	}
	f.set(secondFactorRule(true))
	noTOTP := secondFactorRule(true)
	noTOTP.DisableTOTP = true
	if err := f.svc.CheckRules(t.Context(), f.mem, noTOTP); field(err) != "DisableTOTP" {
		t.Errorf("turning TOTP off under the rule = %v, want a RulesError on DisableTOTP", err)
	}
	storeHolding(t, f, "pk", true, access.MethodPasskey)
	other := secondFactorRule(true)
	other.MaxSessionsPerUser = 3
	if err := f.svc.CheckRules(t.Context(), f.mem, other); err != nil {
		t.Errorf("an unrelated save while an owner already lacks the path = %v, want nil", err)
	}
	f.set(secondFactorRule(false))
	if err := f.svc.CheckRules(t.Context(), f.mem, secondFactorRule(true)); field(err) != "RequireSecondFactor" {
		t.Errorf("turning the rule on while another owner is passkey-only = %v, want a RulesError on RequireSecondFactor", err)
	}
}

// TestBreakGlassDecidedInTheCommit checks the standard's rule 1.4 "inside
// the change that commits it": a removal admitted before its proof is
// verified is decided again in its own Update, on the path as that Update
// reads it.
func TestBreakGlassDecidedInTheCommit(t *testing.T) {
	t.Parallel()
	t.Run("password_after_totp_enrolled", func(t *testing.T) {
		t.Parallel()
		var meanwhile func()
		f := newSF(t, secondFactorRule(true), pwOptions{hooks: account.Hooks{AfterVerify: func(context.Context) { meanwhile() }}})
		h := storeHolding(t, f, "root", true, access.MethodPassword, access.MethodPasskey)
		meanwhile = func() { sealTOTP(t, f.mem, f.sealer, h.u) }
		_, err := f.svc.RemovePassword(t.Context(), localClient, f.sessionPrincipal(t, h.u, time.Now()), access.NewSecret(goodPassword))
		if !errors.Is(err, account.ErrOwnerNeedsBreakGlass) {
			t.Errorf("RemovePassword once a TOTP was enrolled during it = %v, want ErrOwnerNeedsBreakGlass", err)
		}
		if storedUser(t, f.mem, h.u.ID).PasswordHash.IsZero() {
			t.Error("the removal committed")
		}
	})
	t.Run("totp_with_an_admin_code_after_code_gone", func(t *testing.T) {
		t.Parallel()
		fs := newFaultStore()
		var counted, ran atomic.Bool
		f := newSF(t, secondFactorRule(true), pwOptions{store: fs, hooks: account.Hooks{CodeCounted: func(context.Context) { counted.Store(true) }}})
		h := storeHolding(t, f, "root", true, access.MethodPassword)
		if _, err := f.svc.IssueAdminCode(t.Context(), socket, h.u.ID, account.AdminCodeOptions{Lost: account.LostSecondFactor}); err != nil {
			t.Fatalf("IssueAdminCode = %v", err)
		}
		u := storedUser(t, f.mem, h.u.ID)
		h = heldAccount{u: u, secret: sealTOTP(t, f.mem, f.sealer, u), passkey: addPasskey(t, f.mem, u, f.rp.ID()).ID}
		storeRecoveryCode(t, f.mem, u)
		p := f.sessionPrincipal(t, u, time.Now())
		fs.onUpdate(func(context.Context, int) {
			if !counted.Swap(false) {
				return
			}
			ran.Store(true)
			if err := f.mem.DeleteRecoveryCode(t.Context(), u.ID); err != nil {
				t.Errorf("DeleteRecoveryCode: %v", err)
			}
		})
		err := removeOwnTOTP(t, f, h, p)
		if !ran.Load() {
			t.Fatalf("RemoveTOTP = %v with no Update after its proof, want its write reached", err)
		}
		if !errors.Is(err, account.ErrOwnerNeedsBreakGlass) {
			t.Errorf("RemoveTOTP once the recovery code the admin code's step needed went during it = %v, want ErrOwnerNeedsBreakGlass", err)
		}
		if _, found := totpRecord(t, f.mem, u.ID); !found {
			t.Error("the removal committed")
		}
	})
	t.Run("totp_after_code_gone", func(t *testing.T) {
		t.Parallel()
		var meanwhile func()
		f := newSF(t, secondFactorRule(true), pwOptions{hooks: account.Hooks{CodeCounted: func(context.Context) { meanwhile() }}})
		h := storeHolding(t, f, "root", true, access.MethodPassword, access.MethodTOTP, access.MethodRecoveryCode, access.MethodPasskey)
		meanwhile = func() {
			if err := f.mem.DeleteRecoveryCode(t.Context(), h.u.ID); err != nil {
				t.Errorf("DeleteRecoveryCode: %v", err)
			}
		}
		err := f.svc.RemoveTOTP(t.Context(), clientAt(1), f.sessionPrincipal(t, h.u, time.Now()), account.Removal{Proof: account.ProofCode(access.NewSecret(codeNow(h.secret)))})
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
			h := storeHolding(t, f, "root", true, tc.holds...)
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
		if text := recordText(r); r.Level == slog.LevelError && strings.Contains(text, "second-factor rule waits") && strings.Contains(text, fmt.Sprintf("user_id=%d", userID)) {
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
		root := storeHolding(t, f, "root", true, access.MethodPassword, access.MethodTOTP)
		bob := passwordUser(t, f.mem, f.hasher, "bob", goodPassword)
		weak, err := f.login(t.Context(), localClient, "bob", goodPassword)
		if err != nil {
			t.Fatalf("bob's password sign-in = %v", err)
		}
		if err := f.mem.DeleteTOTP(t.Context(), root.u.ID); err != nil {
			t.Fatalf("deleting root's TOTP record with the rule off = %v", err)
		}
		f.set(secondFactorRule(true))
		src.set(30*time.Minute, 24*time.Hour)
		if err := verify(t, f.fixture, weak.Token); err != nil {
			t.Errorf("bob's session while the rule waits for root = %v, want it kept", err)
		}
		p, set := storedPolicy(t, f.fixture)
		if want := (account.SessionPolicy{Timeouts: access.SessionTimeouts{Idle: 30 * time.Minute, Absolute: 24 * time.Hour}}); !set || p != want {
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
// or Config.Rules answers it: an owner's removal of its only second factor
// is refused and writes nothing under either, and passes once both are off.
func TestCredentialChangeReadsTheAppliedRule(t *testing.T) {
	t.Parallel()
	t.Run("recorded_on_configured_off", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, secondFactorRule(true), pwOptions{})
		root := storeHolding(t, f, "root", true, access.MethodPassword, access.MethodTOTP)
		_, token := twoFactorSession(t, f.fixture, mustUser(t, f.mem, "ann", access.RoleUser))
		p := f.sessionPrincipal(t, root.u, time.Now())
		f.set(secondFactorRule(false))
		err := removeOwnTOTP(t, f, root, p)
		if !errors.Is(err, account.ErrOwnerNeedsBreakGlass) {
			t.Fatalf("the removal under the recorded rule = %v, want ErrOwnerNeedsBreakGlass", err)
		}
		if _, found, err := f.mem.TOTPByUserID(t.Context(), root.u.ID); err != nil || !found {
			t.Fatalf("root's TOTP record after the refused removal: found %t, %v; want it kept", found, err)
		}
		if err := verify(t, f.fixture, token); err != nil {
			t.Fatalf("the verification that applies the rule off = %v", err)
		}
		if err := removeOwnTOTP(t, f, root, p); err != nil {
			t.Errorf("the removal once the rule off is recorded = %v, want it", err)
		}
	})
	// Sign-in asks what Config.Rules asks, so a rule configured on and not
	// yet recorded already needs the owner's second factor at break-glass.
	t.Run("configured_on_recorded_off", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, secondFactorRule(false), pwOptions{})
		root := storeHolding(t, f, "root", true, access.MethodPassword, access.MethodTOTP)
		p := f.sessionPrincipal(t, root.u, time.Now())
		f.set(secondFactorRule(true))
		if err := removeOwnTOTP(t, f, root, p); !errors.Is(err, account.ErrOwnerNeedsBreakGlass) {
			t.Fatalf("the removal under the configured rule = %v, want ErrOwnerNeedsBreakGlass", err)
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
	} {
		for name, g := range grants {
			t.Run(name+"_"+tc.name, func(t *testing.T) {
				t.Parallel()
				f := newSF(t, secondFactorRule(tc.recorded), pwOptions{})
				root := storeHolding(t, f, "root", true, access.MethodPassword, access.MethodTOTP)
				ann := storeHolding(t, f, "ann", g.owner, tc.holds...).u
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
				before := len(logOf(t, f.mem))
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
			})
		}
	}
}

// TestRemovalAndRuleOnConcurrent: the standard's rule 1.4, its break-glass
// paragraph. An owner's removal of its only second factor, begun under the
// rule off and written after the write that turns the rule on commits, is
// refused: the store never records the rule on while an enabled owner
// lacks the path.
func TestRemovalAndRuleOnConcurrent(t *testing.T) {
	t.Parallel()
	fs := newFaultStore()
	f := newSF(t, secondFactorRule(false), pwOptions{store: fs})
	root := storeHolding(t, f, "root", true, access.MethodPassword, access.MethodTOTP)
	_, token := twoFactorSession(t, f.fixture, mustUser(t, f.mem, "ann", access.RoleUser))
	p, rm := f.sessionPrincipal(t, root.u, time.Now()), account.Removal{Proof: account.ProofCode(access.NewSecret(codeNow(root.secret)))}
	entered, release := fs.holdUpdate()
	removal := make(chan error, 1)
	go func() { removal <- f.svc.RemoveTOTP(t.Context(), clientAt(1), p, rm) }()
	select {
	case <-entered:
	case err := <-removal:
		release()
		t.Fatalf("the removal = %v without writing", err)
	}
	f.set(secondFactorRule(true))
	if err := verify(t, f.fixture, token); err != nil {
		release()
		t.Fatalf("the verification that applies the rule = %v", err)
	}
	release()
	if err := <-removal; !errors.Is(err, account.ErrOwnerNeedsBreakGlass) {
		t.Errorf("the removal written after the rule on = %v, want ErrOwnerNeedsBreakGlass", err)
	}
	if p, _ := storedPolicy(t, f.fixture); !p.RequireSecondFactor {
		t.Fatalf("recorded policy = %+v, want the rule on", p)
	}
	if got := lacking(t, f); len(got) > 0 {
		t.Errorf("the store records the rule on while owners %v lack the path", got)
	}
}
