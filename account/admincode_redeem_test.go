package account_test

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/internal/admincode"
	"github.com/cplieger/access/ratelimit"
)

func redeemCode(t *testing.T, f *sfFixture, c account.Client, code access.Secret) account.AdminCodeResult {
	t.Helper()
	out, err := f.svc.RedeemAdminCode(t.Context(), c, code)
	if err != nil {
		t.Fatalf("RedeemAdminCode = %v, want it redeemed", err)
	}
	return out
}

// awaitSignal waits for ch, failing t after 30 seconds: a test that waits on
// a step it arranged never hangs when a change stops that step.
func awaitSignal(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(30 * time.Second):
		t.Fatalf("%s never came", what)
	}
}

// requireMiss requires err to be a redemption's miss: access.ErrTokenInvalid.
func requireMiss(t *testing.T, err error, what string) {
	t.Helper()
	if !errors.Is(err, access.ErrTokenInvalid) {
		t.Errorf("%s: RedeemAdminCode = %v, want access.ErrTokenInvalid", what, err)
	}
}

// requireBare requires err to be want itself, with no wrapper around it:
// the operation's own answer, never a refusal private to its write.
func requireBare(t *testing.T, err, want error, what string) {
	t.Helper()
	if !errors.Is(err, want) || errors.Unwrap(err) != nil {
		t.Errorf("%s = %#v, want %v itself", what, err, want)
	}
}

// strangerCode is a well-formed code no issue drew.
func strangerCode() string {
	shown, _ := admincode.New()
	return shown.Reveal()
}

// passwordless is a user holding no password, stored for f.
func passwordless(t *testing.T, f *sfFixture, name string) *access.User {
	t.Helper()
	u := passwordUser(t, f.mem, f.hasher, name, goodPassword)
	u.PasswordHash = access.Hash{}
	if err := f.mem.UpdateUser(t.Context(), u); err != nil {
		t.Fatal(err)
	}
	return u
}

// TestAdminCodeRedeemAnswers pins the redemption's answers: the password
// sign-in (no Pending) for nothing and for second_factor while the password
// stays, the set-credential step for everything and for second_factor with
// no password left; each naming the account, with a granted cookie of the
// account's current generation and one admin_code_redeemed entry whose
// Detail is the answer.
func TestAdminCodeRedeemAnswers(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name             string
		lost             account.Lost
		password, signIn bool
	}{
		{"nothing", account.LostNothing, true, true},
		{"second_factor_password_kept", account.LostSecondFactor, true, true},
		{"second_factor_no_password", account.LostSecondFactor, false, false},
		{"everything", account.LostEverything, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := issueFixture(t, account.Rules{}, nil)
			u := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
			if !tc.password {
				u = passwordless(t, f, "bob")
			}
			issued := issueCode(t, f, u, account.AdminCodeOptions{Lost: tc.lost})
			mark := len(f.events.all())
			out := redeemCode(t, f, clientAt(1), issued.Code)
			switch {
			case out.Link:
				t.Error("a sign-in code answered Link")
			case tc.signIn && (out.Username != u.Username || out.Pending != nil):
				t.Errorf("answer %q, %+v; want the password sign-in as %s", out.Username, out.Pending, u.Username)
			case !tc.signIn && (out.Pending == nil || out.Pending.Next != account.NextSetCredential || !slices.Contains(out.Pending.Methods, access.MethodPassword) || out.Username != u.Username):
				t.Errorf("answer %q, %+v; want the set-credential step offering a password", out.Username, out.Pending)
			}
			stored := storedUser(t, f.mem, u.ID)
			if id, generation, ok := f.limiter.KnownBrowser(out.DeviceCookie); !ok || id != u.ID || generation != stored.DeviceGeneration {
				t.Errorf("the granted cookie opens to (%d, %d, %t), want (%d, %d, true)", id, generation, ok, u.ID, stored.DeviceGeneration)
			}
			if got := kinds(f.events.all()[mark:]); !slices.Equal(got, []account.EventKind{account.EventAdminCodeRedeemed}) {
				t.Errorf("events %v, want only admin_code_redeemed", got)
			}
			entries, err := f.mem.ListLog(t.Context(), account.LogRange{Limit: 100})
			if err != nil {
				t.Fatal(err)
			}
			if i := slices.IndexFunc(entries, func(e account.LogEntry) bool { return e.Event.Kind == account.EventAdminCodeRedeemed }); i < 0 || entries[i].Detail != string(tc.lost) || entries[i].Event.UserID != u.ID {
				t.Errorf("no admin_code_redeemed entry of %s with Detail %q: %+v", u.Username, tc.lost, entries)
			}
		})
	}
}

// TestAdminCodeSingleUse pins the spend: a second redemption of a code is
// the same miss, and the table no longer holds it.
func TestAdminCodeSingleUse(t *testing.T) {
	t.Parallel()
	f := issueFixture(t, account.Rules{}, nil)
	u := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
	issued := issueCode(t, f, u, account.AdminCodeOptions{Lost: account.LostNothing})
	redeemCode(t, f, clientAt(1), issued.Code)
	_, err := f.svc.RedeemAdminCode(t.Context(), clientAt(2), issued.Code)
	requireMiss(t, err, "a spent code")
	if _, _, _, ok := account.LiveAdminCode(f.svc, u.ID); ok {
		t.Error("the table still holds a spent code")
	}
}

// TestAdminCodeMissReadsNothing pins the lookup: a well-formed code no
// issue drew is a miss with no store read and no Update; a value that is no
// code is a *MalformedError that charges no miss; a plain request is
// refused first.
func TestAdminCodeMissReadsNothing(t *testing.T) {
	t.Parallel()
	fs := newFaultStore()
	f := newSF(t, account.Rules{}, pwOptions{options: keyOptions(options{store: fs}, nil)})
	var reads, updates atomic.Int64
	fs.onRead(func(string) { reads.Add(1) })
	fs.onUpdate(func(context.Context, int) { updates.Add(1) })
	_, err := f.svc.RedeemAdminCode(t.Context(), clientAt(1), access.NewSecret(strangerCode()))
	requireMiss(t, err, "a stranger code")
	if reads.Load() != 0 || updates.Load() != 0 {
		t.Errorf("a miss made %d store reads and %d Updates, want none", reads.Load(), updates.Load())
	}
	for range 12 {
		_, err := f.svc.RedeemAdminCode(t.Context(), clientAt(2), access.NewSecret("ABCD-EFGH"))
		if me, ok := errors.AsType[*account.MalformedError](err); !ok || me.Field != "code" {
			t.Fatalf("a malformed value = %v, want *MalformedError on code", err)
		}
	}
	_, err = f.svc.RedeemAdminCode(t.Context(), clientAt(2), access.NewSecret(strangerCode()))
	requireMiss(t, err, "a miss after twelve malformed values")
	plain := clientAt(3)
	plain.Secure = false
	if _, err := f.svc.RedeemAdminCode(t.Context(), plain, access.NewSecret(strangerCode())); !errors.Is(err, access.ErrHTTPSRequired) {
		t.Errorf("a plain request = %v, want access.ErrHTTPSRequired", err)
	}
}

// TestAdminCodeLimitsNeverRefuseRightCode pins the route's limit: past 10
// misses in 15 minutes from one IP key a miss is the limiter's refusal, a
// right code from that key still redeems, and a miss found in the write is
// charged as a lookup miss.
func TestAdminCodeLimitsNeverRefuseRightCode(t *testing.T) {
	t.Parallel()
	f := issueFixture(t, account.Rules{}, nil)
	alice := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
	bob := passwordUser(t, f.mem, f.hasher, "bob", goodPassword)
	right := issueCode(t, f, alice, account.AdminCodeOptions{Lost: account.LostNothing})
	gone := issueCode(t, f, bob, account.AdminCodeOptions{Lost: account.LostNothing})
	bob.Enabled = false
	if err := f.mem.UpdateUser(t.Context(), bob); err != nil {
		t.Fatal(err)
	}
	c := clientAt(1)
	_, err := f.svc.RedeemAdminCode(t.Context(), c, gone.Code)
	requireMiss(t, err, "a disabled user's code")
	for i := range 9 {
		_, err := f.svc.RedeemAdminCode(t.Context(), c, access.NewSecret(strangerCode()))
		requireMiss(t, err, fmt.Sprintf("miss %d", i+1))
	}
	if _, err := f.svc.RedeemAdminCode(t.Context(), c, access.NewSecret(strangerCode())); !errors.Is(err, ratelimit.ErrRefused) {
		t.Errorf("the 11th miss = %v, want the limiter's refusal (the write's miss counted)", err)
	}
	if out := redeemCode(t, f, c, right.Code); out.Username != "alice" {
		t.Errorf("the right code past the limit answered %+v", out)
	}
}

// TestAdminCodeRedeemRechecksUser pins the deciding write's reads of the
// account: a code whose user was disabled, waits for approval, lost its row
// or had its RecoveryGeneration raised, before the redemption or while its
// write waits on its store, is a miss that keeps the code, so the code of
// an account disabled or waiting meanwhile redeems once it is active again.
// A raise of the device generation alone keeps the code redeeming.
func TestAdminCodeRedeemRechecksUser(t *testing.T) {
	t.Parallel()
	edit := func(e func(*access.User)) func(*testing.T, *sfFixture, *access.User) {
		return func(t *testing.T, f *sfFixture, u *access.User) {
			u = storedUser(t, f.mem, u.ID)
			e(u)
			if err := f.mem.UpdateUser(t.Context(), u); err != nil {
				t.Error(err)
			}
		}
	}
	changes := map[string]func(t *testing.T, f *sfFixture, u *access.User){
		"disabled":   edit(func(u *access.User) { u.Enabled = false }),
		"waiting":    edit(func(u *access.User) { u.Enabled, u.WaitingApproval = false, true }),
		"generation": edit(func(u *access.User) { u.RecoveryGeneration++ }),
		"deleted":    deleteStored,
	}
	for name, change := range changes {
		for _, during := range []bool{false, true} {
			when := "before_the_redemption_"
			if during {
				when = "while_the_write_waits_"
			}
			t.Run(when+name, func(t *testing.T) {
				t.Parallel()
				fs := newFaultStore()
				f := newSF(t, account.Rules{}, pwOptions{options: keyOptions(options{store: fs}, nil)})
				u := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
				issued := issueCode(t, f, u, account.AdminCodeOptions{Lost: account.LostNothing})
				redeem := func(ctx context.Context) error {
					_, err := f.svc.RedeemAdminCode(ctx, clientAt(1), issued.Code)
					return err
				}
				var err error
				if during {
					err = heldWrite(t, fs, redeem, func() { change(t, f, u) })
				} else {
					change(t, f, u)
					err = redeem(t.Context())
				}
				requireMiss(t, err, name)
				if _, _, _, ok := account.LiveAdminCode(f.svc, u.ID); !ok {
					t.Fatal("a code the write refused was spent")
				}
				if name == "disabled" || name == "waiting" {
					edit(func(u *access.User) { u.Enabled, u.WaitingApproval = true, false })(t, f, u)
					redeemCode(t, f, clientAt(1), issued.Code)
				}
			})
		}
	}
	t.Run("device_raised_ok", func(t *testing.T) {
		t.Parallel()
		f := issueFixture(t, account.Rules{}, nil)
		u := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
		issued := issueCode(t, f, u, account.AdminCodeOptions{Lost: account.LostNothing})
		edit(func(u *access.User) { u.DeviceGeneration++ })(t, f, u)
		redeemCode(t, f, clientAt(1), issued.Code)
	})
}

func deleteStored(t *testing.T, f *sfFixture, u *access.User) {
	t.Helper()
	if err := f.mem.DeleteUser(t.Context(), u.ID); err != nil {
		t.Fatal(err)
	}
}

// TestAdminCodeExpires pins the expiry at the lookup and in the write: a
// code at its ExpiresAt is a miss, and one that expires between its spend
// and its write is a miss too.
func TestAdminCodeExpires(t *testing.T) {
	t.Parallel()
	t.Run("at_lookup", func(t *testing.T) {
		t.Parallel()
		fs := newFaultStore()
		f := newSF(t, account.Rules{}, pwOptions{options: keyOptions(options{store: fs}, nil)})
		u := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
		issued := issueCode(t, f, u, account.AdminCodeOptions{Lost: account.LostNothing})
		at := issued.ExpiresAt
		f.at.Store(&at)
		var reads, updates atomic.Int64
		fs.onRead(func(string) { reads.Add(1) })
		fs.onUpdate(func(context.Context, int) { updates.Add(1) })
		_, err := f.svc.RedeemAdminCode(t.Context(), clientAt(1), issued.Code)
		requireMiss(t, err, "at ExpiresAt")
		if reads.Load() != 0 || updates.Load() != 0 {
			t.Errorf("an expired code made %d store reads and %d Updates, want a lookup miss", reads.Load(), updates.Load())
		}
	})
	t.Run("before_write", func(t *testing.T) { // TestAdminCodeExpiresBeforeWrite
		t.Parallel()
		fs := newFaultStore()
		f := newSF(t, account.Rules{}, pwOptions{options: keyOptions(options{store: fs}, nil)})
		u := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
		issued := issueCode(t, f, u, account.AdminCodeOptions{Lost: account.LostNothing})
		fs.onUpdate(func(context.Context, int) {
			at := issued.ExpiresAt
			f.at.Store(&at)
		})
		_, err := f.svc.RedeemAdminCode(t.Context(), clientAt(1), issued.Code)
		requireMiss(t, err, "expired between the spend and the write")
		if _, _, _, ok := account.LiveAdminCode(f.svc, u.ID); ok {
			t.Error("the expired code stays live")
		}
	})
}

// TestAdminCodeKindRecheckedAtRedeem pins the kind check: a sign-in code of
// an account the stored mode now keeps dormant is a miss, and that miss
// retires it, so restoring the mode does not revive it.
func TestAdminCodeKindRecheckedAtRedeem(t *testing.T) {
	t.Parallel()
	f := issueFixture(t, account.Rules{}, nil)
	mustOwner(t, f.mem, "root")
	u := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
	issued := issueCode(t, f, u, account.AdminCodeOptions{Lost: account.LostNothing})
	setMode(t, f.mem, account.SSOOnly)
	_, err := f.svc.RedeemAdminCode(t.Context(), clientAt(1), issued.Code)
	requireBare(t, err, access.ErrTokenInvalid, "a sign-in code of a dormant account")
	if account.HeldAdminCode(f.svc, u.ID) {
		t.Error("a code refused for its kind stays in the table")
	}
	setMode(t, f.mem, account.SSOAlongside)
	_, err = f.svc.RedeemAdminCode(t.Context(), clientAt(1), issued.Code)
	requireMiss(t, err, "the retired code once the mode is restored")
}

// TestAdminCodeModeFaultKeepsACurrentCode: a store fault at the stored
// mode's read, for a code still current, answers a backend error and keeps
// the code; the next try reads the mode, refuses the code for its kind and
// deletes it.
func TestAdminCodeModeFaultKeepsACurrentCode(t *testing.T) {
	t.Parallel()
	fs := newFaultStore()
	f := newSF(t, account.Rules{}, pwOptions{options: keyOptions(options{store: fs}, nil)})
	mustOwner(t, f.mem, "root")
	u := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
	issued := issueCode(t, f, u, account.AdminCodeOptions{Lost: account.LostNothing})
	setMode(t, f.mem, account.SSOOnly)
	fs.refuseCall("SSOMode", errFault)
	_, err := f.svc.RedeemAdminCode(t.Context(), clientAt(1), issued.Code)
	if !errors.Is(err, access.ErrAuthBackend) {
		t.Fatalf("RedeemAdminCode with the mode read faulted = %v, want access.ErrAuthBackend", err)
	}
	if !account.HeldAdminCode(f.svc, u.ID) {
		t.Fatal("a backend error deleted the code")
	}
	_, err = f.svc.RedeemAdminCode(t.Context(), clientAt(1), issued.Code)
	requireBare(t, err, access.ErrTokenInvalid, "the next try, which its kind refuses")
	if account.HeldAdminCode(f.svc, u.ID) {
		t.Error("the kind's refusal kept the code")
	}
}

// TestAdminCodeStandingDecidesBeforeTheKind: a try that the account's
// standing refuses (disabled or waiting for approval, its
// RecoveryGeneration raised, or the code expired as the write starts) is a
// miss that keeps the code, though the mode also changed the code's kind;
// with the stored mode's read faulted, that read never runs. A disabled
// account's code redeems once the mode is restored and the account enabled.
func TestAdminCodeStandingDecidesBeforeTheKind(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		before func(*access.User) // the stored account before the issue
		after  func(*access.User) // the stored account after it
		name   string
		expire bool // the code expires as the redemption's write starts
	}{
		{name: "disabled", before: func(u *access.User) { u.Enabled = false }},
		{name: "waiting", before: func(u *access.User) { u.Enabled, u.WaitingApproval = false, true }},
		{name: "recovery_generation", after: func(u *access.User) { u.RecoveryGeneration++ }},
		{name: "expired", expire: true},
	} {
		for _, read := range []string{"mode_read", "mode_faulted"} {
			t.Run(tc.name+"_"+read, func(t *testing.T) {
				t.Parallel()
				fs := newFaultStore()
				f := newSF(t, account.Rules{}, pwOptions{options: keyOptions(options{store: fs}, nil)})
				mustOwner(t, f.mem, "root")
				u := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
				editStored(t, f, u.ID, tc.before)
				issued := issueCode(t, f, u, account.AdminCodeOptions{Lost: account.LostNothing})
				editStored(t, f, u.ID, tc.after)
				setMode(t, f.mem, account.SSOOnly)
				if tc.expire {
					fs.onUpdate(func(context.Context, int) {
						at := issued.ExpiresAt
						f.at.Store(&at)
					})
				}
				faulted := read == "mode_faulted"
				if faulted {
					fs.refuseCall("SSOMode", errFault)
				}
				_, err := f.svc.RedeemAdminCode(t.Context(), clientAt(1), issued.Code)
				requireMiss(t, err, "a code its standing refuses under another kind")
				if faulted && fs.refuseNamed.Swap(nil) == nil {
					t.Error("the redemption read the stored mode before the standing refused the code")
				}
				if !account.HeldAdminCode(f.svc, u.ID) {
					t.Fatal("a try the standing refused deleted the code")
				}
				if tc.name != "disabled" {
					return
				}
				setMode(t, f.mem, account.SSOAlongside)
				editStored(t, f, u.ID, func(u *access.User) { u.Enabled = true })
				if out := redeemCode(t, f, clientAt(2), issued.Code); out.Username != "alice" || out.Pending != nil {
					t.Errorf("the redemption once enabled = %+v, want alice's password sign-in", out)
				}
			})
		}
	}
}

// editStored applies edit, when set, to the account userID as f stores it.
func editStored(t *testing.T, f *sfFixture, userID int64, edit func(*access.User)) {
	t.Helper()
	if edit == nil {
		return
	}
	u := storedUser(t, f.mem, userID)
	edit(u)
	if err := f.mem.UpdateUser(t.Context(), u); err != nil {
		t.Fatal(err)
	}
}

// TestSignInAnswerRefusedWhenPasswordUnusable pins "the answer still
// possible" for the password sign-in: a nothing code, and a second_factor
// code whose password stays, is a miss once the rules refuse that account
// a password sign-in, by DisablePasswordLogin or by MethodUsable.
func TestSignInAnswerRefusedWhenPasswordUnusable(t *testing.T) {
	t.Parallel()
	refusePassword := func(_ context.Context, _ account.Tx, _ *access.User, m access.Method) bool {
		return m != access.MethodPassword
	}
	for _, lost := range []account.Lost{account.LostNothing, account.LostSecondFactor} {
		for name, after := range map[string]account.Rules{
			"disable_password_login": {DisablePasswordLogin: true},
			"method_usable":          {MethodUsable: refusePassword},
		} {
			t.Run(string(lost)+"_"+name, func(t *testing.T) {
				t.Parallel()
				f := issueFixture(t, account.Rules{}, nil)
				u := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
				issued := issueCode(t, f, u, account.AdminCodeOptions{Lost: lost})
				after.Scopes = keyRules().Scopes
				f.set(after)
				_, err := f.svc.RedeemAdminCode(t.Context(), clientAt(1), issued.Code)
				requireMiss(t, err, "a password answer the rules refuse")
			})
		}
	}
	t.Run("everything_no_method", func(t *testing.T) {
		t.Parallel()
		f := issueFixture(t, account.Rules{}, nil)
		u := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
		issued := issueCode(t, f, u, account.AdminCodeOptions{Lost: account.LostEverything})
		f.set(account.Rules{Scopes: keyRules().Scopes, MethodUsable: func(context.Context, account.Tx, *access.User, access.Method) bool { return false }})
		_, err := f.svc.RedeemAdminCode(t.Context(), clientAt(1), issued.Code)
		requireMiss(t, err, "a set-credential step with no method")
	})
}

// TestEverythingCodeFullPendingTableSpendsNothing pins the place a code that
// may open the set-credential step holds before its spend: with the pending
// sign-ins full, everything and second_factor (with and without the
// password) answer the table's refusal and stay live; nothing needs no place.
func TestEverythingCodeFullPendingTableSpendsNothing(t *testing.T) {
	t.Parallel()
	t0 := time.Now().Truncate(time.Second)
	for _, tc := range []struct {
		name     string
		lost     account.Lost
		password bool
		refused  bool
	}{
		{"everything", account.LostEverything, true, true},
		{"second_factor_password", account.LostSecondFactor, true, true},
		{"second_factor_no_password", account.LostSecondFactor, false, true},
		{"nothing", account.LostNothing, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := issueFixture(t, account.Rules{}, nil)
			f.at.Store(&t0)
			u := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
			if !tc.password {
				u = passwordless(t, f, "bob")
			}
			issued := issueCode(t, f, u, account.AdminCodeOptions{Lost: tc.lost})
			cache := account.PendingOf(f.svc)
			cache.SetMax(account.PurposeSignIn, 1)
			mustPut(t, cache, account.PurposeSignIn, access.User{ID: 999, Username: "other"}, t0)
			_, err := f.svc.RedeemAdminCode(t.Context(), clientAt(1), issued.Code)
			if !tc.refused {
				if err != nil {
					t.Fatalf("a nothing code with the table full = %v, want it redeemed", err)
				}
				return
			}
			requireFull(t, err, t0, t0, 10*time.Minute)
			if _, _, _, ok := account.LiveAdminCode(f.svc, u.ID); !ok {
				t.Fatal("the refused redemption spent the code")
			}
			cache.DropUser(999)
			redeemCode(t, f, clientAt(1), issued.Code)
		})
	}
}

// TestAdminCodeConcurrentOneWinner pins "of one code at most one grant":
// racing redemptions find one winner; a redemption that found the code
// while the winner's write ran waits for alice's lock and answers a
// charged miss. A store failure in the write sends no event: one that
// never staged (a rolled-back write, a panicking callback) keeps the code,
// which then redeems; one after the write staged, an error or a panic,
// published or not, spends it (storage rule 10).
func TestAdminCodeConcurrentOneWinner(t *testing.T) {
	t.Parallel()
	t.Run("racing_redemptions", func(t *testing.T) {
		t.Parallel()
		f := issueFixture(t, account.Rules{}, nil)
		u := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
		issued := issueCode(t, f, u, account.AdminCodeOptions{Lost: account.LostEverything})
		var won, missed atomic.Int64
		var wg sync.WaitGroup
		for i := range 16 {
			wg.Go(func() {
				_, err := f.svc.RedeemAdminCode(t.Context(), clientAt(10+i), issued.Code)
				switch {
				case err == nil:
					won.Add(1)
				case errors.Is(err, access.ErrTokenInvalid):
					missed.Add(1)
				default:
					t.Errorf("a racing redemption = %v", err)
				}
			})
		}
		wg.Wait()
		if won.Load() != 1 || missed.Load() != 15 {
			t.Errorf("%d won, %d missed; want one winner", won.Load(), missed.Load())
		}
	})
	t.Run("loser_waits_for_the_winner", func(t *testing.T) {
		t.Parallel()
		fs := newFaultStore()
		var waits atomic.Int64
		waiting := make(chan struct{})
		o := keyOptions(options{store: fs}, nil)
		o.hooks = account.Hooks{CodeLockWait: func(context.Context, int64) {
			if waits.Add(1) == 3 { // the issue's, the winner's, then the loser's, after its lookup
				close(waiting)
			}
		}}
		f := newSF(t, account.Rules{}, pwOptions{options: o})
		u := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
		issued := issueCode(t, f, u, account.AdminCodeOptions{Lost: account.LostEverything})
		entered, release := fs.holdUpdate()
		t.Cleanup(release)
		won := make(chan error, 1)
		go func() {
			_, err := f.svc.RedeemAdminCode(t.Context(), clientAt(1), issued.Code)
			won <- err
		}()
		awaitSignal(t, entered, "the winner's write")
		c := clientAt(2)
		lost := make(chan error, 1)
		go func() {
			_, err := f.svc.RedeemAdminCode(t.Context(), c, issued.Code)
			lost <- err
		}()
		awaitSignal(t, waiting, "the loser's wait for alice's lock")
		release()
		if err := <-won; err != nil {
			t.Fatalf("the winner = %v, want it to redeem", err)
		}
		requireMiss(t, <-lost, "the loser of a double submit")
		for i := range 9 {
			_, err := f.svc.RedeemAdminCode(t.Context(), c, access.NewSecret(strangerCode()))
			requireMiss(t, err, fmt.Sprintf("miss %d", i+2))
		}
		if _, err := f.svc.RedeemAdminCode(t.Context(), c, access.NewSecret(strangerCode())); !errors.Is(err, ratelimit.ErrRefused) {
			t.Errorf("the 11th miss = %v, want the refusal (the loser's miss charged)", err)
		}
	})
	for _, tc := range []struct {
		arm    func(fs *faultStore)
		name   string
		kept   bool
		panics bool
	}{
		{name: "rolled_back", arm: func(fs *faultStore) { fs.failCall("AppendLog") }, kept: true},
		{name: "callback_panicked", arm: func(fs *faultStore) { fs.panicWrite(1) }, kept: true, panics: true},
		{name: "published_then_erred", arm: func(fs *faultStore) { fs.failAfterApplyOf("AppendLog") }},
		{name: "staged_then_panicked", arm: func(fs *faultStore) { fs.panicOnceStaged() }, panics: true},
		{name: "published_then_panicked", arm: func(fs *faultStore) { fs.panicAfterApply() }, panics: true},
	} {
		t.Run("store_failure_"+tc.name, func(t *testing.T) {
			t.Parallel()
			fs := newFaultStore()
			f := newSF(t, account.Rules{}, pwOptions{options: keyOptions(options{store: fs}, nil)})
			u := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
			issued := issueCode(t, f, u, account.AdminCodeOptions{Lost: account.LostNothing})
			mark := len(f.events.all())
			tc.arm(fs)
			redeem := func() error {
				_, err := f.svc.RedeemAdminCode(t.Context(), clientAt(1), issued.Code)
				return err
			}
			if tc.panics {
				mustPanicInjected(t, func() { _ = redeem() })
			} else if err := redeem(); !errors.Is(err, access.ErrAuthBackend) {
				t.Errorf("a failed write = %v, want access.ErrAuthBackend", err)
			}
			if n := len(f.events.all()) - mark; n != 0 {
				t.Errorf("a failed write sent %d events", n)
			}
			if _, _, _, ok := account.LiveAdminCode(f.svc, u.ID); ok != tc.kept {
				t.Fatalf("after the failed write the code is live %t, want %t", ok, tc.kept)
			}
			if tc.kept {
				redeemCode(t, f, clientAt(1), issued.Code)
			}
		})
	}
}

// TestAdminCodeRedeemPanicGivesThePlaceBack pins a redemption whose write
// panics, which leaves no write visible (storage rule 5): the code stays
// live, and its next redemption, which needs the same pending place, opens
// the set-credential step.
func TestAdminCodeRedeemPanicGivesThePlaceBack(t *testing.T) {
	t.Parallel()
	fs := newFaultStore()
	f := newSF(t, account.Rules{}, pwOptions{options: keyOptions(options{store: fs}, nil)})
	u := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
	issued := issueCode(t, f, u, account.AdminCodeOptions{Lost: account.LostEverything})
	fs.panicWrite(1)
	mustPanicInjected(t, func() { _, _ = f.svc.RedeemAdminCode(t.Context(), clientAt(1), issued.Code) })
	if got := redeemCode(t, f, clientAt(1), issued.Code); got.Pending == nil || got.Pending.Next != account.NextSetCredential {
		t.Errorf("the next redemption = %+v, want the set-credential step", got.Pending)
	}
}

// TestAdminCodeStepEndsWithAWaitingIssue pins the step's place filled under
// alice's lock: an issue that waited for the redemption ends the
// set-credential step it opened, while the redemption's events are still
// being delivered.
func TestAdminCodeStepEndsWithAWaitingIssue(t *testing.T) {
	t.Parallel()
	fs := newFaultStore()
	reissued := make(chan struct{})
	var waits atomic.Int64
	waiting := make(chan struct{})
	o := keyOptions(options{store: fs, edit: func(c *account.Config) {
		record := c.OnEvent
		c.OnEvent = func(ev account.Event) {
			record(ev)
			if ev.Kind == account.EventAdminCodeRedeemed {
				select {
				case <-reissued:
				case <-time.After(30 * time.Second):
				}
			}
		}
	}}, nil)
	o.hooks = account.Hooks{CodeLockWait: func(context.Context, int64) {
		if waits.Add(1) == 3 { // the code's issue, the redemption, then the reissue
			close(waiting)
		}
	}}
	f := newSF(t, account.Rules{}, pwOptions{options: o})
	u := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
	issued := issueCode(t, f, u, account.AdminCodeOptions{Lost: account.LostEverything})
	entered, release := fs.holdUpdate()
	t.Cleanup(release)
	redeemed := make(chan account.AdminCodeResult, 1)
	go func() {
		out, err := f.svc.RedeemAdminCode(t.Context(), clientAt(1), issued.Code)
		if err != nil {
			t.Errorf("the redemption = %v", err)
		}
		redeemed <- out
	}()
	awaitSignal(t, entered, "the redemption's write")
	go func() {
		defer close(reissued)
		if _, err := f.svc.IssueAdminCode(t.Context(), socket, u.ID, account.AdminCodeOptions{Lost: account.LostSecondFactor}); err != nil {
			t.Errorf("the reissue = %v", err)
		}
	}()
	awaitSignal(t, waiting, "the reissue's wait for alice's lock")
	release()
	out := <-redeemed
	if out.Pending == nil {
		t.Fatal("the redemption opened no set-credential step")
	}
	if account.PendingOf(f.svc).Peek(out.Pending.Ticket.Reveal(), account.PurposeSignIn, f.now()) {
		t.Error("the set-credential step outlived the reissue that waited for its redemption")
	}
}

// TestAdminCodeReissueSerialisedWithRedemption pins the per-user lock: an
// issue started while a redemption's write runs waits for it, then applies,
// and its new code stays; an issue first makes the older code a miss.
func TestAdminCodeReissueSerialisedWithRedemption(t *testing.T) {
	t.Parallel()
	t.Run("redemption_first", func(t *testing.T) {
		t.Parallel()
		fs := newFaultStore()
		f := newSF(t, account.Rules{}, pwOptions{options: keyOptions(options{store: fs}, nil)})
		u := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
		older := issueCode(t, f, u, account.AdminCodeOptions{Lost: account.LostNothing})
		entered, release := fs.holdUpdate()
		redeemed := make(chan error, 1)
		go func() {
			_, err := f.svc.RedeemAdminCode(t.Context(), clientAt(1), older.Code)
			redeemed <- err
		}()
		select {
		case <-entered:
		case err := <-redeemed:
			t.Fatalf("the redemption answered %v before its write", err)
		case <-time.After(30 * time.Second):
			t.Fatal("the redemption never reached its write")
		}
		issued := make(chan account.IssuedAdminCode, 1)
		go func() {
			out, err := f.svc.IssueAdminCode(t.Context(), socket, u.ID, account.AdminCodeOptions{Lost: account.LostSecondFactor})
			if err != nil {
				t.Errorf("the waiting issue = %v", err)
			}
			issued <- out
		}()
		select {
		case <-issued:
			t.Fatal("the issue ran while the redemption's write held the user's lock")
		case <-time.After(50 * time.Millisecond):
		}
		release()
		if err := <-redeemed; err != nil {
			t.Fatalf("the redemption = %v, want it committed", err)
		}
		newer := <-issued
		digest, lost, _, ok := account.LiveAdminCode(f.svc, u.ID)
		if want, _ := admincode.Parse(newer.Code.Reveal()); !ok || digest != want || lost != account.LostSecondFactor {
			t.Error("the issue that waited did not leave its new code live")
		}
	})
	t.Run("issue_racing_the_lookup", func(t *testing.T) {
		t.Parallel()
		fs := newFaultStore()
		var waits atomic.Int64
		waiting := make(chan struct{})
		o := keyOptions(options{store: fs}, nil)
		o.hooks = account.Hooks{CodeLockWait: func(context.Context, int64) {
			if waits.Add(1) == 3 { // the older issue's, the reissue's, then the redemption's, after its lookup
				close(waiting)
			}
		}}
		f := newSF(t, account.Rules{}, pwOptions{options: o})
		u := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
		older := issueCode(t, f, u, account.AdminCodeOptions{Lost: account.LostNothing})
		entered, release := fs.holdUpdate()
		issued := make(chan account.IssuedAdminCode, 1)
		go func() {
			out, err := f.svc.IssueAdminCode(t.Context(), socket, u.ID, account.AdminCodeOptions{Lost: account.LostNothing})
			if err != nil {
				t.Errorf("the reissue = %v", err)
			}
			issued <- out
		}()
		awaitSignal(t, entered, "the reissue's write") // the reissue holds alice's lock, its older code still found
		c := clientAt(1)
		redeemed := make(chan error, 1)
		go func() {
			_, err := f.svc.RedeemAdminCode(t.Context(), c, older.Code)
			redeemed <- err
		}()
		awaitSignal(t, waiting, "the redemption's wait for alice's lock")
		release()
		newer := <-issued
		requireMiss(t, <-redeemed, "a code its reissue replaced while the redemption waited")
		for i := range 9 {
			_, err := f.svc.RedeemAdminCode(t.Context(), c, access.NewSecret(strangerCode()))
			requireMiss(t, err, fmt.Sprintf("miss %d", i+2))
		}
		if _, err := f.svc.RedeemAdminCode(t.Context(), c, access.NewSecret(strangerCode())); !errors.Is(err, ratelimit.ErrRefused) {
			t.Errorf("the 11th miss = %v, want the refusal (the lost spend charged)", err)
		}
		redeemCode(t, f, clientAt(2), newer.Code)
	})
	t.Run("issue_first", func(t *testing.T) {
		t.Parallel()
		f := issueFixture(t, account.Rules{}, nil)
		u := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
		older := issueCode(t, f, u, account.AdminCodeOptions{Lost: account.LostNothing})
		newer := issueCode(t, f, u, account.AdminCodeOptions{Lost: account.LostNothing})
		_, err := f.svc.RedeemAdminCode(t.Context(), clientAt(1), older.Code)
		requireMiss(t, err, "an older code after a reissue")
		redeemCode(t, f, clientAt(1), newer.Code)
	})
}

// TestAdminCodeLivenessReadersAgree pins the three readers of a live code:
// break-glass and the admin list count a code only while its redemption
// would take it, so a change that raises the RecoveryGeneration ends it for
// all three; the list judges a set-credential offer at the relying party's
// own pages, where a passkey can be set, and break-glass at its address,
// where none can; and a promotion or a re-enable is judged on the row its
// own write leaves, after a disable that ended the older code.
func TestAdminCodeLivenessReadersAgree(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		rules   account.Rules
		name    string
		methods []access.Method
		owner   bool
	}{
		{account.Rules{DisablePasswordLogin: true}, "passkey_only_offer", []access.Method{access.MethodPasskey}, false},
		{account.Rules{RequireSecondFactor: true, DisableTOTP: true}, "password_enrols_a_passkey", []access.Method{access.MethodPassword, access.MethodPasskey}, false},
		{account.Rules{RequireSecondFactor: true, DisableTOTP: true}, "owner_password_enrols_a_passkey", []access.Method{access.MethodPassword}, true},
	} {
		t.Run("offer_at_the_relying_party_"+tc.name, func(t *testing.T) {
			t.Parallel()
			f := issueFixture(t, account.Rules{}, nil)
			root := passwordUser(t, f.mem, f.hasher, "root", goodPassword)
			root.Role, root.Owner = access.RoleAdmin, true
			if err := f.mem.UpdateUser(t.Context(), root); err != nil {
				t.Fatal(err)
			}
			u := passwordless(t, f, "frank")
			if tc.owner {
				u.Role, u.Owner = access.RoleAdmin, true
				if err := f.mem.UpdateUser(t.Context(), u); err != nil {
					t.Fatal(err)
				}
			}
			issued := issueCode(t, f, u, account.AdminCodeOptions{Lost: account.LostEverything})
			tc.rules.Scopes = keyRules().Scopes
			f.set(tc.rules)
			if listedOf(t, f, f.svc, root, u).AdminCode == nil {
				t.Error("the list shows no code for a step whose offer needs a passkey")
			}
			if tc.owner {
				ids, err := f.svc.BreakGlass(t.Context(), f.mem)
				if err != nil {
					t.Fatal(err)
				}
				if !slices.Contains(ids, u.ID) {
					t.Error("break-glass counts a code whose step needs a passkey at its address")
				}
			}
			out := redeemCode(t, f, clientAt(1), issued.Code)
			if out.Pending == nil || !slices.Equal(out.Pending.Methods, tc.methods) {
				t.Errorf("the redemption = %+v, want the set-credential step with %v", out.Pending, tc.methods)
			}
		})
	}
	t.Run("offer_at_the_page", func(t *testing.T) {
		t.Parallel()
		f := issueFixture(t, account.Rules{}, nil)
		u := passwordless(t, f, "grace")
		issued := issueCode(t, f, u, account.AdminCodeOptions{Lost: account.LostEverything})
		f.set(account.Rules{Scopes: keyRules().Scopes, DisablePasswordLogin: true})
		c := clientAt(1)
		c.Origin = rejectedOrigin(t)
		_, err := f.svc.RedeemAdminCode(t.Context(), c, issued.Code)
		requireMiss(t, err, "a passkey-only step at a page the relying party refuses")
	})
	t.Run("rename_ends_the_code", func(t *testing.T) {
		t.Parallel()
		f := issueFixture(t, account.Rules{HTTPSOrigin: testHTTPSOrigin}, nil)
		root := passwordUser(t, f.mem, f.hasher, "root", goodPassword)
		root.Role, root.Owner = access.RoleAdmin, true
		if err := f.mem.UpdateUser(t.Context(), root); err != nil {
			t.Fatal(err)
		}
		owner := passwordless(t, f, "carol")
		owner.Role, owner.Owner = access.RoleAdmin, true
		if err := f.mem.UpdateUser(t.Context(), owner); err != nil {
			t.Fatal(err)
		}
		issued := issueCode(t, f, owner, account.AdminCodeOptions{Lost: account.LostEverything})
		if listedOf(t, f, f.svc, root, owner).AdminCode == nil {
			t.Fatal("the list shows no code before the rename")
		}
		rename := "carol2"
		if _, err := f.svc.UpdateUser(t.Context(), f.sessionPrincipal(t, root, time.Now()), owner.ID, account.UserChange{Username: &rename}); err != nil {
			t.Fatalf("UpdateUser: %v", err)
		}
		if listedOf(t, f, f.svc, root, owner).AdminCode != nil {
			t.Error("the list shows the code the rename ended")
		}
		ids, err := f.svc.BreakGlass(t.Context(), f.mem)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Contains(ids, owner.ID) {
			t.Error("break-glass counts the code the rename ended")
		}
		_, err = f.svc.RedeemAdminCode(t.Context(), clientAt(1), issued.Code)
		requireMiss(t, err, "the code the rename ended")
	})
	t.Run("promotion_judged_as_written", func(t *testing.T) {
		t.Parallel()
		f := issueFixture(t, account.Rules{}, nil)
		mustOwner(t, f.mem, "root")
		admin := passwordless(t, f, "dave")
		admin.Role = access.RoleAdmin
		if err := f.mem.UpdateUser(t.Context(), admin); err != nil {
			t.Fatal(err)
		}
		issueCode(t, f, admin, account.AdminCodeOptions{Lost: account.LostEverything})
		_, err := f.svc.SetOwner(t.Context(), socket, admin.ID, true)
		if pe, ok := errors.AsType[*account.PolicyError](err); !ok || pe.Reason != account.ReasonOwnerNeedsBreakGlass {
			t.Errorf("a promotion whose only path is the code it ends = %v, want ReasonOwnerNeedsBreakGlass", err)
		}
	})
	t.Run("re_enable_judged_as_written", func(t *testing.T) {
		t.Parallel()
		f := issueFixture(t, account.Rules{}, nil)
		root := passwordUser(t, f.mem, f.hasher, "root", goodPassword)
		root.Role, root.Owner = access.RoleAdmin, true
		if err := f.mem.UpdateUser(t.Context(), root); err != nil {
			t.Fatal(err)
		}
		owner := passwordless(t, f, "erin")
		owner.Role, owner.Owner = access.RoleAdmin, true
		if err := f.mem.UpdateUser(t.Context(), owner); err != nil {
			t.Fatal(err)
		}
		issueCode(t, f, owner, account.AdminCodeOptions{Lost: account.LostEverything})
		admin := f.sessionPrincipal(t, root, time.Now())
		off, on := false, true
		if _, err := f.svc.UpdateUser(t.Context(), admin, owner.ID, account.UserChange{Enabled: &off}); err != nil {
			t.Fatalf("the disable = %v", err)
		}
		_, err := f.svc.UpdateUser(t.Context(), admin, owner.ID, account.UserChange{Enabled: &on})
		if pe, ok := errors.AsType[*account.PolicyError](err); !ok || pe.Reason != account.ReasonOwnerNeedsBreakGlass {
			t.Errorf("a re-enable whose only path is a code the disable ended = %v, want ReasonOwnerNeedsBreakGlass", err)
		}
	})
}

// TestInactiveOwnerCodeRedeemsAfterActivation covers every single sign-on
// mode: an owner disabled by another owner, then
// cleared by everything or relinked, is issued an owner's sign-in code,
// judged on the account as enabled, with the inactive warning; the admin
// list shows it, judged so too; a try before the enable misses and keeps
// the code; the enable counts the code as the owner's break-glass path;
// and the code then opens the set-credential step.
func TestInactiveOwnerCodeRedeemsAfterActivation(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name           string
		mode           account.SSOMode
		linked, relink bool // relink: AdminRelinkOIDC issues the code
	}{
		{name: "alongside", mode: account.SSOAlongside},
		{name: "alongside_relink", mode: account.SSOAlongside, linked: true, relink: true},
		{name: "for_linked", mode: account.SSOForLinked, linked: true},
		{name: "for_linked_relink", mode: account.SSOForLinked, linked: true, relink: true},
		{name: "only", mode: account.SSOOnly},
		{name: "only_relink", mode: account.SSOOnly, linked: true, relink: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := issueFixture(t, account.Rules{}, nil)
			root := passwordUser(t, f.mem, f.hasher, "root", goodPassword)
			erin := passwordUser(t, f.mem, f.hasher, "erin", goodPassword)
			for _, u := range []*access.User{root, erin} {
				u.Role, u.Owner = access.RoleAdmin, true
				if err := f.mem.UpdateUser(t.Context(), u); err != nil {
					t.Fatal(err)
				}
			}
			if tc.linked {
				linkIdentity(t, f.mem, storedUser(t, f.mem, erin.ID), access.OIDCIdentity{Issuer: oidcIssuer, Subject: "erin"})
			}
			setMode(t, f.mem, tc.mode)
			admin := f.sessionPrincipal(t, root, time.Now())
			off, on := false, true
			if _, err := f.svc.UpdateUser(t.Context(), admin, erin.ID, account.UserChange{Enabled: &off}); err != nil {
				t.Fatalf("the disable = %v", err)
			}
			issue := f.svc.IssueAdminCode
			if tc.relink {
				issue = f.svc.AdminRelinkOIDC
			}
			issued, err := issue(t.Context(), socket, erin.ID, account.AdminCodeOptions{Lost: account.LostEverything})
			if err != nil || issued.Link {
				t.Fatalf("the disabled owner's issue = link %t, %v; want an owner's sign-in code", issued.Link, err)
			}
			if len(issued.Warnings) == 0 || issued.Warnings[0] != inactiveWarning {
				t.Errorf("Warnings %q, want the inactive account's first", issued.Warnings)
			}
			want := account.AdminCodeState{Lost: account.LostEverything, ExpiresAt: issued.ExpiresAt}
			if row := listedOf(t, f, f.svc, root, erin); row.AdminCode == nil || *row.AdminCode != want {
				t.Errorf("the list before the enable shows %+v, want %+v", row.AdminCode, want)
			}
			_, err = f.svc.RedeemAdminCode(t.Context(), clientAt(1), issued.Code)
			requireMiss(t, err, "the code before the enable")
			if _, _, _, ok := account.LiveAdminCode(f.svc, erin.ID); !ok {
				t.Fatal("a try before the enable spent the code")
			}
			if _, err := f.svc.UpdateUser(t.Context(), admin, erin.ID, account.UserChange{Enabled: &on}); err != nil {
				t.Fatalf("the enable = %v, want the code counted as erin's break-glass path", err)
			}
			out := redeemCode(t, f, clientAt(1), issued.Code)
			if out.Pending == nil || !slices.Equal(out.Pending.Methods, []access.Method{access.MethodPassword}) {
				t.Errorf("the redemption = %+v, want the set-credential step with the password alone", out.Pending)
			}
		})
	}
}

// TestInactiveOwnerCodeNeedsTheEnablesPath pins an inactive owner's code
// on the enable it waits for, which counts it as break-glass does. Under
// RequireSecondFactor, TOTP off and passkeys at Rules.HTTPSOrigin, a
// disabled password-only owner is refused every answer, since no sign-in
// at the break-glass address can enrol, while a disabled non-owner is
// issued nothing; with TOTP on, second_factor is issued, counted by the
// enable and redeemed; and an everything code issued before the rule lists
// as none once the enable refuses.
func TestInactiveOwnerCodeNeedsTheEnablesPath(t *testing.T) {
	t.Parallel()
	page := "https://" + rpID // the relying party's origin, where a passkey can be enrolled
	strict := account.Rules{RequireSecondFactor: true, DisableTOTP: true, HTTPSOrigin: page}
	setup := func(t *testing.T, r account.Rules) (f *sfFixture, root, erin *access.User) {
		t.Helper()
		f = issueFixture(t, r, nil)
		root = passwordUser(t, f.mem, f.hasher, "root", goodPassword)
		erin = passwordUser(t, f.mem, f.hasher, "erin", goodPassword)
		for _, u := range []*access.User{root, erin} {
			u.Role, u.Owner = access.RoleAdmin, true
			if err := f.mem.UpdateUser(t.Context(), u); err != nil {
				t.Fatal(err)
			}
		}
		erin.Enabled = false
		if err := f.mem.UpdateUser(t.Context(), erin); err != nil {
			t.Fatal(err)
		}
		return f, root, erin
	}
	for _, lost := range []account.Lost{account.LostNothing, account.LostSecondFactor, account.LostEverything} {
		t.Run("refused_"+string(lost), func(t *testing.T) {
			t.Parallel()
			f, _, erin := setup(t, strict)
			before := storedUser(t, f.mem, erin.ID)
			_, err := f.svc.IssueAdminCode(t.Context(), socket, erin.ID, account.AdminCodeOptions{Lost: lost})
			if !errors.Is(err, account.ErrAdminCodeUnredeemable) {
				t.Fatalf("the issue = %v, want ErrAdminCodeUnredeemable", err)
			}
			want := "the enable this owner waits for needs the break-glass path, which neither its credentials nor this code give; change the rules first (nothing was cleared)"
			if !strings.HasSuffix(err.Error(), want) {
				t.Errorf("the refusal reads %q, want it to end %q", err, want)
			}
			if after := storedUser(t, f.mem, erin.ID); !reflect.DeepEqual(after, before) {
				t.Errorf("a refused issue left %+v, want %+v", after, before)
			}
			if _, _, _, ok := account.LiveAdminCode(f.svc, erin.ID); ok {
				t.Error("a refused issue left a code")
			}
		})
	}
	t.Run("issued_second_factor", func(t *testing.T) {
		t.Parallel()
		f, root, erin := setup(t, account.Rules{RequireSecondFactor: true, HTTPSOrigin: page})
		issued := issueCode(t, f, erin, account.AdminCodeOptions{Lost: account.LostSecondFactor})
		if row := listedOf(t, f, f.svc, root, erin); row.AdminCode == nil {
			t.Error("the list shows no code for the code the enable counts")
		}
		on := true
		if _, err := f.svc.UpdateUser(t.Context(), f.sessionPrincipal(t, root, time.Now()), erin.ID, account.UserChange{Enabled: &on}); err != nil {
			t.Fatalf("the enable = %v, want the code counted as erin's break-glass path", err)
		}
		if out := redeemCode(t, f, clientAt(1), issued.Code); out.Pending != nil {
			t.Errorf("the redemption = %+v, want the password sign-in", out.Pending)
		}
	})
	t.Run("non_owner_issued_nothing", func(t *testing.T) {
		t.Parallel()
		f, _, erin := setup(t, strict)
		erin.Role, erin.Owner = access.RoleUser, false
		if err := f.mem.UpdateUser(t.Context(), erin); err != nil {
			t.Fatal(err)
		}
		issueCode(t, f, erin, account.AdminCodeOptions{Lost: account.LostNothing})
	})
	t.Run("listed_none_once_the_enable_refuses", func(t *testing.T) {
		t.Parallel()
		f, root, erin := setup(t, account.Rules{HTTPSOrigin: page})
		issueCode(t, f, erin, account.AdminCodeOptions{Lost: account.LostEverything})
		if row := listedOf(t, f, f.svc, root, erin); row.AdminCode == nil {
			t.Fatal("the list shows no code before the rule")
		}
		r := strict
		r.Scopes = keyRules().Scopes
		f.set(r)
		if row := listedOf(t, f, f.svc, root, erin); row.AdminCode != nil {
			t.Errorf("the list shows %+v, a code whose enable refuses", row.AdminCode)
		}
		on := true
		_, err := f.svc.UpdateUser(t.Context(), f.sessionPrincipal(t, root, time.Now()), erin.ID, account.UserChange{Enabled: &on})
		if pe, ok := errors.AsType[*account.PolicyError](err); !ok || pe.Reason != account.ReasonOwnerNeedsBreakGlass {
			t.Errorf("the enable = %v, want ReasonOwnerNeedsBreakGlass", err)
		}
	})
}

// TestSignInCodeJudgesTheTrustedLock: a nothing or second_factor code is
// judged on the password's lock in the trusted context (signInMissIn).
// Locked there, the issue is refused naming everything, a code issued before
// the lock is not listed and misses, and an owner's code stops counting as
// its break-glass path; locked for untrusted browsers only, the code redeems
// and its sign-in completes.
func TestSignInCodeJudgesTheTrustedLock(t *testing.T) {
	t.Parallel()
	for _, lost := range []account.Lost{account.LostNothing, account.LostSecondFactor} {
		t.Run("refused_"+string(lost), func(t *testing.T) {
			t.Parallel()
			f := issueFixture(t, account.Rules{}, nil)
			alice := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
			lockPassword(t, f.mem, f.svc, alice, true)
			_, err := f.svc.IssueAdminCode(t.Context(), socket, alice.ID, account.AdminCodeOptions{Lost: lost})
			want := "the password is locked for trusted browsers; answer everything (nothing was cleared)"
			if !errors.Is(err, account.ErrAdminCodeUnredeemable) || !strings.HasSuffix(err.Error(), want) {
				t.Errorf("the issue = %v, want ErrAdminCodeUnredeemable ending %q", err, want)
			}
			if _, _, _, ok := account.LiveAdminCode(f.svc, alice.ID); ok {
				t.Error("a refused issue left a code")
			}
		})
	}
	t.Run("locked_after_the_issue", func(t *testing.T) {
		t.Parallel()
		f := issueFixture(t, account.Rules{}, nil)
		root := passwordOwner(t, f.pwFixture, "root")
		alice := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
		issued := issueCode(t, f, alice, account.AdminCodeOptions{Lost: account.LostNothing})
		lockPassword(t, f.mem, f.svc, alice, true)
		if row := listedOf(t, f, f.svc, root, alice); row.AdminCode != nil {
			t.Errorf("the list shows %+v, a code whose sign-in meets the lock", row.AdminCode)
		}
		_, err := f.svc.RedeemAdminCode(t.Context(), clientAt(1), issued.Code)
		requireMiss(t, err, "a code whose password is locked for trusted browsers")
	})
	t.Run("owner_path", func(t *testing.T) {
		t.Parallel()
		f := issueFixture(t, account.Rules{RequireSecondFactor: true, HTTPSOrigin: testHTTPSOrigin}, nil)
		root := passwordOwner(t, f.pwFixture, "root")
		issueCode(t, f, root, account.AdminCodeOptions{Lost: account.LostSecondFactor})
		lacking := func() bool {
			ids, err := f.svc.BreakGlass(t.Context(), f.mem)
			if err != nil {
				t.Fatalf("BreakGlass: %v", err)
			}
			return slices.Contains(ids, root.ID)
		}
		if lacking() {
			t.Fatal("the owner's second_factor code is no break-glass path before the lock")
		}
		lockPassword(t, f.mem, f.svc, root, true)
		if !lacking() {
			t.Error("the owner's second_factor code still counts as its path with the password locked for trusted browsers")
		}
	})
	t.Run("untrusted_locked_redeems", func(t *testing.T) {
		t.Parallel()
		f := issueFixture(t, account.Rules{}, nil)
		alice := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
		lockPassword(t, f.mem, f.svc, alice, false)
		issued := issueCode(t, f, alice, account.AdminCodeOptions{Lost: account.LostNothing})
		c := clientAt(1)
		c.Device = redeemCode(t, f, c, issued.Code).DeviceCookie
		if _, err := f.login(t.Context(), c, "alice", goodPassword); err != nil {
			t.Errorf("the code's sign-in with the password locked for untrusted browsers = %v, want it completed", err)
		}
	})
}

// TestSignInCodeJudgesTheSecondFactorsTrustedLock: NIST SP 800-63B-4 sec.
// 3.2.2, a locked authenticator is unusable until bound again. A code's
// password sign-in from the browser its redemption left a cookie on
// counts only an offered second factor past its lock in the trusted
// context.
func TestSignInCodeJudgesTheSecondFactorsTrustedLock(t *testing.T) {
	t.Parallel()
	totpUser := func(t *testing.T, f *sfFixture) *access.User {
		t.Helper()
		alice := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
		sealTOTP(t, f.mem, f.sealer, alice)
		return alice
	}
	t.Run("refused", func(t *testing.T) {
		t.Parallel()
		f := issueFixture(t, account.Rules{}, nil)
		alice := totpUser(t, f)
		lockMethod(t, f, alice.Username, access.MethodTOTP, true)
		_, err := f.svc.IssueAdminCode(t.Context(), socket, alice.ID, account.AdminCodeOptions{Lost: account.LostNothing})
		want := "the second factors its sign-in asks are locked for trusted browsers; answer second_factor or everything (nothing was cleared)"
		if !errors.Is(err, account.ErrAdminCodeUnredeemable) || !strings.HasSuffix(err.Error(), want) {
			t.Errorf("the issue = %v, want ErrAdminCodeUnredeemable ending %q", err, want)
		}
	})
	t.Run("locked_after_the_issue", func(t *testing.T) {
		t.Parallel()
		f := issueFixture(t, account.Rules{}, nil)
		root := passwordOwner(t, f.pwFixture, "root")
		alice := totpUser(t, f)
		issued := issueCode(t, f, alice, account.AdminCodeOptions{Lost: account.LostNothing})
		lockMethod(t, f, alice.Username, access.MethodTOTP, true)
		if row := listedOf(t, f, f.svc, root, alice); row.AdminCode != nil {
			t.Errorf("the list shows %+v, a code whose sign-in meets the TOTP's lock", row.AdminCode)
		}
		_, err := f.svc.RedeemAdminCode(t.Context(), clientAt(1), issued.Code)
		requireMiss(t, err, "a code whose TOTP is locked for trusted browsers")
	})
	t.Run("owner_path", func(t *testing.T) {
		t.Parallel()
		f := issueFixture(t, account.Rules{RequireSecondFactor: true, HTTPSOrigin: testHTTPSOrigin}, nil)
		root := passwordOwner(t, f.pwFixture, "root")
		issueCode(t, f, root, account.AdminCodeOptions{Lost: account.LostSecondFactor})
		storeRecoveryCode(t, f.mem, root)
		lacking := func() bool {
			ids, err := f.svc.BreakGlass(t.Context(), f.mem)
			if err != nil {
				t.Fatalf("BreakGlass: %v", err)
			}
			return slices.Contains(ids, root.ID)
		}
		if lacking() {
			t.Fatal("the owner lacks the break-glass path before the lock")
		}
		for _, trusted := range []bool{false, true} {
			lockMethod(t, f, root.Username, access.MethodRecoveryCode, trusted)
		}
		if !lacking() {
			t.Error("the owner's second_factor code still counts as its path with its one second factor locked for trusted browsers")
		}
	})
	t.Run("locked_totp_beside_a_recovery_code", func(t *testing.T) {
		t.Parallel()
		f := issueFixture(t, account.Rules{}, nil)
		alice := totpUser(t, f)
		storeRecoveryCode(t, f.mem, alice)
		lockMethod(t, f, alice.Username, access.MethodTOTP, true)
		issued := issueCode(t, f, alice, account.AdminCodeOptions{Lost: account.LostNothing})
		redeemCode(t, f, clientAt(1), issued.Code)
	})
	t.Run("stale_lock_before_enrolment", func(t *testing.T) {
		t.Parallel()
		f := issueFixture(t, account.Rules{RequireSecondFactor: true, HTTPSOrigin: testHTTPSOrigin}, nil)
		alice := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
		lockMethod(t, f, alice.Username, access.MethodTOTP, true)
		issued := issueCode(t, f, alice, account.AdminCodeOptions{Lost: account.LostNothing})
		redeemCode(t, f, clientAt(1), issued.Code)
	})
	t.Run("untrusted_locked_redeems", func(t *testing.T) {
		t.Parallel()
		f := issueFixture(t, account.Rules{}, nil)
		alice := totpUser(t, f)
		lockMethod(t, f, alice.Username, access.MethodTOTP, false)
		issued := issueCode(t, f, alice, account.AdminCodeOptions{Lost: account.LostNothing})
		c := clientAt(1)
		c.Device = redeemCode(t, f, c, issued.Code).DeviceCookie
		out, err := f.step1(t.Context(), c, "alice", goodPassword)
		pending(t, out, err, account.NextSecondFactor, access.MethodTOTP)
	})
}

// TestGrantedCookieOnTheAccount pins the granted cookie at the account
// level: a browser holding the account's own cookie keeps it; another
// account's cookie gives way to a granted one, on which the next sign-in is
// a known browser's, counted in its device bucket (3 failures), and its
// completed sign-in answers a device cookie of its own.
func TestGrantedCookieOnTheAccount(t *testing.T) {
	t.Parallel()
	f := issueFixture(t, account.Rules{}, nil)
	alice := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
	passwordUser(t, f.mem, f.hasher, "bob", goodPassword)
	kept := clientAt(1)
	kept.Device = f.knownDevice("alice")
	issued := issueCode(t, f, alice, account.AdminCodeOptions{Lost: account.LostNothing})
	if out := redeemCode(t, f, kept, issued.Code); !out.DeviceCookie.IsZero() {
		t.Error("a browser holding the account's own cookie got a granted one")
	}
	c := clientAt(2)
	c.Device = f.knownDevice("bob")
	issued = issueCode(t, f, alice, account.AdminCodeOptions{Lost: account.LostNothing})
	out := redeemCode(t, f, c, issued.Code)
	if out.DeviceCookie.IsZero() { // TestGrantedCookieOtherAccountIsNone
		t.Fatal("another account's cookie was kept, want a granted one")
	}
	c.Device = out.DeviceCookie
	for i := range 3 { // TestGrantedCookieThreeFailures
		if _, err := f.login(t.Context(), c, "alice", wrongPassword); !errors.Is(err, account.ErrInvalidCredentials) {
			t.Fatalf("wrong password %d = %v", i, err)
		}
	}
	if inTrusted, _ := failureOf(t, f.mem, f.svc, "alice", access.MethodPassword, true); inTrusted.Count != 3 {
		t.Errorf("trusted failures %d, want the granted browser's 3", inTrusted.Count)
	}
	if _, err := f.login(t.Context(), c, "alice", goodPassword); !errors.Is(err, ratelimit.ErrRefused) {
		t.Errorf("a fourth try from the granted browser = %v, want its bucket's refusal", err)
	}
	c = clientAt(3)
	issued = issueCode(t, f, alice, account.AdminCodeOptions{Lost: account.LostNothing})
	c.Device = redeemCode(t, f, c, issued.Code).DeviceCookie
	signed, err := f.login(t.Context(), c, "alice", goodPassword) // TestGrantedCookieUpgradesOnSignIn
	if err != nil || signed.DeviceCookie.IsZero() {
		t.Fatalf("a sign-in from a fresh granted browser = %v, cookie zero %t", err, signed.DeviceCookie.IsZero())
	}
	if !f.limiter.Trusted(ratelimit.UserKey(alice.ID), storedUser(t, f.mem, alice.ID).DeviceGeneration, signed.DeviceCookie) {
		t.Error("the sign-in's device cookie is no cookie of alice's account")
	}
}

// TestAdminCodeRedeemsDuringFlood pins the route outside the name's window:
// with the name's untrusted window full, the code still redeems, and the
// granted browser's sign-in is not masked.
func TestAdminCodeRedeemsDuringFlood(t *testing.T) {
	t.Parallel()
	f := newSF(t, account.Rules{Scopes: keyRules().Scopes}, pwOptions{
		options: keyOptions(options{}, nil),
		limiter: func(c *ratelimit.Config) { c.Account = ratelimit.Rate{Limit: 2, Window: time.Hour} },
	})
	alice := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
	for i := range 3 {
		_, _ = f.login(t.Context(), clientAt(100+i), "alice", wrongPassword)
	}
	if _, err := f.login(t.Context(), clientAt(200), "alice", goodPassword); !errors.Is(err, account.ErrInvalidCredentials) {
		t.Fatalf("the right password during the flood = %v, want it masked", err)
	}
	issued := issueCode(t, f, alice, account.AdminCodeOptions{Lost: account.LostNothing})
	c := clientAt(300)
	c.Device = redeemCode(t, f, c, issued.Code).DeviceCookie
	if _, err := f.login(t.Context(), c, "alice", goodPassword); err != nil {
		t.Errorf("the granted browser's sign-in during the flood = %v, want it signed in", err)
	}
}

// TestAdminCodeTicketEndsWithItsGeneration pins the set-credential ticket a
// code opens: it goes on only under the RecoveryGeneration its write read,
// so a change that raises it ends the ticket.
func TestAdminCodeTicketEndsWithItsGeneration(t *testing.T) {
	t.Parallel()
	f := issueFixture(t, account.Rules{}, nil)
	u := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
	issued := issueCode(t, f, u, account.AdminCodeOptions{Lost: account.LostEverything})
	c := clientAt(1)
	out := redeemCode(t, f, c, issued.Code)
	if out.Pending == nil {
		t.Fatal("an everything code opened no set-credential step")
	}
	stored := storedUser(t, f.mem, u.ID)
	stored.RecoveryGeneration++
	if err := f.mem.UpdateUser(t.Context(), stored); err != nil {
		t.Fatal(err)
	}
	c.Device = out.DeviceCookie
	if _, err := f.svc.SetCredentialPassword(t.Context(), c, out.Pending.Ticket, access.NewSecret("a-new-password-for-alice-9")); !errors.Is(err, access.ErrTokenInvalid) {
		t.Errorf("the step after a raised RecoveryGeneration = %v, want access.ErrTokenInvalid", err)
	}
}

// TestAdminCodeRedeemDispatchesUnlocked pins the per-user lock's order on
// the redemption path: an OnEvent hook that issues a code for the same user
// runs after the lock is released.
func TestAdminCodeRedeemDispatchesUnlocked(t *testing.T) {
	t.Parallel()
	var (
		f     *sfFixture
		inner atomic.Pointer[error]
	)
	f = newSF(t, account.Rules{}, pwOptions{edit: func(c *account.Config) {
		c.OnEvent = func(ev account.Event) {
			if ev.Kind != account.EventAdminCodeRedeemed {
				return
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_, err := f.svc.IssueAdminCode(ctx, socket, ev.UserID, account.AdminCodeOptions{Lost: account.LostNothing})
			inner.Store(&err)
		}
	}})
	u := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
	redeemCode(t, f, clientAt(1), issueCode(t, f, u, account.AdminCodeOptions{Lost: account.LostNothing}).Code)
	switch err := inner.Load(); {
	case err == nil:
		t.Error("the hook's issue for the same user did not run")
	case *err != nil:
		t.Errorf("the hook's issue for the same user = %v, want it to run", *err)
	}
}

// TestAdminCodeLinkAnswersAndSpendsNothing pins a link code at the code
// route: it answers Link with no name, step or cookie, spends nothing and
// journals nothing (its redemption is its single sign-on recovery's).
func TestAdminCodeLinkAnswersAndSpendsNothing(t *testing.T) {
	t.Parallel()
	f := ssoIssueFixture(t, account.Rules{})
	mustOwner(t, f.mem, "root")
	u := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
	setMode(t, f.mem, account.SSOOnly)
	issued := issueCode(t, f, u, account.AdminCodeOptions{Lost: account.LostNothing})
	if !issued.Link {
		t.Fatal("the dormant account's code is no link code")
	}
	mark := len(f.events.all())
	out := redeemCode(t, f, clientAt(1), issued.Code)
	if !out.Link || out.Pending != nil || out.Username != "" || !out.DeviceCookie.IsZero() {
		t.Errorf("a link code answered %+v, want Link alone", out)
	}
	if _, _, link, ok := account.LiveAdminCode(f.svc, u.ID); !ok || !link {
		t.Error("the link code was spent at the code route")
	}
	if n := len(f.events.all()) - mark; n != 0 {
		t.Errorf("a link code's answer sent %d events", n)
	}
}
