package account_test

import (
	"context"
	"errors"
	"fmt"
	"math"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/internal/failreason"
	"github.com/cplieger/access/ratelimit"
)

// countedCheck is one counted check on alice: prep gives her what the
// check needs and returns its attempt, a wrong secret.
type countedCheck struct {
	prep   func(t *testing.T, f *sfFixture) func() error
	key    keyOf // of the window it is counted in
	name   string
	method access.Method
	slot   bool // the check takes an untrusted slot
}

// keyOf is a kind of limiter key.
type keyOf = func(userID int64) ratelimit.Account

func countedChecks() []countedCheck {
	return []countedCheck{
		{name: "password", method: access.MethodPassword, key: ratelimit.UserKey, slot: true, prep: func(t *testing.T, f *sfFixture) func() error {
			passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
			return func() error {
				_, err := f.step1(t.Context(), clientAt(1), "alice@home", wrongPassword)
				return err
			}
		}},
		{name: "recovery_code", method: access.MethodRecoveryCode, key: ratelimit.StepKey, slot: true, prep: func(t *testing.T, f *sfFixture) func() error {
			_, ticket, _ := recoveryTicket(t, f, clientAt(1))
			return func() error {
				_, err := f.svc.SignInWithRecoveryCode(t.Context(), clientAt(1), ticket, "0000-0000-0000-0000")
				return err
			}
		}},
		{name: "totp_code", method: access.MethodTOTP, key: ratelimit.StepKey, prep: func(t *testing.T, f *sfFixture) func() error {
			_, ticket, _ := codeTicket(t, f, clientAt(1))
			return func() error {
				_, err := f.svc.SignInWithCode(t.Context(), clientAt(1), ticket, "000000")
				return err
			}
		}},
	}
}

// TestCountChargesFollowTheStore fails each counted check's count Update in
// its two ways: the callback failed, so the store holds none of its writes
// (rule 5), or the store published them and then erred (rule 10). Both
// answer ErrAuthBackend. The untrusted slot and the account's window stay
// charged exactly when the store may hold the count, so no count a store
// published escapes the allowance's bound or the rate limit.
func TestCountChargesFollowTheStore(t *testing.T) {
	t.Parallel()
	for _, c := range countedChecks() {
		for _, published := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/published_%t", c.name, published), func(t *testing.T) {
				t.Parallel()
				fs := newFaultStore()
				f := newSF(t, account.Rules{}, pwOptions{store: fs, limiter: twoPerHour})
				attempt := c.prep(t, f)
				used := account.AllowanceUsed(f.svc)
				if published {
					fs.failAfterApplyOf("PutAuthFailure")
				} else {
					fs.failWrite(1)
				}
				if err := attempt(); !errors.Is(err, access.ErrAuthBackend) {
					t.Fatalf("the check whose count Update fails = %v, want access.ErrAuthBackend", err)
				}
				fs.failWrite(0)
				if rec, found := failureOf(t, f.mem, f.svc, "alice@home", c.method); found != published || published && rec.Count != 1 {
					t.Errorf("alice's %s record = (%+v, %t), want it present at count 1: %t", c.method, rec, found, published)
				}
				want := used
				if published && c.slot {
					want++
				}
				if got := account.AllowanceUsed(f.svc); got != want {
					t.Errorf("untrusted slots taken = %d, want %d: a slot follows what the store may hold", got, want)
				}
				wantWindowFailure(t, f, "alice@home", c.key, published)
			})
		}
	}
}

// TestCountsAdvanceRevision runs each counted check once on a healthy
// store: its record is written at count 1 with its Revision advanced from
// the absent record's 0, so no count write equals the stored record (storage
// rule 15).
func TestCountsAdvanceRevision(t *testing.T) {
	t.Parallel()
	for _, c := range countedChecks() {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			f := newSF(t, account.Rules{}, pwOptions{})
			if err := c.prep(t, f)(); err == nil || errors.Is(err, access.ErrAuthBackend) {
				t.Fatalf("the wrong secret = %v, want a refusal", err)
			}
			if rec, found := failureOf(t, f.mem, f.svc, "alice@home", c.method); !found || rec.Count != 1 || rec.Revision != 1 {
				t.Errorf("alice's %s record = (%+v, %t), want count 1 and Revision 1", c.method, rec, found)
			}
		})
	}
}

// TestMaskingHoldsThroughAWriteOutage runs step 1 on a store that skips an
// unchanged record while every real write fails: a masked name, a fresh
// one and one renamed during its attempt each answer ErrAuthBackend with no
// compare, so an outage tells no name apart (the standard's rule 1.7). A
// healthy masked attempt writes its record with only its Revision changed,
// across the Revision's wrap too.
func TestMaskingHoldsThroughAWriteOutage(t *testing.T) {
	t.Parallel()
	fs := newFaultStore()
	fs.skipUnchanged.Store(true)
	var (
		p      *pwFixture
		rename atomic.Bool
	)
	p = newPW(t, pwOptions{store: fs, hooks: account.Hooks{Admitted: func(ctx context.Context) {
		if !rename.CompareAndSwap(true, false) {
			return
		}
		u, _, err := p.mem.UserByUsername(ctx, "carol@home")
		if err != nil {
			t.Errorf("UserByUsername: %v", err)
			return
		}
		u.Username = "dave@home"
		if err := p.mem.UpdateUser(ctx, u); err != nil {
			t.Errorf("UpdateUser: %v", err)
		}
		passwordUser(t, p.mem, p.hasher, "carol@home", goodPassword)
	}}, limiter: func(c *ratelimit.Config) {
		c.Account = ratelimit.Rate{Limit: 1, Window: time.Hour}
	}})
	passwordUser(t, p.mem, p.hasher, "alice@home", goodPassword)
	passwordUser(t, p.mem, p.hasher, "carol@home", goodPassword)
	if _, err := p.login(t.Context(), clientAt(2), "alice@home", wrongPassword); !errors.Is(err, account.ErrInvalidCredentials) {
		t.Fatalf("the failure that fills alice's window = %v, want ErrInvalidCredentials", err)
	}
	seed, found := failureOf(t, p.mem, p.svc, "alice@home", access.MethodPassword)
	if !found {
		t.Fatal("alice's failure record is missing after her wrong password")
	}
	seed.Revision = math.MaxUint64
	if err := p.mem.PutAuthFailure(t.Context(), seed); err != nil {
		t.Fatalf("PutAuthFailure: %v", err)
	}
	compared := len(p.counted.verified())
	for _, name := range []string{"alice@home", "nobody", "carol@home"} {
		rename.Store(name == "carol@home")
		fs.failWrite(1)
		if _, err := p.login(t.Context(), clientAt(3), name, wrongPassword); !errors.Is(err, access.ErrAuthBackend) {
			t.Errorf("step 1 for %s while writes fail = %v, want ErrAuthBackend", name, err)
		}
	}
	fs.failWrite(0)
	if n := len(p.counted.verified()) - compared; n != 0 {
		t.Errorf("hashes compared while writes fail = %d, want 0", n)
	}
	if _, err := p.login(t.Context(), clientAt(3), "alice@home", wrongPassword); !errors.Is(err, account.ErrInvalidCredentials) || failreason.Of(err) != failreason.AccountLimited {
		t.Errorf("a masked attempt on a healthy store = %v, want ErrInvalidCredentials with reason %q", err, failreason.AccountLimited)
	}
	want := seed
	want.Revision = 0
	if got, _ := failureOf(t, p.mem, p.svc, "alice@home", access.MethodPassword); got != want {
		t.Errorf("alice's record after a masked attempt = %+v, want %+v: the count unchanged and the Revision moved on", got, want)
	}
}

// TestRecoveryCodeChargesFollowTheClear runs a right recovery code whose
// count committed. A clear that fails after the compare stays counted
// (configuration.md "Audit"): its write fails, it publishes and then errs,
// or the code was replaced since the count, and each keeps the untrusted
// slot and a failure in the account's window. A clear that commits ends
// the count and settles nothing as a failure, even when the answer is the
// refusal of an empty method set.
func TestRecoveryCodeChargesFollowTheClear(t *testing.T) {
	t.Parallel()
	cases := []struct {
		arm    func(t *testing.T, f *sfFixture, fs *faultStore, alice *access.User) (afterCount func())
		want   error
		name   string
		counts bool // the count's record is still in the store
		failed bool // the account's window holds the attempt as a failure
	}{
		{name: "write_fails", want: access.ErrAuthBackend, counts: true, failed: true, arm: func(_ *testing.T, _ *sfFixture, fs *faultStore, _ *access.User) func() {
			fs.failCall("DeleteAuthFailure")
			return nil
		}},
		{name: "published_then_errs", want: access.ErrAuthBackend, failed: true, arm: func(_ *testing.T, _ *sfFixture, fs *faultStore, _ *access.User) func() {
			fs.failAfterApplyOf("DeleteAuthFailure")
			return nil
		}},
		{name: "code_replaced", want: access.ErrTokenInvalid, counts: true, failed: true, arm: func(t *testing.T, f *sfFixture, _ *faultStore, alice *access.User) func() {
			return func() {
				h, err := f.hasher.Hash(t.Context(), "another recovery code")
				if err != nil {
					t.Fatalf("Hash: %v", err)
				}
				if err := f.mem.SetRecoveryCode(t.Context(), access.RecoveryCode{UserID: alice.ID, Hash: h}); err != nil {
					t.Fatalf("SetRecoveryCode: %v", err)
				}
			}
		}},
		{name: "cleared_then_no_usable_method", want: account.ErrNoUsableMethod, arm: func(_ *testing.T, f *sfFixture, _ *faultStore, _ *access.User) func() {
			f.set(account.Rules{DisableTOTP: true})
			return nil
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			fs := newFaultStore()
			var afterCount func()
			f := newSF(t, account.Rules{}, pwOptions{store: fs, edit: allowOnly(access.MethodPassword), hooks: account.Hooks{CodeCounted: func(context.Context) {
				if afterCount != nil {
					afterCount()
				}
			}}, limiter: twoPerHour})
			alice, ticket, _ := recoveryTicket(t, f, clientAt(1))
			used := account.AllowanceUsed(f.svc)
			afterCount = c.arm(t, f, fs, alice)
			if _, err := f.svc.SignInWithRecoveryCode(t.Context(), clientAt(1), ticket, knownRecoveryShown); !errors.Is(err, c.want) {
				t.Fatalf("a right recovery code = %v, want %v", err, c.want)
			}
			if _, found := failureOf(t, f.mem, f.svc, "alice@home", access.MethodRecoveryCode); found != c.counts {
				t.Errorf("alice's recovery-code record present: %t, want %t", found, c.counts)
			}
			if got := account.AllowanceUsed(f.svc); got != used+1 {
				t.Errorf("untrusted slots taken = %d, want %d: the count committed", got, used+1)
			}
			wantWindowFailure(t, f, "alice@home", ratelimit.StepKey, c.failed)
		})
	}
}

// twoPerHour sets the account's window to 2 attempts an hour, for
// wantWindowFailure.
func twoPerHour(c *ratelimit.Config) { c.Account = ratelimit.Rate{Limit: 2, Window: time.Hour} }

// wantWindowFailure checks name's account window of twoPerHour. With
// failed it holds one failure, which a later success forgives, so the
// attempt was settled by Fail and is not left pending; otherwise it holds
// nothing.
func wantWindowFailure(t *testing.T, f *sfFixture, name string, key keyOf, failed bool) {
	t.Helper()
	free := 2
	if failed {
		free = 1
	}
	if got := windowRoom(t, f, name, key); got != free {
		t.Errorf("%s's account window admits %d more attempts, want %d: the window counts what the store may hold", name, got, free)
	}
	if !failed {
		return
	}
	res, err := f.limiter.Attempt(windowProbe(t, f, name, key))
	if err != nil {
		t.Fatalf("the attempt that succeeds = %v", err)
	}
	res.Succeed()
	if got := windowRoom(t, f, name, key); got != 2 {
		t.Errorf("%s's account window admits %d attempts after a success, want 2: a settled failure is forgiven, a pending one is not", name, got)
	}
}

// windowRoom reports how many more attempts name's account window admits
// now, up to twoPerHour's 2 and one more.
func windowRoom(t *testing.T, f *sfFixture, name string, key keyOf) int {
	t.Helper()
	a := windowProbe(t, f, name, key)
	var held []*ratelimit.Reservation
	for range 3 {
		res, err := f.limiter.Attempt(a)
		if err != nil {
			break
		}
		held = append(held, res)
	}
	for _, res := range held {
		res.Cancel()
	}
	return len(held)
}

// windowProbe is an attempt on name's account window from an address no
// test signs in from.
func windowProbe(t *testing.T, f *sfFixture, name string, key keyOf) ratelimit.Attempt {
	t.Helper()
	u, found, err := f.mem.UserByUsername(t.Context(), name)
	if err != nil || !found {
		t.Fatalf("UserByUsername(%s) = %t, %v", name, found, err)
	}
	return ratelimit.Attempt{IP: ratelimit.IPKey(clientAt(9).IP()), Account: key(u.ID)}
}

// TestStoreErrorAfterApply runs every writing operation over an Update that
// publishes its writes and then errs (rule 10): the operation answers
// ErrAuthBackend, emits nothing, and makes no write of its own after it.
func TestStoreErrorAfterApply(t *testing.T) {
	t.Parallel()
	for _, op := range operations() {
		if op.readOnly {
			continue
		}
		t.Run(op.name, func(t *testing.T) {
			t.Parallel()
			w := newOpWorld(t, worldOptions{empty: op.empty})
			call := op.prep(t, w, w.actorFor(t, op.class))
			mark := len(w.events.all())
			w.fs.resetRecord()
			w.fs.failAfterApply()
			if err := call.run(t.Context()); !errors.Is(err, access.ErrAuthBackend) {
				t.Errorf("%s over an Update that errs after applying = %v, want ErrAuthBackend", op.name, err)
			}
			if n := len(w.events.all()) - mark; n != 0 {
				t.Errorf("%s emitted %d events", op.name, n)
			}
			failed := 0
			for i, c := range w.fs.recorded() {
				if c.name == "Update" {
					if failed != 0 {
						t.Errorf("%s ran Update %d after the failed one", op.name, c.update)
					}
					failed = c.update
					continue
				}
				if failed != 0 && c.update != failed && isWrite(c.name) {
					t.Errorf("%s made write %s (call %d) after the failed Update", op.name, c.name, i)
				}
			}
			if failed == 0 {
				t.Errorf("%s ran no Update", op.name)
			}
		})
	}
}

// isWrite reports whether a recorded store call writes.
func isWrite(name string) bool {
	switch name {
	case "UserByID", "UserByUsername", "UserByOIDC", "UserByWebAuthnHandle", "ListUsers", "UserCount",
		"BrowserByHash", "BrowserByID", "BrowsersByUserID", "EndedBrowsers",
		"SessionByHash", "SessionsByUserID", "PasskeysByUserID", "APIKeyByHash", "APIKeyByID", "ListAPIKeysByUserID",
		"ListAPIKeys", "OneTimeTokenByHash", "LiveOneTimeTokens", "AuthFailure",
		"UnreportedFailures", "SSOMode", "SessionPolicy", "TemporaryPasswordByUserID", "TOTPByUserID", "RecoveryCodeByUserID", "ListTOTP", "UsersWaiting":
		return false
	}
	return true
}

// storeRefusals is, per operation and per store write, the store sentinel
// the operation answers as its own refusal: a store contract error that no
// read in the same Update rules out.
var storeRefusals = map[string]map[string]error{
	"AcceptInvitePassword":       {"CreateUser": account.ErrUsernameTaken},
	"RegisterPassword":           {"CreateUser": account.ErrUsernameTaken},
	"RegisterPasskeyFinish":      {"CreateUser": account.ErrUsernameTaken},
	"AcceptInvitePasskeyFinish":  {"CreateUser": account.ErrUsernameTaken},
	"CreateUser":                 {"CreateUser": account.ErrUsernameTaken},
	"UpdateUser":                 {"UpdateUser": account.ErrUsernameTaken},
	"FinishAddress":              {"UpdateUser": account.ErrUsernameTaken},
	"CreatePendingOIDC":          {"CreateUser": account.ErrUsernameTaken},
	"RenamePasskey":              {"RenamePasskey": account.ErrNotFound},
	"RenameSession":              {"UpdateSessionLabel": account.ErrNotFound},
	"RevokeSession":              {"DeleteSession": account.ErrNotFound},
	"RevokeInvite":               {"DeleteOneTimeToken": account.ErrNotFound},
	"SendInvite":                 {"DeleteOneTimeToken": account.ErrNotFound},
	"PasskeyRegisterFinish":      {"CreatePasskey": account.ErrDuplicateCredential},
	"PendingPasskeyFinish":       {"CreatePasskey": account.ErrDuplicateCredential},
	"SetCredentialPasskeyFinish": {"CreatePasskey": account.ErrDuplicateCredential},
}

// refusalAnswers is the refusal an operation answers in place of the store
// sentinel storeRefusals declares, where the two differ: an invite whose
// name was taken answers as a spent one (ASVS 5.0 V6.3.8).
var refusalAnswers = map[string]error{"AcceptInvitePassword": access.ErrTokenInvalid, "AcceptInvitePasskeyFinish": access.ErrTokenInvalid}

var storeSentinels = []error{account.ErrNotFound, account.ErrUsernameTaken, account.ErrOIDCIdentityTaken, account.ErrDuplicateCredential, account.ErrSetupComplete}

// TestStoreRefusalsDeclared has each write of every writing operation
// return each store sentinel in turn: the operation answers the one
// storeRefusals declares for that write as it is, and any other as
// ErrAuthBackend, never matching the sentinel, so a store that breaks its
// contract cannot put a refusal in the answer that the operation never
// gives.
func TestStoreRefusalsDeclared(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	exercised := map[string]map[string]bool{}
	for _, op := range operations() {
		if op.readOnly {
			continue
		}
		// run makes op's call with write returning refusal, or with no fault
		// when write is "", and returns its answer and the writes it made. A
		// panic comes back as the answer, so an operation that swallows the
		// fault and then dereferences what the write never made fails its own
		// subtest instead of killing the test binary.
		run := func(t *testing.T, write string, refusal error) (writes []string, err error) {
			t.Helper()
			w := newOpWorld(t, worldOptions{empty: op.empty})
			call := op.prep(t, w, w.actorFor(t, op.class))
			w.fs.resetRecord()
			if write != "" {
				w.fs.refuseCall(write, refusal)
			}
			err = func() (err error) {
				defer func() {
					if p := recover(); p != nil {
						err = fmt.Errorf("panic: %v", p)
					}
				}()
				return call.run(t.Context())
			}()
			for _, c := range w.fs.recorded() {
				if c.name != "Update" && isWrite(c.name) && !slices.Contains(writes, c.name) {
					writes = append(writes, c.name)
				}
			}
			return writes, err
		}
		t.Run(op.name, func(t *testing.T) {
			t.Parallel()
			writes, err := run(t, "", nil)
			if err != nil {
				t.Fatalf("%s with no fault = %v", op.name, err)
			}
			for _, write := range writes {
				for _, sentinel := range storeSentinels {
					_, err := run(t, write, sentinel)
					declared := storeRefusals[op.name][write] == sentinel
					switch {
					case declared:
						mu.Lock()
						if exercised[op.name] == nil {
							exercised[op.name] = map[string]bool{}
						}
						exercised[op.name][write] = true
						mu.Unlock()
						want := sentinel
						if answer, ok := refusalAnswers[op.name]; ok {
							want = answer
						}
						if !errors.Is(err, want) || want != sentinel && errors.Is(err, sentinel) || errors.Is(err, access.ErrAuthBackend) {
							t.Errorf("%s returning %v = %v, want %v alone", write, sentinel, err, want)
						}
					case errors.Is(err, sentinel):
						t.Errorf("%s returning %v = %v, want no match", write, sentinel, err)
					case !errors.Is(err, access.ErrAuthBackend):
						t.Errorf("%s returning %v = %v, want ErrAuthBackend", write, sentinel, err)
					}
				}
			}
		})
	}
	t.Cleanup(func() {
		for name, writes := range storeRefusals {
			for write := range writes {
				if !exercised[name][write] {
					t.Errorf("storeRefusals[%s][%s] names a write the operation does not make", name, write)
				}
			}
		}
	})
}
