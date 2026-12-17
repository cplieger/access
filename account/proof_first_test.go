package account_test

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/ratelimit"
	"github.com/cplieger/access/totp"
)

// TestProofBeforeHash pins that a change backed by a proof derives nothing
// before the proof verifies: a wrong proof costs the hash budget no
// derivation (DESIGN-v3 section 6 step 1 point 5, the protected share).
func TestProofBeforeHash(t *testing.T) {
	t.Parallel()
	t.Run("regenerate_recovery_code", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, account.Rules{}, pwOptions{})
		u := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
		secret := sealTOTP(t, f.mem, f.sealer, u)
		storeRecoveryCode(t, f.mem, u)
		pr := f.sessionPrincipal(t, u, time.Now())
		hashed := f.counted.hashed.Load()
		_, err := f.svc.RegenerateRecoveryCode(t.Context(), clientAt(1), pr, account.ProofCode(wrongCodeAt(secret, time.Now())))
		if !errors.Is(err, account.ErrCodeInvalid) {
			t.Fatalf("RegenerateRecoveryCode with a wrong code = %v, want ErrCodeInvalid", err)
		}
		if n := f.counted.hashed.Load() - hashed; n != 0 {
			t.Errorf("a wrong proof derived %d hashes, want 0", n)
		}
	})
	t.Run("change_password", func(t *testing.T) {
		t.Parallel()
		f := newPW(t, pwOptions{})
		u := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
		pr := f.sessionPrincipal(t, u, time.Now())
		hashed := f.counted.hashed.Load()
		if _, err := f.setPassword(t.Context(), pr, "wrong-horse-battery-9", newPassword); !errors.Is(err, account.ErrInvalidCredentials) {
			t.Fatalf("SetPassword with a wrong current password = %v, want ErrInvalidCredentials", err)
		}
		if n := f.counted.hashed.Load() - hashed; n != 0 {
			t.Errorf("a wrong current password derived %d hashes of the new one, want 0", n)
		}
	})
}

// busyDerivations wraps a Hashing so that its derivations answer
// access.ErrHashBusy while busy is set, as a budget that fills between a
// proof's check and the work it backs; compares still run.
func busyDerivations(busy *atomic.Bool) func(account.Hashing) account.Hashing {
	return func(inner account.Hashing) account.Hashing { return busyDerive{Hashing: inner, busy: busy} }
}

type busyDerive struct {
	account.Hashing
	busy *atomic.Bool
}

func (h busyDerive) Hash(ctx context.Context, password string) (access.Hash, error) {
	if h.busy.Load() {
		return access.Hash{}, access.ErrHashBusy
	}
	return h.Hashing.Hash(ctx, password)
}

func (h busyDerive) Reserve(ctx context.Context) (account.HashPermit, error) {
	p, err := h.Hashing.Reserve(ctx)
	if err != nil {
		return nil, err
	}
	return busyPermit{HashPermit: p, busy: h.busy}, nil
}

func (h busyDerive) ReserveAnonymous(ctx context.Context) (account.HashPermit, error) {
	p, err := h.Hashing.ReserveAnonymous(ctx)
	if err != nil {
		return nil, err
	}
	return busyPermit{HashPermit: p, busy: h.busy}, nil
}

type busyPermit struct {
	account.HashPermit
	busy *atomic.Bool
}

func (p busyPermit) Hash(password string) (access.Hash, error) {
	if p.busy.Load() {
		p.Release()
		return access.Hash{}, access.ErrHashBusy
	}
	return p.HashPermit.Hash(password)
}

// TestProofSettlesWhenHashBusy pins that a proof which verified before the
// hasher turned busy is settled, not dropped: its own effects commit, so a
// one-use code is spent and its count reset, its reservation succeeds, and
// the change answers access.ErrHashBusy with nothing else written.
func TestProofSettlesWhenHashBusy(t *testing.T) {
	t.Parallel()
	t.Run("regenerate_recovery_code", func(t *testing.T) {
		t.Parallel()
		var busy atomic.Bool
		f := newSF(t, account.Rules{}, pwOptions{limiter: accountLimitOne, hooks: account.Hooks{WrapHasher: busyDerivations(&busy)}})
		u := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
		secret := sealTOTP(t, f.mem, f.sealer, u)
		storeRecoveryCode(t, f.mem, u)
		pr := f.sessionPrincipal(t, u, f.now())
		busy.Store(true)
		if _, err := f.svc.RegenerateRecoveryCode(t.Context(), clientAt(1), pr, account.ProofCode(codeAt(secret, f.now()))); !errors.Is(err, access.ErrHashBusy) {
			t.Fatalf("RegenerateRecoveryCode with the hasher busy after a right code = %v, want access.ErrHashBusy", err)
		}
		busy.Store(false)
		if got := storedTOTP(t, f.mem, u).LastStep; got != totp.Step(f.now()) {
			t.Errorf("LastStep after the busy answer = %d, want %d: the verified code was not spent", got, totp.Step(f.now()))
		}
		if rc := storedRecoveryCode(t, f.mem, u); !rc.Hash.Equal(access.NewHash("recovery")) {
			t.Error("the busy answer replaced the recovery code")
		}
		if n := len(eventsOf(f.events, account.EventRecoveryCodeReplaced)); n != 0 {
			t.Errorf("EventRecoveryCodeReplaced = %d, want 0", n)
		}
		f.nextStep()
		if _, err := f.svc.RegenerateRecoveryCode(t.Context(), clientAt(1), pr, account.ProofCode(codeAt(secret, f.now()))); err != nil {
			t.Errorf("a fresh code after the busy answer = %v, want nil: the verified code's reservation was charged", err)
		}
	})
	t.Run("change_password", func(t *testing.T) {
		t.Parallel()
		var busy atomic.Bool
		p := newPW(t, pwOptions{limiter: accountLimit(2), hooks: account.Hooks{WrapHasher: busyDerivations(&busy)}})
		u := passwordUser(t, p.mem, p.hasher, "alice", goodPassword)
		pr, _ := p.signedInVia(t, u, access.MethodPassword)
		if _, err := p.setPassword(t.Context(), pr, wrongPassword, newPassword); !errors.Is(err, account.ErrInvalidCredentials) {
			t.Fatalf("SetPassword with a wrong current password = %v, want ErrInvalidCredentials", err)
		}
		busy.Store(true)
		if _, err := p.setPassword(t.Context(), pr, goodPassword, newPassword); !errors.Is(err, access.ErrHashBusy) {
			t.Fatalf("SetPassword with the hasher busy after the right current password = %v, want access.ErrHashBusy", err)
		}
		busy.Store(false)
		if _, found := record(t, p.mem, p.svc, "alice", false); found {
			t.Error("the failure record stayed after the right current password verified")
		}
		if !p.verifies(t, u, goodPassword) {
			t.Error("the busy answer replaced the password")
		}
		if n := len(eventsOf(p.events, account.EventPasswordChanged)); n != 0 {
			t.Errorf("EventPasswordChanged = %d, want 0", n)
		}
		for range 2 {
			if _, err := p.setPassword(t.Context(), pr, wrongPassword, newPassword); !errors.Is(err, account.ErrInvalidCredentials) {
				t.Fatalf("a wrong current password after the busy answer = %v, want ErrInvalidCredentials: the verified check did not forgive the failure", err)
			}
		}
	})
	t.Run("replace_totp", func(t *testing.T) {
		t.Parallel()
		var busy atomic.Bool
		f := newSF(t, account.Rules{}, pwOptions{limiter: accountLimitOne, hooks: account.Hooks{WrapHasher: busyDerivations(&busy)}})
		u := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
		pr := f.sessionPrincipal(t, u, f.now())
		old := sealTOTP(t, f.mem, f.sealer, u)
		before := storedTOTP(t, f.mem, u)
		e, err := f.svc.BeginTOTP(t.Context(), pr)
		if err != nil {
			t.Fatalf("BeginTOTP = %v", err)
		}
		fresh := secretOf(t, e)
		busy.Store(true)
		in := account.TOTPFinish{Ticket: e.Ticket, Code: codeAt(fresh, f.now()), CurrentCode: codeAt(old, f.now())}
		if _, err := f.svc.FinishTOTP(t.Context(), clientAt(1), pr, in); !errors.Is(err, access.ErrHashBusy) {
			t.Fatalf("FinishTOTP with the hasher busy after a right current code = %v, want access.ErrHashBusy", err)
		}
		busy.Store(false)
		rec := storedTOTP(t, f.mem, u)
		if !rec.CreatedAt.Equal(before.CreatedAt) || rec.LastStep != totp.Step(f.now()) {
			t.Errorf("TOTP after the busy answer = created %v step %d, want the old record at step %d: the current code was not spent alone", rec.CreatedAt, rec.LastStep, totp.Step(f.now()))
		}
		f.nextStep()
		in = account.TOTPFinish{Ticket: e.Ticket, Code: codeAt(fresh, f.now()), CurrentCode: codeAt(old, f.now())}
		done, err := f.svc.FinishTOTP(t.Context(), clientAt(1), pr, in)
		if err != nil {
			t.Fatalf("FinishTOTP with fresh codes on the kept ticket = %v, want nil", err)
		}
		requireIssued(t, f, u, done.RecoveryCode)
	})
	t.Run("replace_totp_hint_read_fails", func(t *testing.T) {
		t.Parallel()
		fs := newFaultStore()
		f := newSF(t, account.Rules{}, pwOptions{store: fs, limiter: accountLimitOne})
		u := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
		pr := f.sessionPrincipal(t, u, f.now())
		old := sealTOTP(t, f.mem, f.sealer, u)
		e, err := f.svc.BeginTOTP(t.Context(), pr)
		if err != nil {
			t.Fatalf("BeginTOTP = %v", err)
		}
		in := account.TOTPFinish{Ticket: e.Ticket, Code: codeAt(secretOf(t, e), f.now()), CurrentCode: codeAt(old, f.now())}
		fs.refuseCall("RecoveryCodeByUserID", errFault)
		if _, err := f.svc.FinishTOTP(t.Context(), clientAt(1), pr, in); err == nil {
			t.Fatal("FinishTOTP with its recovery code read failing = nil, want the store's error")
		}
		if _, err := f.svc.FinishTOTP(t.Context(), clientAt(1), pr, in); err != nil {
			t.Errorf("FinishTOTP once the read works = %v, want nil: the failed read left a reservation", err)
		}
	})
}

// accountLimit is a limiter edit admitting n attempts per account.
func accountLimit(n int) func(*ratelimit.Config) {
	return func(c *ratelimit.Config) { c.Account = ratelimit.Rate{Limit: n, Window: time.Hour} }
}

// storedTOTP is u's TOTP record as s holds it.
func storedTOTP(t testing.TB, s account.Store, u *access.User) access.TOTP {
	t.Helper()
	rec, found, err := s.TOTPByUserID(t.Context(), u.ID)
	if err != nil || !found {
		t.Fatalf("TOTPByUserID = found %v, %v", found, err)
	}
	return rec
}

// storedRecoveryCode is u's recovery code record as s holds it.
func storedRecoveryCode(t testing.TB, s account.Store, u *access.User) access.RecoveryCode {
	t.Helper()
	rc, found, err := s.RecoveryCodeByUserID(t.Context(), u.ID)
	if err != nil || !found {
		t.Fatalf("RecoveryCodeByUserID = found %v, %v", found, err)
	}
	return rc
}
