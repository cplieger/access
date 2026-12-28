package account_test

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/ratelimit"
	"github.com/cplieger/access/totp"
)

// TestProofBeforeHash pins that a change backed by a proof derives nothing
// before the proof verifies, so a wrong proof costs the protected share no
// derivation.
func TestProofBeforeHash(t *testing.T) {
	t.Parallel()
	t.Run("regenerate_recovery_code", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, account.Rules{}, pwOptions{})
		u := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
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
		u := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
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

// derivationStop stops a Hashing's derivations once armed, as a budget
// that fills between a proof's check and the work it backs (busy), or as a
// client that goes away while one runs (ended: the request's context ends
// as the derivation returns); compares still run.
type derivationStop struct {
	cancel context.CancelFunc
	mu     sync.Mutex
	armed  atomic.Bool
	ended  bool
}

// arm stops the derivations from now on and answers the context the
// stopped call runs in.
func (s *derivationStop) arm(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	s.mu.Lock()
	s.cancel = cancel
	s.mu.Unlock()
	s.armed.Store(true)
	return ctx
}

func (s *derivationStop) disarm() { s.armed.Store(false) }

func (s *derivationStop) wrap(inner account.Hashing) account.Hashing {
	return stoppedDerive{Hashing: inner, stop: s}
}

// derive runs one derivation under the stop.
func (s *derivationStop) derive(run func() (access.Hash, error)) (access.Hash, error) {
	switch {
	case !s.armed.Load():
		return run()
	case !s.ended:
		return access.Hash{}, access.ErrHashBusy
	}
	out, err := run()
	s.mu.Lock()
	s.cancel()
	s.mu.Unlock()
	return out, err
}

type stoppedDerive struct {
	account.Hashing
	stop *derivationStop
}

func (h stoppedDerive) Hash(ctx context.Context, password string) (access.Hash, error) {
	return h.stop.derive(func() (access.Hash, error) { return h.Hashing.Hash(ctx, password) })
}

func (h stoppedDerive) HashAnonymous(ctx context.Context, password string) (access.Hash, error) {
	return h.stop.derive(func() (access.Hash, error) { return h.Hashing.HashAnonymous(ctx, password) })
}

// TestProofSettlesWhenHashBusy pins that a proof which verified before its
// work stopped is settled, not dropped, whether the hasher turned busy or
// the request ended while the work derived: the proof's own effects commit,
// so a one-use code is spent and its count reset, its reservation succeeds,
// and the change answers access.ErrHashBusy with nothing else written.
func TestProofSettlesWhenHashBusy(t *testing.T) {
	t.Parallel()
	for _, ended := range []bool{false, true} {
		t.Run(fmt.Sprintf("ended_%t", ended), func(t *testing.T) {
			t.Parallel()
			proofSettles(t, ended)
		})
	}
	t.Run("replace_totp_hint_read_fails", func(t *testing.T) {
		t.Parallel()
		fs := newFaultStore()
		f := newSF(t, account.Rules{}, pwOptions{store: fs, limiter: accountLimitOne})
		u := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
		pr := f.sessionPrincipal(t, u, f.now())
		old := sealTOTP(t, f.mem, f.sealer, u)
		e, err := f.svc.BeginTOTP(t.Context(), account.Client{}, pr)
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

func proofSettles(t *testing.T, ended bool) {
	t.Run("regenerate_recovery_code", func(t *testing.T) {
		t.Parallel()
		stop := &derivationStop{ended: ended}
		f := newSF(t, account.Rules{}, pwOptions{limiter: accountLimitOne, hooks: account.Hooks{WrapHasher: stop.wrap}})
		u := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
		secret := sealTOTP(t, f.mem, f.sealer, u)
		storeRecoveryCode(t, f.mem, u)
		pr := f.sessionPrincipal(t, u, f.now())
		at := f.now()
		f.at.Store(&at) // a step that ends while the test runs moves no expectation
		if _, err := f.svc.RegenerateRecoveryCode(stop.arm(t), clientAt(1), pr, account.ProofCode(codeAt(secret, f.now()))); !errors.Is(err, access.ErrHashBusy) {
			t.Fatalf("RegenerateRecoveryCode with its work stopped after a right code = %v, want access.ErrHashBusy", err)
		}
		stop.disarm()
		if got := storedTOTP(t, f.mem, u).LastStep; got != totp.Step(f.now()) {
			t.Errorf("LastStep after the stopped work = %d, want %d: the verified code was not spent (RFC 6238 §5.2: a validated code is never accepted again)", got, totp.Step(f.now()))
		}
		if rc := storedRecoveryCode(t, f.mem, u); !rc.Hash.Equal(access.NewHash("recovery")) {
			t.Error("the stopped work replaced the recovery code")
		}
		if n := len(eventsOf(f.events, account.EventRecoveryCodeReplaced)); n != 0 {
			t.Errorf("EventRecoveryCodeReplaced = %d, want 0", n)
		}
		f.nextStep()
		if _, err := f.svc.RegenerateRecoveryCode(t.Context(), clientAt(1), pr, account.ProofCode(codeAt(secret, f.now()))); err != nil {
			t.Errorf("a fresh code after the stopped work = %v, want nil: the verified code's reservation was charged", err)
		}
	})
	t.Run("change_password", func(t *testing.T) {
		t.Parallel()
		stop := &derivationStop{ended: ended}
		p := newPW(t, pwOptions{limiter: accountLimit(2), hooks: account.Hooks{WrapHasher: stop.wrap}})
		u := passwordUser(t, p.mem, p.hasher, "alice@home", goodPassword)
		pr, _ := p.signedInVia(t, u, access.MethodPassword)
		if _, err := p.setPassword(t.Context(), pr, wrongPassword, newPassword); !errors.Is(err, account.ErrInvalidCredentials) {
			t.Fatalf("SetPassword with a wrong current password = %v, want ErrInvalidCredentials", err)
		}
		if _, err := p.setPassword(stop.arm(t), pr, goodPassword, newPassword); !errors.Is(err, access.ErrHashBusy) {
			t.Fatalf("SetPassword with its work stopped after the right current password = %v, want access.ErrHashBusy", err)
		}
		stop.disarm()
		if _, found := record(t, p.mem, p.svc, "alice@home", false); found {
			t.Error("the failure record stayed after the right current password verified")
		}
		if !p.verifies(t, u, goodPassword) {
			t.Error("the stopped work replaced the password")
		}
		if n := len(eventsOf(p.events, account.EventPasswordChanged)); n != 0 {
			t.Errorf("EventPasswordChanged = %d, want 0", n)
		}
		for range 2 {
			if _, err := p.setPassword(t.Context(), pr, wrongPassword, newPassword); !errors.Is(err, account.ErrInvalidCredentials) {
				t.Fatalf("a wrong current password after the stopped work = %v, want ErrInvalidCredentials: the verified check did not forgive the failure", err)
			}
		}
	})
	t.Run("replace_totp", func(t *testing.T) {
		t.Parallel()
		stop := &derivationStop{ended: ended}
		f := newSF(t, account.Rules{}, pwOptions{limiter: accountLimitOne, hooks: account.Hooks{WrapHasher: stop.wrap}})
		u := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
		pr := f.sessionPrincipal(t, u, f.now())
		at := f.now()
		f.at.Store(&at) // a step that ends while the test runs moves no expectation
		old := sealTOTP(t, f.mem, f.sealer, u)
		before := storedTOTP(t, f.mem, u)
		e, err := f.svc.BeginTOTP(t.Context(), account.Client{}, pr)
		if err != nil {
			t.Fatalf("BeginTOTP = %v", err)
		}
		fresh := secretOf(t, e)
		in := account.TOTPFinish{Ticket: e.Ticket, Code: codeAt(fresh, f.now()), CurrentCode: codeAt(old, f.now())}
		if _, err := f.svc.FinishTOTP(stop.arm(t), clientAt(1), pr, in); !errors.Is(err, access.ErrHashBusy) {
			t.Fatalf("FinishTOTP with its work stopped after a right current code = %v, want access.ErrHashBusy", err)
		}
		stop.disarm()
		rec := storedTOTP(t, f.mem, u)
		if !rec.CreatedAt.Equal(before.CreatedAt) || rec.LastStep != totp.Step(f.now()) {
			t.Errorf("TOTP after the stopped work = created %v step %d, want the old record at step %d: the current code was not spent alone (RFC 6238 §5.2)", rec.CreatedAt, rec.LastStep, totp.Step(f.now()))
		}
		f.nextStep()
		in = account.TOTPFinish{Ticket: e.Ticket, Code: codeAt(fresh, f.now()), CurrentCode: codeAt(old, f.now())}
		done, err := f.svc.FinishTOTP(t.Context(), clientAt(1), pr, in)
		if err != nil {
			t.Fatalf("FinishTOTP with fresh codes on the kept ticket = %v, want nil", err)
		}
		requireIssued(t, f, u, done.RecoveryCode)
	})
}

// accountLimit is a limiter edit admitting n attempts per account.
func accountLimit(n int) func(*ratelimit.Config) {
	return func(c *ratelimit.Config) { c.Account = ratelimit.Rate{Limit: n, Window: time.Hour} }
}

// storedTOTP is u's TOTP record as s holds it.
func storedTOTP(t testing.TB, s account.Store, u *access.User) access.TOTP {
	t.Helper()
	rec, found, err := accesstest.Direct(s).TOTPByUserID(t.Context(), u.ID)
	if err != nil || !found {
		t.Fatalf("TOTPByUserID = found %v, %v", found, err)
	}
	return rec
}

// storedRecoveryCode is u's recovery code record as s holds it.
func storedRecoveryCode(t testing.TB, s account.Store, u *access.User) access.RecoveryCode {
	t.Helper()
	rc, found, err := accesstest.Direct(s).RecoveryCodeByUserID(t.Context(), u.ID)
	if err != nil || !found {
		t.Fatalf("RecoveryCodeByUserID = found %v, %v", found, err)
	}
	return rc
}
