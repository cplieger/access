package account_test

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
)

// uncomparableStore is a Store whose dynamic value no map can key.
type uncomparableStore struct {
	account.Store
	tags []string
}

// requireInUse checks New refused a Store value a live Service holds.
func requireInUse(t *testing.T, svc *account.Service, err error) {
	t.Helper()
	if svc != nil {
		_ = svc.Shutdown(context.Background())
		t.Error("New over a Store a live Service holds returned a Service, want nil")
	}
	if !errors.Is(err, account.ErrStoreInUse) || !strings.Contains(err.Error(), "every listener") {
		t.Errorf("New over a Store a live Service holds = %v, want ErrStoreInUse naming one Service on every listener", err)
	}
}

// bbolt's Open locks its file, so a second open of one database waits for
// the first to close instead of running beside it. A Service holds the
// owed cancellations of temporary passwords sent over plain HTTP (store
// contract rule 10, NIST SP 800-63B-4 §3.1.1.2) and the name locks, so New
// admits one live Service per Store value, until its Shutdown returns.
func TestOneServicePerStore(t *testing.T) {
	t.Parallel()
	const other = 999 // a user whose live ticket fills the list
	// owing is a plain-HTTP Service whose pending sign-ins are full, after
	// a plain entry of alice's temporary password whose cancellation and
	// its settlement both failed, so the Service owes it.
	owing := func(t *testing.T) (*sfFixture, *faultStore, *access.User, string) {
		t.Helper()
		fs := newFaultStore()
		f := newSF(t, account.Rules{}, pwOptions{store: fs, posture: access.PosturePerRequest})
		root := mustOwner(t, f.mem, "root")
		alice := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
		secret := issueTemp(t, f, account.OutOfBand("cli"), alice)
		cache := account.PendingOf(f.svc)
		cache.SetMax(account.PurposeSignIn, 1)
		mustPut(t, cache, account.PurposeSignIn, access.User{ID: other, Username: root.Username}, time.Now())
		fs.failCalls("DeleteTemporaryPassword", 2)
		if _, err := f.step1(t.Context(), plain(localClient), "alice", secret); !errors.Is(err, access.ErrAuthBackend) {
			t.Fatalf("a plain entry whose cancellation and settlement fail = %v, want access.ErrAuthBackend", err)
		}
		return f, fs, alice, secret
	}
	// The refusal comes before any store call, so a second Service neither
	// trims the log nor sweeps the failure records under the live one.
	t.Run("second_live_refused", func(t *testing.T) {
		t.Parallel()
		fs := newFaultStore()
		f := newFixture(t, options{store: fs})
		cfg := ownAuthenticator(t, f.cfg)
		fs.resetRecord()
		svc, err := account.New(t.Context(), cfg)
		requireInUse(t, svc, err)
		if calls := fs.recorded(); len(calls) != 0 {
			t.Errorf("the refused New made %d store calls, the first %s; want none", len(calls), calls[0].name)
		}
		if _, err := f.svc.State(t.Context(), localClient); err != nil {
			t.Errorf("the live Service after the refusal: State = %v, want nil", err)
		}
	})
	// A plain and an HTTPS listener mount the one Service: the second
	// listener's own New is refused, and the secret the Service owes stays
	// refused over HTTPS.
	t.Run("two_listeners_one_service", func(t *testing.T) {
		t.Parallel()
		f, _, alice, secret := owing(t)
		second, err := account.New(t.Context(), ownAuthenticator(t, f.cfg))
		if second != nil {
			t.Cleanup(func() { _ = second.Shutdown(context.Background()) })
			out, lerr := second.PasswordLogin(t.Context(), localClient, account.Credentials{Username: "alice", Password: access.NewSecret(secret)})
			t.Errorf("a second Service over the store started; its HTTPS entry of the secret the first owes = ticket %t, %v; want New refused", out.Pending != nil, lerr)
		}
		requireInUse(t, nil, err)
		refusedAsExposed(t, f.pwFixture, alice, secret)
	})
	// A Store value backs a New again once Shutdown returns, nil or the
	// error of a deadline that ended its settlement.
	t.Run("after_shutdown", func(t *testing.T) {
		t.Parallel()
		f := newFixture(t, options{})
		if err := f.svc.Shutdown(t.Context()); err != nil {
			t.Fatalf("Shutdown = %v", err)
		}
		if _, err := restartOver(t, f.cfg); err != nil {
			t.Errorf("New after Shutdown = %v, want a Service", err)
		}
	})
	t.Run("after_shutdown_deadline", func(t *testing.T) {
		t.Parallel()
		f, fs, _, _ := owing(t)
		fs.failCalls("DeleteTemporaryPassword", 1<<20)
		ctx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
		defer cancel()
		if err := f.svc.Shutdown(ctx); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("Shutdown while every cancellation fails = %v, want context.DeadlineExceeded", err)
		}
		fs.failCalls("DeleteTemporaryPassword", 0)
		if _, err := restartOver(t, f.cfg); err != nil {
			t.Errorf("New after a Shutdown its deadline ended = %v, want a Service", err)
		}
	})
	// A repeated Shutdown of a stopped Service leaves the claim of the
	// Service that replaced it.
	t.Run("repeated_shutdown_keeps_claim", func(t *testing.T) {
		t.Parallel()
		f := newFixture(t, options{})
		if err := f.svc.Shutdown(t.Context()); err != nil {
			t.Fatalf("Shutdown = %v", err)
		}
		if _, err := restartOver(t, f.cfg); err != nil {
			t.Fatalf("New after Shutdown = %v", err)
		}
		if err := f.svc.Shutdown(t.Context()); err != nil {
			t.Fatalf("a second Shutdown = %v", err)
		}
		svc, err := account.New(t.Context(), ownAuthenticator(t, f.cfg))
		requireInUse(t, svc, err)
	})
	// A New refused after its claim frees the Store: here its
	// Authenticator keeps the stopped Service as its one revoker.
	t.Run("failed_new_releases", func(t *testing.T) {
		t.Parallel()
		f := newFixture(t, options{})
		if err := f.svc.Shutdown(t.Context()); err != nil {
			t.Fatalf("Shutdown = %v", err)
		}
		svc, err := account.New(t.Context(), f.cfg)
		if svc != nil || err == nil || !strings.Contains(err.Error(), "revoker") {
			t.Fatalf("New over an Authenticator that has a revoker = %v, %v; want the revoker refusal", svc, err)
		}
		if _, err := restartOver(t, f.cfg); err != nil {
			t.Errorf("New after a New refused past its claim = %v, want a Service", err)
		}
	})
	t.Run("concurrent_news", func(t *testing.T) {
		t.Parallel()
		f := newFixture(t, options{})
		if err := f.svc.Shutdown(t.Context()); err != nil {
			t.Fatalf("Shutdown = %v", err)
		}
		cfgs := make([]account.Config, 8)
		for i := range cfgs {
			cfgs[i] = ownAuthenticator(t, f.cfg)
		}
		var (
			mu      sync.Mutex
			started []*account.Service
			inUse   int
			wg      sync.WaitGroup
		)
		for _, cfg := range cfgs {
			wg.Go(func() {
				svc, err := account.New(t.Context(), cfg)
				mu.Lock()
				defer mu.Unlock()
				switch {
				case err == nil:
					started = append(started, svc)
				case errors.Is(err, account.ErrStoreInUse):
					inUse++
				default:
					t.Errorf("a concurrent New = %v, want a Service or ErrStoreInUse", err)
				}
			})
		}
		wg.Wait()
		for _, svc := range started {
			t.Cleanup(func() { _ = svc.Shutdown(context.Background()) })
		}
		if len(started) != 1 || inUse != len(cfgs)-1 {
			t.Errorf("%d concurrent News over one Store: %d started, %d ErrStoreInUse; want 1 and %d", len(cfgs), len(started), inUse, len(cfgs)-1)
		}
	})
	// New keys on the Store value, and cannot tell that two values reach
	// the same records: that is the one-process rule's.
	t.Run("another_store_value_starts", func(t *testing.T) {
		t.Parallel()
		f := newFixture(t, options{})
		svc, err := account.New(t.Context(), otherProcess(t, f.cfg))
		if err != nil {
			t.Fatalf("New over another Store value = %v, want a Service", err)
		}
		t.Cleanup(func() { _ = svc.Shutdown(context.Background()) })
	})
	t.Run("not_comparable", func(t *testing.T) {
		t.Parallel()
		f := newFixture(t, options{})
		cfg := ownAuthenticator(t, f.cfg)
		cfg.Store = uncomparableStore{Store: f.cfg.Store, tags: []string{"replica"}}
		var (
			svc *account.Service
			err error
		)
		func() {
			defer func() {
				if v := recover(); v != nil {
					t.Fatalf("New over a Store no map can key panicked: %v", v)
				}
			}()
			svc, err = account.New(t.Context(), cfg)
		}()
		if svc != nil {
			_ = svc.Shutdown(context.Background())
			t.Error("New over a Store no map can key returned a Service, want nil")
		}
		if err == nil || !strings.Contains(err.Error(), "Config.Store") || !strings.Contains(err.Error(), "not comparable") {
			t.Errorf("New over a Store no map can key = %v, want an error naming Config.Store as not comparable", err)
		}
	})
}

// restartOver is New over cfg.Store with an Authenticator of its own, as an
// app restarting in its process builds it, shut down at cleanup.
func restartOver(t *testing.T, cfg account.Config) (*account.Service, error) {
	t.Helper()
	svc, err := account.New(t.Context(), ownAuthenticator(t, cfg))
	if err == nil {
		t.Cleanup(func() { _ = svc.Shutdown(context.Background()) })
	}
	return svc, err
}
