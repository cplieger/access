package account_test

import (
	"context"
	"errors"
	"regexp"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
)

var epochForm = regexp.MustCompile(`^[0-9a-f]{32}$`)

func storedInstall(t *testing.T, f *fixture) account.Install {
	t.Helper()
	rec, set, err := f.mem.Install(t.Context())
	if err != nil || !set {
		t.Fatalf("Install = (%+v, set %t, %v), want a set record", rec, set, err)
	}
	return rec
}

func mustEpoch(t *testing.T, svc *account.Service) string {
	t.Helper()
	e, err := svc.Epoch(t.Context())
	if err != nil {
		t.Fatalf("Epoch: %v", err)
	}
	return e
}

func TestEpochDrawnAtFirstOpen(t *testing.T) {
	t.Parallel()
	t.Run("first_open", func(t *testing.T) {
		t.Parallel()
		f := newFixture(t, options{})
		rec := storedInstall(t, f)
		if !epochForm.MatchString(rec.Epoch) || rec.KeyID != "" {
			t.Errorf("install record after the first New = %+v, want 32 lowercase hex characters and no KeyID", rec)
		}
		if got := mustEpoch(t, f.svc); got != rec.Epoch {
			t.Errorf("Epoch = %q, want the stored %q", got, rec.Epoch)
		}
	})
	t.Run("restart_keeps_it", func(t *testing.T) {
		t.Parallel()
		f := newFixture(t, options{})
		first := storedInstall(t, f)
		if err := f.svc.Shutdown(t.Context()); err != nil {
			t.Fatalf("Shutdown: %v", err)
		}
		next, err := restart(t, f)
		if err != nil {
			t.Fatalf("New over the same store: %v", err)
		}
		if got := mustEpoch(t, next); got != first.Epoch {
			t.Errorf("Epoch after a restart = %q, want the first %q", got, first.Epoch)
		}
		if rec := storedInstall(t, f); rec != first {
			t.Errorf("install record after a restart = %+v, want %+v unchanged", rec, first)
		}
	})
	t.Run("fresh_store_differs", func(t *testing.T) {
		t.Parallel()
		seen := map[string]bool{}
		for range 8 {
			e := mustEpoch(t, newFixture(t, options{}).svc)
			if seen[e] {
				t.Fatalf("epoch %q drawn twice over fresh stores", e)
			}
			seen[e] = true
		}
	})
}

func TestEpochKeepsRecordedKeyID(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		pre  account.Install
	}{
		{"key_id_only", account.Install{KeyID: "key-1"}},
		{"both", account.Install{Epoch: "epoch-kept", KeyID: "key-2"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			fs := newFaultStore()
			if err := fs.mem.SetInstall(t.Context(), tc.pre); err != nil {
				t.Fatalf("SetInstall: %v", err)
			}
			f := newFixture(t, options{store: fs})
			rec := storedInstall(t, f)
			if rec.KeyID != tc.pre.KeyID {
				t.Errorf("KeyID after New = %q, want %q kept", rec.KeyID, tc.pre.KeyID)
			}
			if want := tc.pre.Epoch; want != "" && rec.Epoch != want {
				t.Errorf("Epoch after New = %q, want the stored %q kept", rec.Epoch, want)
			} else if want == "" && !epochForm.MatchString(rec.Epoch) {
				t.Errorf("Epoch after New = %q, want a drawn epoch of 32 lowercase hex characters", rec.Epoch)
			}
		})
	}
}

// racedInstallStore commits another opener's epoch right after the first
// View, between New's read of the install record and its write.
type racedInstallStore struct {
	account.Store
	raced bool
}

func (s *racedInstallStore) View(ctx context.Context, fn func(account.Tx) error) error {
	err := s.Store.View(ctx, fn)
	if !s.raced {
		s.raced = true
		if werr := s.Update(ctx, func(tx account.Tx) error { return tx.SetInstall(ctx, account.Install{Epoch: "epoch-other"}) }); werr != nil {
			return werr
		}
	}
	return err
}

func TestEpochRacedFirstOpenKeepsOne(t *testing.T) {
	t.Parallel()
	f := newFixture(t, options{})
	cfg := f.cfg
	if err := f.svc.Shutdown(t.Context()); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	cfg.Store = &racedInstallStore{Store: accesstest.NewMemStore()}
	cfg = ownAuthenticator(t, cfg)
	svc, err := account.New(t.Context(), cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { _ = svc.Shutdown(context.Background()) })
	if got := mustEpoch(t, svc); got != "epoch-other" {
		t.Errorf("Epoch = %q, want the epoch the other opener committed first", got)
	}
}

func TestEpochWriteFailureFailsNew(t *testing.T) {
	t.Parallel()
	fs := newFaultStore()
	fs.failCall("SetInstall")
	cfg := newFixture(t, options{}).cfg
	cfg.Store = fs
	cfg = ownAuthenticator(t, cfg)
	svc, err := account.New(t.Context(), cfg)
	if err == nil {
		_ = svc.Shutdown(context.Background())
		t.Fatal("New with a failing SetInstall = nil error, want the store error")
	}
	if !errors.Is(err, access.ErrAuthBackend) {
		t.Errorf("New = %v, want an error matching access.ErrAuthBackend", err)
	}
	if _, set, _ := fs.mem.Install(t.Context()); set {
		t.Error("the failed New left an install record")
	}
}

func TestEpochUnreadable(t *testing.T) {
	t.Parallel()
	t.Run("lost_record", func(t *testing.T) {
		t.Parallel()
		f := newFixture(t, options{})
		if err := f.mem.SetInstall(t.Context(), account.Install{}); err != nil {
			t.Fatalf("SetInstall: %v", err)
		}
		if e, err := f.svc.Epoch(t.Context()); !errors.Is(err, access.ErrAuthBackend) || e != "" {
			t.Errorf("Epoch over a record with no epoch = (%q, %v), want an error matching access.ErrAuthBackend", e, err)
		}
	})
	t.Run("store_error", func(t *testing.T) {
		t.Parallel()
		fs := newFaultStore()
		f := newFixture(t, options{store: fs})
		fs.refuseCall("Install", errFault)
		if e, err := f.svc.Epoch(t.Context()); !errors.Is(err, access.ErrAuthBackend) || e != "" {
			t.Errorf("Epoch over a failing read = (%q, %v), want an error matching access.ErrAuthBackend", e, err)
		}
	})
	t.Run("closed", func(t *testing.T) {
		t.Parallel()
		f := newFixture(t, options{})
		if err := f.svc.Shutdown(t.Context()); err != nil {
			t.Fatalf("Shutdown: %v", err)
		}
		if _, err := f.svc.Epoch(t.Context()); !errors.Is(err, account.ErrServiceClosed) {
			t.Errorf("Epoch after Shutdown = %v, want ErrServiceClosed", err)
		}
	})
}
