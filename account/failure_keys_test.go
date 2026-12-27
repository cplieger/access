package account_test

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
)

// TestFailureKeysMovedOnce: every lock of a store from before user-ID
// failure names survives the upgrade. The first start moves each user's
// records, every counted method in both trust contexts, in one Update with
// its marker; a later start reads the marker alone. A start whose store
// does not confirm the move refuses with a fixed text: a later successful
// start moves the records a failed Update left, or reads the marker of a
// move the store kept despite its error.
func TestFailureKeysMovedOnce(t *testing.T) {
	t.Parallel()
	methods := []access.Method{access.MethodPassword, access.MethodTOTP, access.MethodRecoveryCode}
	lockedAt := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	// upgraded is a store as the release before left it: alice's records
	// under her legacy name, all locked, and no marker.
	upgraded := func(t *testing.T) (*faultStore, *pwFixture, *access.User) {
		t.Helper()
		fs := newFaultStore()
		p := newPW(t, pwOptions{store: fs})
		alice := passwordUser(t, p.mem, p.hasher, "alice@home", goodPassword)
		mustOwner(t, p.mem, "root@home")
		if err := p.mem.DeleteAuthFailure(t.Context(), account.FailureKeysMoved); err != nil {
			t.Fatalf("DeleteAuthFailure(marker): %v", err)
		}
		legacy := account.LegacyFailureName(p.svc, "alice@home")
		for _, m := range methods {
			for _, trusted := range []bool{false, true} {
				rec := account.FailureCount{Name: legacy, Method: m, Trusted: trusted, Count: account.FailureCap, Locked: true, LockedAt: lockedAt}
				if err := p.mem.PutAuthFailure(t.Context(), rec); err != nil {
					t.Fatalf("PutAuthFailure: %v", err)
				}
			}
		}
		return fs, p, alice
	}
	start := func(t *testing.T, p *pwFixture) (*account.Service, error) {
		t.Helper()
		svc, err := account.New(t.Context(), otherProcess(t, p.cfg))
		if err == nil {
			t.Cleanup(func() { _ = svc.Shutdown(context.Background()) })
		}
		return svc, err
	}
	// held reports which of alice's records sit under name: locked as they
	// were, absent, or changed.
	held := func(t *testing.T, p *pwFixture, name string) (locked, absent int) {
		t.Helper()
		for _, m := range methods {
			for _, trusted := range []bool{false, true} {
				rec, found, err := p.mem.AuthFailure(t.Context(), account.FailureRef{Name: name, Method: m, Trusted: trusted})
				switch {
				case err != nil:
					t.Fatalf("AuthFailure: %v", err)
				case !found:
					absent++
				case rec.Locked && rec.Count == account.FailureCap && rec.LockedAt.Equal(lockedAt):
					locked++
				default:
					t.Errorf("%s %s trusted=%t = %+v, want the lock as it was", name, m, trusted, rec)
				}
			}
		}
		return locked, absent
	}
	marked := func(t *testing.T, p *pwFixture) bool {
		t.Helper()
		_, found, err := p.mem.AuthFailure(t.Context(), account.FailureKeysMoved)
		if err != nil {
			t.Fatalf("AuthFailure(marker): %v", err)
		}
		return found
	}

	t.Run("locked_before_is_locked_after", func(t *testing.T) {
		t.Parallel()
		_, p, _ := upgraded(t)
		legacy := account.LegacyFailureName(p.svc, "alice@home")
		next, err := start(t, p)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		if locked, _ := held(t, p, account.FailureName(next, "alice@home")); locked != 6 {
			t.Errorf("locks under alice's ID name after the upgrade = %d, want all 6 (3 methods, 2 trust contexts)", locked)
		}
		if _, absent := held(t, p, legacy); absent != 6 {
			t.Errorf("records left under the legacy name = %d, want none", 6-absent)
		}
		if !marked(t, p) {
			t.Error("no marker after the move")
		}
		if _, err := completed(next.PasswordLogin(t.Context(), localClient, account.Credentials{Username: "alice@home", Password: access.NewSecret(goodPassword)})); !errors.Is(err, account.ErrInvalidCredentials) {
			t.Errorf("PasswordLogin with the right password after the upgrade = %v, want ErrInvalidCredentials: the lock holds", err)
		}
	})
	t.Run("a_later_start_moves_nothing", func(t *testing.T) {
		t.Parallel()
		_, p, _ := upgraded(t)
		if _, err := start(t, p); err != nil {
			t.Fatalf("first New: %v", err)
		}
		late := account.FailureCount{Name: account.LegacyFailureName(p.svc, "alice@home"), Method: access.MethodPassword, Count: 1}
		if err := p.mem.PutAuthFailure(t.Context(), late); err != nil {
			t.Fatalf("PutAuthFailure: %v", err)
		}
		moved := account.FailureRef{Name: account.FailureName(p.svc, "alice@home"), Method: access.MethodPassword}
		if err := p.mem.DeleteAuthFailure(t.Context(), moved); err != nil {
			t.Fatalf("DeleteAuthFailure: %v", err)
		}
		if _, err := start(t, p); err != nil {
			t.Fatalf("second New: %v", err)
		}
		if rec, found, err := p.mem.AuthFailure(t.Context(), moved); err != nil || found {
			t.Errorf("alice's password record after a second start = %+v, %t, %v; want none: a start with the marker moves no legacy record written after it", rec, found, err)
		}
	})
	t.Run("a_failed_move_refuses_and_keeps_the_store", func(t *testing.T) {
		t.Parallel()
		fs, p, alice := upgraded(t)
		legacy := account.LegacyFailureName(p.svc, "alice@home")
		fs.failCallNth("PutAuthFailure", 3)
		_, err := start(t, p)
		if !errors.Is(err, account.ErrFailureMoveUnconfirmed) || !errors.Is(err, access.ErrAuthBackend) {
			t.Fatalf("New with a failing write = %v, want ErrFailureMoveUnconfirmed and ErrAuthBackend", err)
		}
		for _, leak := range []string{"alice@home", strconv.FormatInt(alice.ID, 10), legacy} {
			if strings.Contains(err.Error(), leak) {
				t.Errorf("refusal %q names %q", err, leak)
			}
		}
		if locked, _ := held(t, p, legacy); locked != 6 {
			t.Errorf("legacy locks after the failed move = %d, want all 6 kept", locked)
		}
		if locked, _ := held(t, p, account.FailureName(p.svc, "alice@home")); locked != 0 {
			t.Errorf("ID-name locks after the failed move = %d, want none: a half move", locked)
		}
		if marked(t, p) {
			t.Error("marker written by a failed move")
		}
		next, err := start(t, p)
		if err != nil {
			t.Fatalf("New after the store recovers: %v", err)
		}
		if locked, _ := held(t, p, account.FailureName(next, "alice@home")); locked != 6 {
			t.Errorf("locks under alice's ID name after the retry = %d, want 6", locked)
		}
	})
	t.Run("a_move_the_store_kept_after_an_error_is_read_back", func(t *testing.T) {
		t.Parallel()
		fs, p, _ := upgraded(t)
		legacy := account.LegacyFailureName(p.svc, "alice@home")
		fs.failAfterApplyOf("PutAuthFailure")
		_, err := start(t, p)
		if !errors.Is(err, account.ErrFailureMoveUnconfirmed) || !errors.Is(err, access.ErrAuthBackend) {
			t.Fatalf("New whose store kept the move and then failed = %v, want ErrFailureMoveUnconfirmed and ErrAuthBackend", err)
		}
		if refusal := "account: could not confirm the move of the failure records"; !strings.Contains(err.Error(), refusal) {
			t.Errorf("refusal %q, want it to say %q: the store kept the move, so no text may say it did not happen", err, refusal)
		}
		if !marked(t, p) {
			t.Fatal("no marker: the store did not keep the move, so the case tests nothing")
		}
		if locked, _ := held(t, p, account.FailureName(p.svc, "alice@home")); locked != 6 {
			t.Errorf("locks under alice's ID name after the kept move = %d, want all 6", locked)
		}
		next, err := start(t, p)
		if err != nil {
			t.Fatalf("New after the store recovers: %v", err)
		}
		if locked, _ := held(t, p, account.FailureName(next, "alice@home")); locked != 6 {
			t.Errorf("locks under alice's ID name after the restart = %d, want all 6", locked)
		}
		if _, absent := held(t, p, legacy); absent != 6 {
			t.Errorf("records left under the legacy name = %d, want none", 6-absent)
		}
		if _, err := completed(next.PasswordLogin(t.Context(), localClient, account.Credentials{Username: "alice@home", Password: access.NewSecret(goodPassword)})); !errors.Is(err, account.ErrInvalidCredentials) {
			t.Errorf("PasswordLogin with the right password after the restart = %v, want ErrInvalidCredentials: the lock holds", err)
		}
	})
	// A store error that carries a context error while New's context is
	// live is the store's own failure.
	t.Run("a_store_error_carrying_a_context_error_is_a_backend_failure", func(t *testing.T) {
		t.Parallel()
		fs, p, _ := upgraded(t)
		legacy := account.LegacyFailureName(p.svc, "alice@home")
		fs.refuseCall("PutAuthFailure", fmt.Errorf("store: record %s: %w", legacy, errors.Join(context.Canceled, errFault)))
		_, err := start(t, p)
		if !errors.Is(err, account.ErrFailureMoveUnconfirmed) || !errors.Is(err, access.ErrAuthBackend) || errors.Is(err, context.Canceled) {
			t.Fatalf("New whose store failed with a context error inside = %v, want ErrFailureMoveUnconfirmed and ErrAuthBackend, no context error", err)
		}
	})
	ended := map[error]func(t *testing.T) context.Context{
		context.Canceled: func(t *testing.T) context.Context {
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			return ctx
		},
		context.DeadlineExceeded: func(t *testing.T) context.Context {
			ctx, cancel := context.WithDeadline(t.Context(), time.Unix(0, 0))
			t.Cleanup(cancel)
			return ctx
		},
	}
	for cause, ctxOf := range ended {
		t.Run("a_move_the_context_ended_answers_"+strings.ReplaceAll(cause.Error(), " ", "_"), func(t *testing.T) {
			t.Parallel()
			fs, p, _ := upgraded(t)
			legacy := account.LegacyFailureName(p.svc, "alice@home")
			fs.refuseCall("PutAuthFailure", fmt.Errorf("store: record %s: %w", legacy, errFault))
			_, err := account.New(ctxOf(t), otherProcess(t, p.cfg))
			if !errors.Is(err, account.ErrFailureMoveUnconfirmed) || !errors.Is(err, cause) || errors.Is(err, access.ErrAuthBackend) {
				t.Fatalf("New whose context ended (%v) = %v, want ErrFailureMoveUnconfirmed with that cause and no backend failure", cause, err)
			}
			if strings.Contains(err.Error(), legacy) {
				t.Errorf("refusal %q quotes the store text", err)
			}
			if locked, _ := held(t, p, legacy); locked != 6 {
				t.Errorf("legacy locks after the ended move = %d, want all 6 kept", locked)
			}
		})
	}
}
