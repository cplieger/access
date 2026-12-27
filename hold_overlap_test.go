package access

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cplieger/access/internal/failreason"
)

// wantKeyRetiredEnd checks that held ended as a retired previous secret: a
// cause matching ErrHoldEnded and the key refusal for keyID with the reason
// key_retired.
func wantKeyRetiredEnd(t *testing.T, name string, held context.Context, keyID int64) {
	t.Helper()
	wantEnded(t, name, held, ErrInvalidAPIKey)
	var ice *InvalidCredentialError
	cause := context.Cause(held)
	if !errors.As(cause, &ice) || ice.KeyID != keyID || failreason.Of(cause) != failreason.KeyRetired {
		t.Errorf("%s: Cause = %v (reason %q), want the refusal of key %d with reason key_retired", name, cause, failreason.Of(cause), keyID)
	}
}

// TestHoldPreviousSecretEndsAtOverlapDeadline checks rule 2.10's "a rotated
// secret past its overlap" and ASVS 5.0 7.4.1: a hold opened with a rotated
// key's previous secret ends at PreviousUntil, at that instant and from the
// deadline it already holds, with no store read.
func TestHoldPreviousSecretEndsAtOverlapDeadline(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := newChainFixture(t)
		a := mustAuthenticator(t, f.store, Config{})
		rotateKey(t, f.store, f.keyID, f.key, time.Now().Add(10*time.Second))
		held, _ := mustHold(t, a, mustAuthenticate(t, a, bearerRequest(f.key)))
		reads := storeReads(f.store)

		time.Sleep(10*time.Second - time.Nanosecond)
		synctest.Wait()
		wantHeld(t, "just before the overlap's end", held)
		time.Sleep(time.Nanosecond)
		synctest.Wait()
		wantKeyRetiredEnd(t, "at the overlap's end", held, f.keyID)
		if n := storeReads(f.store) - reads; n != 0 {
			t.Errorf("store reads after the hold = %d, want 0", n)
		}
	})
}

// TestHoldPreviousSecretEndsAtFirstUse checks the overlap's other end under
// rule 2.10 and ASVS 5.0 7.4.1: once RecordUse writes the new secret's first
// use, which retires the previous secret, the holds opened with that
// previous secret are ended before RecordUse returns, their places freed
// and their rechecks stopped, and a hold opened with the new secret stays.
// A first use the store fails to write retires nothing and ends nothing.
func TestHoldPreviousSecretEndsAtFirstUse(t *testing.T) {
	t.Parallel()
	t.Run("the recorded first use ends it", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			f := newChainFixture(t)
			a := mustAuthenticator(t, f.store, Config{MaxHolds: 2})
			current := rotateKey(t, f.store, f.keyID, f.key, time.Now().Add(time.Hour))
			previousHeld, _ := mustHold(t, a, mustAuthenticate(t, a, bearerRequest(f.key)))
			currentHeld, releaseCurrent := mustHold(t, a, mustAuthenticate(t, a, bearerRequest(current)))

			p := used(t, a, bearerRequest(current))
			wantKeyRetiredEnd(t, "the previous secret's hold, as RecordUse returns", previousHeld, f.keyID)
			wantHeld(t, "the new secret's hold", currentHeld)
			_, _, release, err := a.Hold(t.Context(), p, admitAll)
			if err != nil {
				t.Fatalf("Hold once the previous secret's place is freed error = %v, want nil", err)
			}
			release()
			releaseCurrent()
			reads := storeReads(f.store)
			time.Sleep(DefaultHoldRecheck)
			synctest.Wait()
			if n := storeReads(f.store) - reads; n != 0 {
				t.Errorf("store reads by the ended hold = %d, want 0", n)
			}
		})
	})
	t.Run("a failed first write ends nothing", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			f := newChainFixture(t)
			a := mustAuthenticator(t, f.store, Config{})
			current := rotateKey(t, f.store, f.keyID, f.key, time.Now().Add(time.Hour))
			previousHeld, _ := mustHold(t, a, mustAuthenticate(t, a, bearerRequest(f.key)))

			p := mustAuthenticate(t, a, bearerRequest(current))
			f.store.writeFails.Store(1)
			if err := a.RecordUse(t.Context(), p); !errors.Is(err, ErrAuthBackend) {
				t.Fatalf("RecordUse with a failing first write = %v, want ErrAuthBackend", err)
			}
			synctest.Wait()
			wantHeld(t, "the previous secret's hold after the failed write", previousHeld)
		})
	})
}
