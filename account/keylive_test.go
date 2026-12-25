package account_test

import (
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
)

// TestKeyLive: security standard rules 3.6 and 3.9. A key verifies while it
// is stored, unexpired and its user exists and is enabled, the checks the
// Authenticator makes in that order, and a rotated key's previous secret
// verifies only through its bounded overlap, until the new secret's first
// use. The read answers the first failed check, the key's user and scopes,
// and nothing of its secret.
func TestKeyLive(t *testing.T) {
	t.Parallel()
	live := func(t *testing.T, w rotWorld, tx account.Tx, id int64) account.KeyLiveness {
		t.Helper()
		got, err := w.f.svc.KeyLive(t.Context(), tx, id)
		if err != nil {
			t.Fatalf("KeyLive(%d) = %v", id, err)
		}
		return got
	}
	want := func(t *testing.T, got, want account.KeyLiveness) {
		t.Helper()
		if got.State != want.State || got.UserID != want.UserID || got.PreviousLive != want.PreviousLive || !slices.Equal(got.Scopes, want.Scopes) {
			t.Errorf("KeyLive = %+v (%s), want %+v (%s)", got, got.State, want, want.State)
		}
	}
	t.Run("live", func(t *testing.T) {
		t.Parallel()
		w := newRotWorld(t, nil)
		want(t, live(t, w, w.f.mem, w.key.Key.ID), account.KeyLiveness{State: account.KeyStateLive, UserID: w.alice.ID, Scopes: []string{"read"}})
		if !w.grants(t, w.key.Plaintext, w.key.Key.ID) {
			t.Error("the Authenticator refuses the key KeyLive answers live")
		}
	})
	t.Run("rotated_inside_overlap", func(t *testing.T) {
		t.Parallel()
		w := newRotWorld(t, nil)
		w.rotate(t)
		want(t, live(t, w, w.f.mem, w.key.Key.ID), account.KeyLiveness{State: account.KeyStateLive, UserID: w.alice.ID, Scopes: []string{"read"}, PreviousLive: true})
	})
	t.Run("rotated_past_overlap", func(t *testing.T) {
		t.Parallel()
		w := newRotWorld(t, nil)
		w.rotate(t)
		w.clock.add(time.Hour)
		want(t, live(t, w, w.f.mem, w.key.Key.ID), account.KeyLiveness{State: account.KeyStateLive, UserID: w.alice.ID, Scopes: []string{"read"}})
	})
	t.Run("rotated_new_secret_used", func(t *testing.T) {
		t.Parallel()
		w := newRotWorld(t, nil)
		rot := w.rotate(t)
		if !w.grants(t, rot.Plaintext, w.key.Key.ID) {
			t.Fatal("the rotated key's new secret does not authenticate")
		}
		want(t, live(t, w, w.f.mem, w.key.Key.ID), account.KeyLiveness{State: account.KeyStateLive, UserID: w.alice.ID, Scopes: []string{"read"}})
	})
	t.Run("expired", func(t *testing.T) {
		t.Parallel()
		w := newRotWorld(t, nil)
		w.rotate(t)
		w.clock.set(w.stored(t, w.alice.ID, w.key.Key.ID).ExpiresAt)
		want(t, live(t, w, w.f.mem, w.key.Key.ID), account.KeyLiveness{State: account.KeyStateExpired, UserID: w.alice.ID, Scopes: []string{"read"}})
	})
	t.Run("missing", func(t *testing.T) {
		t.Parallel()
		w := newRotWorld(t, nil)
		if err := w.f.svc.RevokeAnyAPIKey(t.Context(), account.OutOfBand("admin socket"), w.key.Key.ID); err != nil {
			t.Fatalf("RevokeAnyAPIKey = %v", err)
		}
		for _, id := range []int64{w.key.Key.ID, 0, w.key.Key.ID + 1000} {
			want(t, live(t, w, w.f.mem, id), account.KeyLiveness{State: account.KeyStateMissing})
		}
		if w.grants(t, w.key.Plaintext, w.key.Key.ID) {
			t.Error("the Authenticator grants the key KeyLive answers missing")
		}
	})
	t.Run("owner_disabled", func(t *testing.T) {
		t.Parallel()
		w := newRotWorld(t, nil)
		u := storedUser(t, w.f.mem, w.alice.ID)
		u.Enabled = false
		if err := w.f.mem.UpdateUser(t.Context(), u); err != nil {
			t.Fatalf("UpdateUser: %v", err)
		}
		want(t, live(t, w, w.f.mem, w.key.Key.ID), account.KeyLiveness{State: account.KeyStateOwnerDisabled, UserID: w.alice.ID, Scopes: []string{"read"}})
		if w.grants(t, w.key.Plaintext, w.key.Key.ID) {
			t.Error("the Authenticator grants the key KeyLive answers owner_disabled")
		}
	})
	t.Run("owner_missing", func(t *testing.T) {
		t.Parallel()
		w := newRotWorld(t, nil)
		orphan := access.Key{UserID: w.alice.ID + 1000, KeyHash: access.APIKeyHash("orphan"), Scopes: []string{"write"}}
		if err := w.f.mem.CreateAPIKey(t.Context(), &orphan); err != nil {
			t.Fatalf("CreateAPIKey: %v", err)
		}
		want(t, live(t, w, w.f.mem, orphan.ID), account.KeyLiveness{State: account.KeyStateOwnerMissing, UserID: orphan.UserID, Scopes: []string{"write"}})
	})
	t.Run("in_the_callers_update", func(t *testing.T) {
		t.Parallel()
		w := newRotWorld(t, nil)
		var inside account.KeyLiveness
		err := w.f.mem.Update(t.Context(), func(tx account.Tx) error {
			if err := tx.DeleteAPIKey(t.Context(), access.KeyRef{ID: w.key.Key.ID, UserID: w.alice.ID}); err != nil {
				return err
			}
			inside = live(t, w, tx, w.key.Key.ID)
			return errors.New("roll back")
		})
		if err == nil {
			t.Fatal("Update = nil, want the rollback error")
		}
		want(t, inside, account.KeyLiveness{State: account.KeyStateMissing})
		want(t, live(t, w, w.f.mem, w.key.Key.ID), account.KeyLiveness{State: account.KeyStateLive, UserID: w.alice.ID, Scopes: []string{"read"}})
	})
	t.Run("writes_nothing", func(t *testing.T) {
		t.Parallel()
		w := newRotWorld(t, nil)
		w.fs.resetRecord()
		live(t, w, w.fs, w.key.Key.ID)
		var names []string
		for _, c := range w.fs.recorded() {
			names = append(names, c.name)
		}
		if !slices.Equal(names, []string{"APIKeyByID", "UserByID"}) {
			t.Errorf("KeyLive's store calls = %v, want APIKeyByID then UserByID", names)
		}
	})
	t.Run("store_error", func(t *testing.T) {
		t.Parallel()
		w := newRotWorld(t, nil)
		w.fs.refuseCall("APIKeyByID", errFault)
		if _, err := w.f.svc.KeyLive(t.Context(), w.fs, w.key.Key.ID); !errors.Is(err, errFault) {
			t.Errorf("KeyLive over a failing read = %v, want the store's error", err)
		}
	})
	t.Run("closed", func(t *testing.T) {
		t.Parallel()
		w := newRotWorld(t, nil)
		if err := w.f.svc.Shutdown(t.Context()); err != nil {
			t.Fatalf("Shutdown = %v", err)
		}
		w.fs.resetRecord()
		if _, err := w.f.svc.KeyLive(t.Context(), w.fs, w.key.Key.ID); !errors.Is(err, account.ErrServiceClosed) {
			t.Errorf("KeyLive after Shutdown = %v, want ErrServiceClosed", err)
		}
		if n := len(w.fs.recorded()); n != 0 {
			t.Errorf("KeyLive after Shutdown made %d store calls", n)
		}
	})
	t.Run("scopes_are_a_copy", func(t *testing.T) {
		t.Parallel()
		w := newRotWorld(t, nil)
		got := live(t, w, w.f.mem, w.key.Key.ID)
		if len(got.Scopes) == 0 {
			t.Fatalf("KeyLive = %+v, want the key's scopes", got)
		}
		got.Scopes[0] = "admin"
		if again := live(t, w, w.f.mem, w.key.Key.ID); !slices.Equal(again.Scopes, []string{"read"}) {
			t.Errorf("scopes after editing an answer = %v, want [read]", again.Scopes)
		}
	})
}

// TestKeyLivenessCarriesNoSecret: security standard rule 3.9, a key's
// secret and its hash never leave the store through a read of its state.
func TestKeyLivenessCarriesNoSecret(t *testing.T) {
	t.Parallel()
	forbidden := map[reflect.Type]bool{reflect.TypeFor[access.Hash](): true, reflect.TypeFor[access.Secret](): true}
	for f := range reflect.TypeFor[account.KeyLiveness]().Fields() {
		name := strings.ToLower(f.Name)
		if forbidden[f.Type] || strings.Contains(name, "hash") || strings.Contains(name, "prefix") || strings.Contains(name, "suffix") || strings.Contains(name, "secret") {
			t.Errorf("KeyLiveness.%s (%s) carries a key's secret or its display parts", f.Name, f.Type)
		}
	}
}

func TestKeyStateString(t *testing.T) {
	t.Parallel()
	for s, want := range map[account.KeyState]string{
		account.KeyStateLive: "live", account.KeyStateMissing: "missing", account.KeyStateExpired: "expired",
		account.KeyStateOwnerMissing: "owner_missing", account.KeyStateOwnerDisabled: "owner_disabled",
		0: "KeyState(0)", account.KeyStateOwnerDisabled + 1: "KeyState(6)",
	} {
		if got := s.String(); got != want {
			t.Errorf("KeyState(%d).String() = %q, want %q", int(s), got, want)
		}
	}
}
