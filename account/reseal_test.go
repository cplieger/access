package account_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/totp"
	"github.com/cplieger/go/core/sealed"
)

// newKeyFile is a key file with one key, in a folder of its own.
func newKeyFile(t *testing.T) *sealed.KeyFile {
	t.Helper()
	keys, err := sealed.OpenKeyFile(t.Context(), filepath.Join(t.TempDir(), "keys", "sealing.key"))
	if err != nil {
		t.Fatalf("OpenKeyFile: %v", err)
	}
	t.Cleanup(func() { _ = keys.Close() })
	if err := keys.Create(t.Context()); err != nil {
		t.Fatalf("Create: %v", err)
	}
	return keys
}

// changeKey runs the command that changes the key, and answers its exit code.
func changeKey(t *testing.T, keys *sealed.KeyFile, hook sealed.ResealHook) int {
	t.Helper()
	return sealed.RunRotateKey(t.Context(), sealed.RotateInput{KeyFile: keys, Hooks: map[string]sealed.ResealHook{"access": hook}}, nil, io.Discard, io.Discard)
}

// idle is a hook of somebody who keeps nothing, so a change under it leaves
// everything sealed under the key before.
func idle() sealed.ResealHook {
	return sealed.ResealHook{
		Pending: func(context.Context, sealed.ResealInput) (sealed.ResealPending, error) {
			return sealed.ResealPending{}, nil
		},
		Reseal: func(context.Context, sealed.ResealInput) (int, error) { return 0, nil },
	}
}

// NIST SP 800-57 Part 1 Rev. 5 section 5.3.4: what a key protected is protected
// anew before the key goes. Every authenticator app works on under the new key.
func TestResealHook(t *testing.T) {
	t.Parallel()
	fs, keys := newFaultStore(), newKeyFile(t)
	f := newSFSealed(t, keys.Sealer(), account.Rules{}, pwOptions{store: fs})
	alice, lost, gone := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword), passwordUser(t, f.mem, f.hasher, "lost@home", goodPassword), passwordUser(t, f.mem, f.hasher, "gone@home", goodPassword)
	secret := sealTOTP(t, f.mem, keys.Sealer(), alice)
	rec, _ := totpRecord(t, f.mem, alice.ID)
	rec.LastStep = 42
	if err := f.mem.SetTOTP(t.Context(), rec); err != nil {
		t.Fatal(err)
	}
	sealTOTP(t, f.mem, sealed.NewEphemeral(), lost)
	sealTOTP(t, f.mem, keys.Sealer(), gone)
	hook, count := account.ResealHook(fs), account.PendingCount(fs)
	in := sealed.ResealInput{Sealer: keys.Sealer(), Before: keys.Sealer()}
	pending := func(stale int) {
		t.Helper()
		p, err := hook.Pending(t.Context(), in)
		if want := []string{"access/totp/" + strconv.FormatInt(lost.ID, 10)}; err != nil || p.Stale != stale || !slices.Equal(p.Unopenable, want) {
			t.Errorf("Pending = %+v, %v; want %d to seal again and %q", p, err, stale, want)
		}
		if n, err := count(t.Context(), in); err != nil || n != stale {
			t.Errorf("PendingCount = %d, %v; want %d", n, err, stale)
		}
	}
	pending(0)
	changeKey(t, keys, idle())
	pending(2)

	var once sync.Once
	fs.onUpdate(func(ctx context.Context, _ int) {
		once.Do(func() {
			if err := f.mem.Update(ctx, func(tx account.Tx) error { return tx.DeleteTOTP(ctx, gone.ID) }); err != nil {
				t.Errorf("DeleteTOTP: %v", err)
			}
		})
	})
	if n, err := hook.Reseal(t.Context(), in); err != nil || n != 1 {
		t.Fatalf("Reseal = %d, %v; want 1, with one gone meanwhile", n, err)
	}
	pending(0)
	after, _ := totpRecord(t, f.mem, alice.ID)
	opened, current, err := keys.Sealer().OpenAtRest(sealed.Purpose("access/totp:"+strconv.FormatInt(alice.ID, 10)), after.Sealed)
	if err != nil || !current || !bytes.Equal(opened, secret) || after.LastStep != 42 {
		t.Errorf("alice's record opens as %v, current %t, %v with the step %d; want her secret under the new key and the step 42", opened, current, err, after.LastStep)
	}
	if n, err := hook.Reseal(t.Context(), in); err != nil || n != 0 {
		t.Errorf("a second Reseal = %d, %v; want nothing to do", n, err)
	}
	if now, _ := totpRecord(t, f.mem, alice.ID); now.Sealed != after.Sealed {
		t.Error("a record under the new key was written again")
	}
	if _, err := hook.Pending(t.Context(), sealed.ResealInput{}); !errors.Is(err, sealed.ErrNoKey) {
		t.Errorf("Pending without a key = %v, want sealed.ErrNoKey", err)
	}
	if n, err := hook.Reseal(t.Context(), sealed.ResealInput{}); !errors.Is(err, sealed.ErrNoKey) || n != 0 {
		t.Errorf("Reseal without a key = %d, %v; want sealed.ErrNoKey", n, err)
	}
}

// The command ends well once everything is sealed again, over more than a page.
func TestAChangeOfTheKey(t *testing.T) {
	t.Parallel()
	keys := newKeyFile(t)
	f := newSFSealed(t, keys.Sealer(), account.Rules{}, pwOptions{})
	for id := int64(1); id <= account.MaxSweepBatch+1; id++ {
		value, err := keys.Sealer().SealAtRest(sealed.Purpose("access/totp:"+strconv.FormatInt(id, 10)), totp.NewSecret())
		if err != nil {
			t.Fatalf("SealAtRest: %v", err)
		}
		if err := f.mem.SetTOTP(t.Context(), access.TOTP{UserID: id, Sealed: value, CreatedAt: time.Now()}); err != nil {
			t.Fatalf("SetTOTP: %v", err)
		}
	}
	if code := changeKey(t, keys, account.ResealHook(f.mem)); code != 0 {
		t.Errorf("the command ended with %d, want 0", code)
	}
	if n, err := account.PendingCount(f.mem)(t.Context(), sealed.ResealInput{Sealer: keys.Sealer()}); err != nil || n != 0 {
		t.Errorf("PendingCount after it = %d, %v; want 0", n, err)
	}
}

// A write that fails ends the walk, and says for whom.
func TestResealStopsAtAStoreError(t *testing.T) {
	t.Parallel()
	fs, keys := newFaultStore(), newKeyFile(t)
	f := newSFSealed(t, keys.Sealer(), account.Rules{}, pwOptions{store: fs})
	for _, name := range []string{"a@home", "b@home", "c@home"} {
		sealTOTP(t, f.mem, keys.Sealer(), passwordUser(t, f.mem, f.hasher, name, goodPassword))
	}
	changeKey(t, keys, idle())
	fs.failCallNth("SetTOTP", 2)
	if n, err := account.ResealHook(fs).Reseal(t.Context(), sealed.ResealInput{Sealer: keys.Sealer()}); err == nil || n != 1 {
		t.Errorf("Reseal with the second write failing = %d, %v; want 1 and the error", n, err)
	}
}

// A code that somebody used during the walk stays used.
func TestResealKeepsASpentStep(t *testing.T) {
	t.Parallel()
	fs, keys := newFaultStore(), newKeyFile(t)
	f := newSFSealed(t, keys.Sealer(), account.Rules{}, pwOptions{store: fs})
	u := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
	secret := sealTOTP(t, f.mem, keys.Sealer(), u)
	ticket := again(t, f, clientAt(1))
	changeKey(t, keys, idle())
	type walk struct{}
	var once sync.Once
	var spent int64
	fs.onUpdate(func(ctx context.Context, _ int) {
		if ctx.Value(walk{}) == nil {
			return
		}
		once.Do(func() {
			spent = totp.Step(time.Now())
			if _, err := f.svc.SignInWithCode(t.Context(), clientAt(1), ticket, totp.Code(secret, spent)); err != nil {
				t.Errorf("the sign-in during the walk = %v", err)
			}
		})
	})
	if n, err := account.ResealHook(fs).Reseal(context.WithValue(t.Context(), walk{}, true), sealed.ResealInput{Sealer: keys.Sealer()}); err != nil || n != 0 {
		t.Fatalf("Reseal = %d, %v; want nothing left to do, since the sign-in has sealed it", n, err)
	}
	if rec, _ := totpRecord(t, f.mem, u.ID); spent == 0 || rec.LastStep != spent {
		t.Errorf("the step after the walk is %d, want the sign-in's %d: a used code would match again", rec.LastStep, spent)
	}
}
