//go:build darwin || dragonfly || freebsd || illumos || linux || netbsd || openbsd

package account_test

import (
	"bytes"
	"context"
	"errors"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/oidc"
	"github.com/cplieger/access/totp"
	"github.com/cplieger/go/masked"
	"github.com/cplieger/go/sealed/v2"
)

// newKeyFile opens a key file under t.TempDir and creates its first key, as
// an app's first start does (go/sealed's docs/key-file.md, "Opening and
// creating").
func newKeyFile(t testing.TB) *sealed.KeyFile {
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

// rotateKeys runs rotate-key with hooks and answers its exit and streams.
func rotateKeys(t testing.TB, keys *sealed.KeyFile, hooks map[string]sealed.ResealHook) (exit int, stdout, stderr string) {
	t.Helper()
	var out, errOut bytes.Buffer
	exit = sealed.RunRotateKey(t.Context(), sealed.RotateInput{KeyFile: keys, Hooks: hooks}, nil, &out, &errOut)
	return exit, out.String(), errOut.String()
}

// rotatedUnder rotates keys with a holder that keeps nothing, so every value
// sealed on keys.Sealer() before it opens only under the previous key.
func rotatedUnder(t testing.TB, keys *sealed.KeyFile) {
	t.Helper()
	none := sealed.ResealHook{
		Pending: func(context.Context, sealed.ResealInput) (sealed.ResealPending, error) {
			return sealed.ResealPending{}, nil
		},
		Reseal: func(context.Context, sealed.ResealInput) (int, error) { return 0, nil },
	}
	if exit, _, stderr := rotateKeys(t, keys, map[string]sealed.ResealHook{"test.none": none}); exit != 0 {
		t.Fatalf("rotate-key = %d, %s", exit, stderr)
	}
}

func liveInput(keys *sealed.KeyFile) sealed.ResealInput {
	return sealed.ResealInput{Sealer: keys.Sealer(), Before: keys.Sealer()}
}

// go/sealed's docs/rotation.md, "The order of a rotation" and "The re-seal
// hook": rotate-key with access's hook re-seals every TOTP secret and the
// failure key under the new key, a second Reseal answers 0, and the retire
// with access's count removes the previous key; failure counts and codes
// hold across both (the standard's rules 1.17 and 7.5).
func TestRotateKeyResealsAccessValues(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		keys := newKeyFile(t)
		f := newSFSealed(t, keys.Sealer(), account.Rules{}, pwOptions{})
		passwordOwner(t, f.pwFixture, "root")
		alice := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
		secret := sealTOTP(t, f.mem, f.sealer, alice)
		passwordUser(t, f.mem, f.hasher, "bob", goodPassword)
		f.failN(t, localClient, "bob", 3)
		bobName := account.FailureName(f.svc, "bob")
		if err := f.svc.Shutdown(t.Context()); err != nil {
			t.Fatalf("Shutdown: %v", err)
		}

		hook := account.ResealHook(f.mem)
		exit, stdout, stderr := rotateKeys(t, keys, map[string]sealed.ResealHook{account.HolderName: hook})
		if exit != 0 || !strings.Contains(stdout, "hook access.accounts: re-sealed 2") {
			t.Fatalf("rotate-key = %d\n%s%s; want 0 and access.accounts re-sealing 2", exit, stdout, stderr)
		}
		if n, err := hook.Reseal(t.Context(), liveInput(keys)); n != 0 || err != nil {
			t.Errorf("a second Reseal = %d, %v; want 0", n, err)
		}
		if p, err := hook.Pending(t.Context(), liveInput(keys)); p.Stale != 0 || len(p.Unopenable) != 0 || err != nil {
			t.Errorf("Pending after the rotation = %+v, %v; want nothing", p, err)
		}

		time.Sleep(time.Second)
		retire := sealed.RetireInput{KeyFile: keys, Pending: map[string]sealed.PendingCount{account.HolderName: account.PendingCount(f.mem)}}
		if _, err := sealed.RetireKey(t.Context(), retire); err != nil {
			t.Fatalf("RetireKey = %v", err)
		}
		if ids := keys.Sealer().KeyIDs(); ids.Previous != "" {
			t.Fatalf("the key file after the retire holds %+v, want the new key alone", ids)
		}

		again, err := account.New(t.Context(), otherProcess(t, f.cfg))
		if err != nil {
			t.Fatalf("New after the retire: %v", err)
		}
		t.Cleanup(func() { _ = again.Shutdown(context.Background()) })
		if got := account.FailureName(again, "bob"); got != bobName {
			t.Errorf("FailureName after the retire = %s, want %s: counts reset", got, bobName)
		}
		if rec, found := record(t, f.mem, again, "bob", false); !found || rec.Count != 3 {
			t.Errorf("bob's record after the retire = %+v, %t; want count 3", rec, found)
		}
		out, err := again.PasswordLogin(t.Context(), clientAt(1), account.Credentials{Username: "alice", Password: masked.NewSecret(goodPassword)})
		ticket := pending(t, out, err, account.NextSecondFactor, access.MethodTOTP).Ticket
		if _, err := completed(again.SignInWithCode(t.Context(), clientAt(1), ticket, codeNow(secret))); err != nil {
			t.Errorf("alice's code after the retire = %v, want a session", err)
		}
	})
}

// go/sealed's docs/rotation.md, "The re-seal hook": Pending names a value
// that opens under no key by a reference the operator clears, never the
// value, and rotate-key refuses before rotating (exit 1, ErrUnopenable).
func TestHolderNamesAnUnopenableRecord(t *testing.T) {
	t.Parallel()
	keys := newKeyFile(t)
	f := newSFSealed(t, keys.Sealer(), account.Rules{}, pwOptions{})
	carol := passwordUser(t, f.mem, f.hasher, "carol", goodPassword)
	sealTOTP(t, f.mem, sealed.NewEphemeral(), carol)
	rec, _ := totpRecord(t, f.mem, carol.ID)
	ref := "totp/" + strconv.FormatInt(carol.ID, 10)

	hook := account.ResealHook(f.mem)
	p, err := hook.Pending(t.Context(), liveInput(keys))
	if err != nil || p.Stale != 0 || !slices.Equal(p.Unopenable, []string{ref}) {
		t.Errorf("Pending = %+v, %v; want %s unopenable alone", p, err, ref)
	}
	exit, stdout, stderr := rotateKeys(t, keys, map[string]sealed.ResealHook{account.HolderName: hook})
	if exit != 1 || !strings.Contains(stderr, "rotate-key: ErrUnopenable") || !strings.Contains(stderr, strconv.Quote(ref)) {
		t.Errorf("rotate-key = %d\n%s%s; want 1, ErrUnopenable naming %q", exit, stdout, stderr, ref)
	}
	if strings.Contains(stdout+stderr, rec.Sealed) {
		t.Error("rotate-key printed the sealed value")
	}
}

// go/sealed's docs/rotation.md, "The re-seal hook": Reseal seals again each
// value that needs the previous key and only those, under its own purpose,
// and counts each once: a current record is left as it is, an unopenable
// one stays, and one deleted since the page was read is skipped.
func TestResealHookResealsOnlyStaleValues(t *testing.T) {
	t.Parallel()
	keys := newKeyFile(t)
	fs := newFaultStore()
	f := newSFSealed(t, keys.Sealer(), account.Rules{}, pwOptions{store: fs})
	users := make([]*access.User, 4)
	for i, name := range []string{"aold", "bcurrent", "clost", "dgone"} {
		users[i] = passwordUser(t, f.mem, f.hasher, name, goodPassword)
	}
	oldSecret := sealTOTP(t, f.mem, f.sealer, users[0])
	rec, _ := totpRecord(t, f.mem, users[0].ID)
	rec.LastStep = 42
	if err := f.mem.SetTOTP(t.Context(), rec); err != nil {
		t.Fatalf("SetTOTP: %v", err)
	}
	sealTOTP(t, f.mem, sealed.NewEphemeral(), users[2])
	sealTOTP(t, f.mem, f.sealer, users[3])
	rotatedUnder(t, keys)
	sealTOTP(t, f.mem, f.sealer, users[1])
	current, _ := totpRecord(t, f.mem, users[1].ID)
	var once sync.Once
	fs.onUpdate(func(ctx context.Context, _ int) {
		once.Do(func() {
			if err := f.mem.Update(ctx, func(tx account.Tx) error { return tx.DeleteTOTP(ctx, users[3].ID) }); err != nil {
				t.Errorf("DeleteTOTP: %v", err)
			}
		})
	})

	hook := account.ResealHook(fs)
	if n, err := hook.Reseal(t.Context(), liveInput(keys)); n != 2 || err != nil {
		t.Fatalf("Reseal = %d, %v; want 2, the old record and the failure key", n, err)
	}
	after, _ := totpRecord(t, f.mem, users[0].ID)
	opened, cur, err := keys.Sealer().OpenAtRest(totpPurpose(users[0].ID), after.Sealed)
	if err != nil || !cur || !bytes.Equal(opened, oldSecret) || after.LastStep != 42 {
		t.Errorf("the re-sealed record opens as %v, %t, %v with LastStep %d; want the secret under the current key, LastStep 42", opened, cur, err, after.LastStep)
	}
	if kept, _ := totpRecord(t, f.mem, users[1].ID); kept.Sealed != current.Sealed {
		t.Error("a record under the current key was rewritten")
	}
	if _, found := totpRecord(t, f.mem, users[3].ID); found {
		t.Error("Reseal wrote back a record deleted since its page was read")
	}
	if n, err := hook.Reseal(t.Context(), liveInput(keys)); n != 0 || err != nil {
		t.Errorf("a second Reseal = %d, %v; want 0", n, err)
	}
	ref := "totp/" + strconv.FormatInt(users[2].ID, 10)
	if p, err := hook.Pending(t.Context(), liveInput(keys)); p.Stale != 0 || !slices.Equal(p.Unopenable, []string{ref}) || err != nil {
		t.Errorf("Pending after Reseal = %+v, %v; want %s unopenable alone", p, err, ref)
	}
}

// Reseal pages the TOTP records in MaxSweepBatch pages, so a store holding
// more than one page is walked whole.
func TestResealHookWalksEveryPage(t *testing.T) {
	t.Parallel()
	keys := newKeyFile(t)
	f := newSFSealed(t, keys.Sealer(), account.Rules{}, pwOptions{})
	n := account.MaxSweepBatch + 1
	for id := int64(1); id <= int64(n); id++ {
		v, err := keys.Sealer().SealAtRest(totpPurpose(id), totp.NewSecret())
		if err != nil {
			t.Fatalf("SealAtRest: %v", err)
		}
		if err := f.mem.SetTOTP(t.Context(), access.TOTP{UserID: id, Sealed: v, CreatedAt: time.Now()}); err != nil {
			t.Fatalf("SetTOTP: %v", err)
		}
	}
	rotatedUnder(t, keys)
	if c, err := account.PendingCount(f.mem)(t.Context(), liveInput(keys)); c != n+1 || err != nil {
		t.Errorf("PendingCount over two pages = %d, %v; want %d", c, err, n+1)
	}
	if got, err := account.ResealHook(f.mem).Reseal(t.Context(), liveInput(keys)); got != n+1 || err != nil {
		t.Errorf("Reseal over two pages = %d, %v; want %d", got, err, n+1)
	}
}

// A store error stops Reseal with the count so far, so rotate-key reports
// the hook failed and a second run resumes (go/sealed's docs/rotation.md,
// "Exit codes", exit 5).
func TestResealHookStopsAtAStoreError(t *testing.T) {
	t.Parallel()
	keys := newKeyFile(t)
	fs := newFaultStore()
	f := newSFSealed(t, keys.Sealer(), account.Rules{}, pwOptions{store: fs})
	for _, name := range []string{"a", "b", "c"} {
		sealTOTP(t, f.mem, f.sealer, passwordUser(t, f.mem, f.hasher, name, goodPassword))
	}
	rotatedUnder(t, keys)
	fs.failCallNth("SetTOTP", 2)
	if n, err := account.ResealHook(fs).Reseal(t.Context(), liveInput(keys)); n != 1 || err == nil {
		t.Errorf("Reseal with the second write failing = %d, %v; want 1 and the store's error", n, err)
	}
}

// Reseal re-reads each record in the Update that writes it, so a LastStep a
// sign-in commits after the page was read is kept and a used code stays
// used (RFC 6238 section 5.2).
func TestResealHookKeepsAConcurrentLastStep(t *testing.T) {
	t.Parallel()
	keys := newKeyFile(t)
	fs := newFaultStore()
	f := newSFSealed(t, keys.Sealer(), account.Rules{}, pwOptions{store: fs})
	u := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
	secret := sealTOTP(t, f.mem, f.sealer, u)
	rotatedUnder(t, keys)
	ticket := again(t, f, clientAt(1))
	type walk struct{}
	var once sync.Once
	var minted int64
	fs.onUpdate(func(ctx context.Context, _ int) {
		if ctx.Value(walk{}) == nil {
			return
		}
		once.Do(func() {
			minted = totp.Step(time.Now())
			if _, err := f.svc.SignInWithCode(t.Context(), clientAt(1), ticket, totp.Code(secret, minted)); err != nil {
				t.Errorf("the sign-in during the walk = %v", err)
			}
		})
	})
	if _, err := account.ResealHook(fs).Reseal(context.WithValue(t.Context(), walk{}, true), liveInput(keys)); err != nil {
		t.Fatalf("Reseal = %v", err)
	}
	if minted == 0 {
		t.Fatal("Reseal ran no Update during the walk")
	}
	rec, _ := totpRecord(t, f.mem, u.ID)
	if rec.LastStep != minted {
		t.Errorf("LastStep after the walk = %d, want the sign-in's %d: a used code would match again", rec.LastStep, minted)
	}
	if _, cur, err := keys.Sealer().OpenAtRest(totpPurpose(u.ID), rec.Sealed); err != nil || !cur {
		t.Errorf("the record after the walk opens as %t, %v; want it under the current key", cur, err)
	}
}

// The standard's rule 7.5 and go/sealed's README, "Values": the device
// cookie's key is derived from the key file's current key and holds no
// previous key, so after rotate-key every trusted device is untrusted until
// its next sign-in issues a new cookie.
func TestRotateKeyUntrustsDevices(t *testing.T) {
	t.Parallel()
	keys := newKeyFile(t)
	f := newSFSealed(t, keys.Sealer(), account.Rules{}, pwOptions{})
	passwordOwner(t, f.pwFixture, "root")
	passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
	cookie := f.deviceCookie(t, localClient, "alice", goodPassword)
	deviceOf(t, f.svc, "alice", cookie)
	if err := f.svc.Shutdown(t.Context()); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	if exit, _, stderr := rotateKeys(t, keys, map[string]sealed.ResealHook{account.HolderName: account.ResealHook(f.mem)}); exit != 0 {
		t.Fatalf("rotate-key = %d, %s", exit, stderr)
	}
	after, err := account.New(t.Context(), otherProcess(t, f.cfg))
	if err != nil {
		t.Fatalf("New after the rotation: %v", err)
	}
	t.Cleanup(func() { _ = after.Shutdown(context.Background()) })
	untrusted(t, after, "alice", cookie)
	c := localClient
	c.Device = cookie
	in, err := completed(after.PasswordLogin(t.Context(), c, account.Credentials{Username: "alice", Password: masked.NewSecret(goodPassword)}))
	if err != nil {
		t.Fatalf("the sign-in after the rotation = %v", err)
	}
	deviceOf(t, after, "alice", in.DeviceCookie)
}

// go/sealed's docs/rotation.md: after rotate-key a Sealer from Derive holds
// only the new key, so a list cursor sealed before it no longer opens and
// the list is read again from its first page; a closed key file answers a
// cursor read the backend error.
func TestRotateKeyRefusesCursors(t *testing.T) {
	t.Parallel()
	keys := newKeyFile(t)
	f := newSFSealed(t, keys.Sealer(), account.Rules{}, pwOptions{})
	root := passwordOwner(t, f.pwFixture, "root")
	passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
	p := f.sessionPrincipal(t, root, time.Now())
	first, err := f.svc.Users(t.Context(), p, account.UserFilter{}, account.PageRequest{Limit: 1})
	if err != nil || first.NextCursor == "" {
		t.Fatalf("Users = %v, %v; want a next cursor", first.Items, err)
	}
	rotatedUnder(t, keys)
	next := account.PageRequest{Cursor: first.NextCursor, Limit: 1}
	if _, err := f.svc.Users(t.Context(), p, account.UserFilter{}, next); !errors.Is(err, account.ErrCursorInvalid) {
		t.Errorf("a cursor from before rotate-key = %v, want ErrCursorInvalid", err)
	}
	if _, err := f.svc.Users(t.Context(), p, account.UserFilter{}, account.PageRequest{Limit: 1}); err != nil {
		t.Errorf("the first page after rotate-key = %v", err)
	}
	if err := keys.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	for name, req := range map[string]account.PageRequest{"first_page": {Limit: 1}, "next_page": next} {
		if _, err := f.svc.Users(t.Context(), p, account.UserFilter{}, req); !errors.Is(err, access.ErrAuthBackend) || errors.Is(err, account.ErrCursorInvalid) {
			t.Errorf("%s with the key file closed = %v, want the backend error", name, err)
		}
	}
}

// go/sealed's docs/key-file.md: a closed key file's Sealer, and every Sealer
// derived from it, answers ErrNoKey. A request that must open a value then
// answers the backend error, never a refused credential or an unusable
// factor; a sign-in that committed its session keeps it without a new
// device cookie and logs one ERROR.
func TestClosedKeyFileAnswersBackend(t *testing.T) {
	t.Parallel()
	keys := newKeyFile(t)
	f := newSFSealed(t, keys.Sealer(), account.Rules{}, pwOptions{})
	passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
	bob := passwordUser(t, f.mem, f.hasher, "bob", goodPassword)
	secret := sealTOTP(t, f.mem, f.sealer, bob)
	cookie := f.deviceCookie(t, localClient, "alice", goodPassword)
	out, err := f.step1(t.Context(), clientAt(1), "bob", goodPassword)
	ticket := pending(t, out, err, account.NextSecondFactor, access.MethodTOTP).Ticket
	if err := keys.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	t.Run("a_presented_device_cookie", func(t *testing.T) {
		c := localClient
		c.Device = cookie
		if _, err := f.login(t.Context(), c, "alice", goodPassword); !errors.Is(err, access.ErrAuthBackend) {
			t.Errorf("a sign-in presenting a device cookie = %v, want ErrAuthBackend", err)
		}
	})
	t.Run("a_totp_code", func(t *testing.T) {
		_, err := f.svc.SignInWithCode(t.Context(), clientAt(1), ticket, codeNow(secret))
		if !errors.Is(err, access.ErrAuthBackend) || errors.Is(err, account.ErrSecondFactorUnavailable) {
			t.Errorf("a code sign-in = %v, want ErrAuthBackend", err)
		}
	})
	t.Run("a_sign_in_with_no_cookie", func(t *testing.T) {
		in, err := f.login(t.Context(), localClient, "alice", goodPassword)
		if err != nil || in.Token.IsZero() || !in.DeviceCookie.IsZero() {
			t.Fatalf("the sign-in = token zero %t, device cookie zero %t, %v; want a session and no device cookie", in.Token.IsZero(), in.DeviceCookie.IsZero(), err)
		}
		if n := f.logs.CountMsg("no device cookie issued"); n != 1 {
			t.Errorf("%d ERROR logs naming the missing device cookie, want 1", n)
		}
	})
}

// The standard's rule 7.5 and go/sealed's README, "Values": the flow and
// pending cookies' keys are derived from the key file's current key and hold
// no previous key, so a flow or pending link begun before rotate-key is
// refused after it, while one begun before a restart with no rotation
// finishes.
func TestRotateKeyRestartsFlows(t *testing.T) {
	t.Parallel()
	keys := newKeyFile(t)
	rig := newOIDCRig(t, accesstest.IdPOptions{})
	f := newOIDCFixture(t, rig, pwOptions{edit: func(c *account.Config) { c.Sealer = keys.Sealer() }})
	restarted, rotated := f.signInFlow(t), f.signInFlow(t)
	pendingCookie := pendingOf(t, f.svc, rig.identity())
	restart := func(t *testing.T) *account.Service {
		t.Helper()
		s, err := account.New(t.Context(), otherProcess(t, f.cfg))
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		return s
	}
	if err := f.svc.Shutdown(t.Context()); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	again := restart(t)
	if _, err := complete(t, again, localClient, restarted); err != nil {
		t.Errorf("a flow begun before a restart with no rotation = %v, want it finished", err)
	}
	pendingView(t, again, localClient, pendingCookie)
	if err := again.Shutdown(t.Context()); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	if exit, _, stderr := rotateKeys(t, keys, map[string]sealed.ResealHook{account.HolderName: account.ResealHook(f.mem)}); exit != 0 {
		t.Fatalf("rotate-key = %d, %s", exit, stderr)
	}
	after := restart(t)
	t.Cleanup(func() { _ = after.Shutdown(context.Background()) })
	if _, err := complete(t, after, localClient, rotated); !errors.Is(err, access.ErrOIDCFlowInvalid) {
		t.Errorf("a flow begun before rotate-key = %v, want ErrOIDCFlowInvalid", err)
	}
	if _, err := after.PendingOIDC(localClient, pendingRequest(t.Context(), pendingCookie)); !errors.Is(err, account.ErrNotFound) {
		t.Errorf("a pending link set before rotate-key = %v, want ErrNotFound", err)
	}
}

// go/sealed's docs/key-file.md: a closed key file's Sealer, and every Sealer
// derived from it, answers ErrNoKey, so a single sign-on begin, callback or
// pending read then answers the backend error, never a refused
// configuration, flow or link.
func TestClosedKeyFileAnswersUnavailable(t *testing.T) {
	t.Parallel()
	keys := newKeyFile(t)
	rig := newOIDCRig(t, accesstest.IdPOptions{})
	f := newOIDCFixture(t, rig, pwOptions{edit: func(c *account.Config) { c.Sealer = keys.Sealer() }})
	begun := f.signInFlow(t)
	pendingCookie := pendingOf(t, f.svc, rig.identity())
	if err := keys.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if _, err := f.svc.OIDCStart(startClient, httptest.NewRecorder(), startRequest(t), "/home"); !errors.Is(err, access.ErrAuthBackend) || errors.Is(err, oidc.ErrConfigInvalid) {
		t.Errorf("OIDCStart = %v, want ErrAuthBackend", err)
	}
	if _, err := complete(t, f.svc, localClient, begun); !errors.Is(err, access.ErrAuthBackend) || errors.Is(err, access.ErrOIDCFlowInvalid) {
		t.Errorf("OIDCFinish = %v, want ErrAuthBackend", err)
	}
	if _, err := f.svc.PendingOIDC(localClient, pendingRequest(t.Context(), pendingCookie)); !errors.Is(err, access.ErrAuthBackend) {
		t.Errorf("PendingOIDC = %v, want ErrAuthBackend", err)
	}
}
