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
)

// fillAnonymous takes h's anonymous share until it refuses and returns the
// release of every permit it took.
func fillAnonymous(t *testing.T, h *access.Hasher) func() {
	t.Helper()
	var held []*access.HashPermit
	release := func() {
		for _, permit := range held {
			permit.Release()
		}
	}
	for {
		permit, err := h.ReserveAnonymous(t.Context())
		if errors.Is(err, access.ErrHashBusy) {
			break
		}
		if err != nil {
			release()
			t.Fatalf("ReserveAnonymous: %v", err)
		}
		held = append(held, permit)
		if len(held) > 64 {
			release()
			t.Fatal("the anonymous share never filled")
		}
	}
	if len(held) == 0 {
		t.Fatal("the anonymous share admitted nothing")
	}
	return release
}

// TestAnonymousShareRefusesBeforeLookup: with the anonymous share full, a
// new device's sign-in answers access.ErrHashBusy before the typed name's
// user read, alike for an unknown name, a user's name and a name whose
// account window is full, and charges no limiter window.
func TestAnonymousShareRefusesBeforeLookup(t *testing.T) {
	t.Parallel()
	fs := newFaultStore()
	p := newPW(t, pwOptions{store: fs, wait: time.Millisecond, limiter: func(c *ratelimit.Config) {
		c.IP = ratelimit.Rate{Limit: 1, Window: time.Hour}
		c.Account = ratelimit.Rate{Limit: 1, Window: time.Hour}
	}})
	passwordUser(t, p.mem, p.hasher, "alice@home", goodPassword)
	passwordUser(t, p.mem, p.hasher, "carol@home", goodPassword)
	if _, err := p.login(t.Context(), clientAt(9), "carol@home", wrongPassword); !errors.Is(err, account.ErrInvalidCredentials) {
		t.Fatalf("carol's first wrong password = %v, want ErrInvalidCredentials", err)
	}
	release := fillAnonymous(t, p.hasher)
	before, reserved := len(fs.recorded()), p.counted.reserved.Load()
	for _, name := range []string{"nobody", "alice@home", "carol@home"} {
		if _, err := p.login(t.Context(), clientAt(0), name, wrongPassword); !errors.Is(err, access.ErrHashBusy) {
			t.Errorf("%s with the anonymous share full = %v, want access.ErrHashBusy", name, err)
		}
	}
	for _, c := range fs.recorded()[before:] {
		t.Errorf("store call %s while the anonymous share was full, want none", c.name)
	}
	if n := p.counted.reserved.Load() - reserved; n != 0 {
		t.Errorf("permits reserved by refused attempts = %d, want none", n)
	}
	release()
	if _, err := p.login(t.Context(), clientAt(0), "alice@home", wrongPassword); !errors.Is(err, account.ErrInvalidCredentials) {
		t.Errorf("the IP's first attempt with the share free = %v, want ErrInvalidCredentials: a refused attempt charged its window", err)
	}
	if n := p.counted.anonymous.Load(); n < 2 {
		t.Errorf("anonymous permits = %d, want carol's and alice's counted attempts in the anonymous share", n)
	}
}

// TestOneNameTakesOnePlace: while a new browser's try on a name runs, the next one on that
// name, spelled another way too, waits and holds nothing: it reads nothing, and is busy
// when its wait ends. Another name's new browser signs in meanwhile, also with one place
// of the share left.
func TestOneNameTakesOnePlace(t *testing.T) {
	t.Parallel()
	fs, running, goOn := newFaultStore(), make(chan struct{}), make(chan struct{})
	var first atomic.Bool
	budget, err := access.NewHashBudget(3 * access.HashCost(fastParams)) // two for new browsers
	if err != nil {
		t.Fatal(err)
	}
	p := newPW(t, pwOptions{budget: budget, wait: time.Millisecond, options: options{store: fs, hooks: account.Hooks{BeforeVerify: func(context.Context) {
		if first.CompareAndSwap(false, true) {
			close(running)
			<-goOn
		}
	}}}})
	for _, name := range []string{"alice@home", "bob@home"} {
		passwordUser(t, p.mem, p.hasher, name, goodPassword)
	}
	try := func(ctx context.Context, from int, name, password string) <-chan error {
		ended := make(chan error, 1)
		go func() {
			_, err := p.login(ctx, clientAt(from), name, password)
			ended <- err
		}()
		return ended
	}
	stuck := try(t.Context(), 1, "alice@home", wrongPassword)
	<-running
	before := len(fs.recorded())
	short, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	second, third := try(short, 2, "alice@home", goodPassword), try(short, 3, "ALICE@home", goodPassword)
	for _, ended := range []<-chan error{second, third} {
		if err := <-ended; !errors.Is(err, access.ErrHashBusy) {
			t.Errorf("a try whose wait for the name ended = %v, want access.ErrHashBusy", err)
		}
	}
	if n := len(fs.recorded()) - before; n != 0 {
		t.Errorf("the waiting tries made %d store calls, want none", n)
	}
	next := try(t.Context(), 4, "alice@home", goodPassword)
	if err := <-try(t.Context(), 5, "bob@home", goodPassword); err != nil {
		t.Errorf("another name meanwhile = %v, want a sign-in", err)
	}
	close(goOn)
	if err := <-stuck; !errors.Is(err, account.ErrInvalidCredentials) {
		t.Errorf("the first try = %v, want ErrInvalidCredentials", err)
	}
	if err := <-next; err != nil {
		t.Errorf("the try that waited = %v, want a sign-in", err)
	}
	release := fillAnonymous(t, p.hasher)
	if err := <-try(t.Context(), 6, "alice@home", goodPassword); !errors.Is(err, access.ErrHashBusy) {
		t.Errorf("with the share full = %v, want access.ErrHashBusy", err)
	}
	release()
	if err := <-try(t.Context(), 7, "alice@home", goodPassword); err != nil {
		t.Errorf("after the share was full = %v, want a sign-in: the busy try kept the name", err)
	}
}

// TestProtectedLoginDuringAnonymousSaturation: the anonymous share full
// refuses a new device, never a browser KnownBrowser admits, which verifies
// in the protected share.
func TestProtectedLoginDuringAnonymousSaturation(t *testing.T) {
	t.Parallel()
	p := newPW(t, pwOptions{wait: time.Millisecond})
	passwordUser(t, p.mem, p.hasher, "alice@home", goodPassword)
	known := localClient
	known.Device = p.deviceCookie(t, localClient, "alice@home", goodPassword)
	release := fillAnonymous(t, p.hasher)
	defer release()
	if _, err := p.login(t.Context(), clientAt(1), "alice@home", goodPassword); !errors.Is(err, access.ErrHashBusy) {
		t.Errorf("a new device with the anonymous share full = %v, want access.ErrHashBusy", err)
	}
	if _, err := p.login(t.Context(), known, "alice@home", wrongPassword); !errors.Is(err, account.ErrInvalidCredentials) {
		t.Errorf("the known browser's wrong password = %v, want ErrInvalidCredentials", err)
	}
	if _, err := p.login(t.Context(), known, "alice@home", goodPassword); err != nil {
		t.Errorf("the known browser with the anonymous share full = %v, want a sign-in", err)
	}
}

// TestOneBrowserCannotDrainProtectedShare: a known browser reaches the protected
// share its window's limit of times; the rest of its tries go on as a new
// browser's, in the anonymous share. With that share held full, each of the rest
// is busy, and another known browser still signs in.
func TestOneBrowserCannotDrainProtectedShare(t *testing.T) {
	t.Parallel()
	const tries, limit = 24, 3
	p := newPW(t, pwOptions{limiter: func(c *ratelimit.Config) { c.Known = ratelimit.Rate{Limit: limit, Window: time.Hour} }})
	alice := passwordUser(t, p.mem, p.hasher, "alice@home", goodPassword)
	c, other := clientAt(100), clientAt(200)
	c.Device, other.Device = knownCookie(t, p.mem, alice), knownCookie(t, p.mem, alice)
	reserved, anonymous := p.counted.reserved.Load(), p.counted.anonymous.Load()
	for i := range limit {
		if _, err := p.login(t.Context(), c, "alice@home", wrongPassword); !errors.Is(err, account.ErrInvalidCredentials) {
			t.Fatalf("try %d within the window = %v, want ErrInvalidCredentials", i, err)
		}
	}
	release := fillAnonymous(t, p.hasher)
	for i := range tries - limit {
		c.Peer = clientAt(101 + i).Peer
		if _, err := p.login(t.Context(), c, "alice@home", wrongPassword); !errors.Is(err, access.ErrHashBusy) {
			t.Errorf("try %d past the window with the anonymous share full = %v, want access.ErrHashBusy", i, err)
		}
	}
	_, otherErr := p.login(t.Context(), other, "alice@home", goodPassword)
	release()
	if otherErr != nil {
		t.Errorf("another known browser with the anonymous share full = %v, want a sign-in", otherErr)
	}
	if n := (p.counted.reserved.Load() - reserved) - (p.counted.anonymous.Load() - anonymous); n != limit+1 {
		t.Errorf("protected permits = %d, want %d: the first browser's limit and the other's one", n, limit+1)
	}
}

// TestUnprovedCreationHashesAnonymously: a public registration and a setup
// no setup token guards hash in the anonymous share, refused at once when
// it is full, while an invite acceptance, which its token backs, still
// hashes in the protected share.
func TestUnprovedCreationHashesAnonymously(t *testing.T) {
	t.Parallel()
	t.Run("registration_busy_invite_hashes", func(t *testing.T) {
		t.Parallel()
		f, owner := inviteWorld(t, regRules(account.RegistrationOpen, false))
		inv := f.invite(t, owner, userRights)
		release := fillAnonymous(t, f.hasher)
		if _, err := f.svc.RegisterPassword(t.Context(), localClient, newcomer("stranger@home")); !errors.Is(err, access.ErrHashBusy) {
			t.Errorf("registration with the anonymous share full = %v, want access.ErrHashBusy", err)
		}
		if _, err := completed(f.svc.AcceptInvitePassword(t.Context(), localClient, account.AcceptInvite{Token: inv.Plaintext, Password: access.NewSecret(goodPassword)})); err != nil {
			t.Errorf("invite acceptance with the anonymous share full = %v, want a sign-in", err)
		}
		release()
		if out, err := f.svc.RegisterPassword(t.Context(), localClient, newcomer("stranger@home")); err != nil || (out.SignedIn.User == nil && out.Waiting == nil) {
			t.Errorf("registration with the share free = %+v, %v; want the account", out, err)
		}
	})
	t.Run("tokenless_setup_busy", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, regRules(account.RegistrationOpen, false), pwOptions{})
		release := fillAnonymous(t, f.hasher)
		if _, err := completed(f.svc.SetupWithPassword(t.Context(), localClient, setupIn("owner@home"))); !errors.Is(err, access.ErrHashBusy) {
			t.Errorf("tokenless setup with the anonymous share full = %v, want access.ErrHashBusy", err)
		}
		release()
		if _, err := completed(f.svc.SetupWithPassword(t.Context(), localClient, setupIn("owner@home"))); err != nil {
			t.Errorf("tokenless setup with the share free = %v, want the owner signed in", err)
		}
	})
}

// TestAnonymousPermitReleasedOnPanic: a store read that panics after a new
// device's anonymous permit was taken, recovered above the Service, leaves
// that permit returned, so the whole anonymous share is free again.
func TestAnonymousPermitReleasedOnPanic(t *testing.T) {
	t.Parallel()
	fs := newFaultStore()
	p := newPW(t, pwOptions{store: fs})
	fs.onRead(func(name string) {
		if name == "UserByUsername" {
			panic("test: the store panics")
		}
	})
	func() {
		defer func() { _ = recover() }()
		_, _ = p.login(t.Context(), clientAt(0), "alice@home", wrongPassword)
	}()
	fs.onRead(nil)
	if n := p.counted.anonymous.Load(); n != 1 {
		t.Fatalf("anonymous permits the sign-in took = %d, want 1", n)
	}
	var held []*access.HashPermit
	defer func() {
		for _, permit := range held {
			permit.Release()
		}
	}()
	for len(held) <= 64 {
		permit, err := p.hasher.ReserveAnonymous(t.Context())
		if err != nil {
			break
		}
		held = append(held, permit)
	}
	if want := fixtureShares - 1; len(held) != want { // one share is the reserve
		t.Errorf("anonymous permits free after the panic = %d, want %d: the panicking sign-in kept its permit", len(held), want)
	}
}

// TestBackedWorkWithAnonymousShareFull: hash work a check backs runs in the
// protected share, so it goes on while the anonymous share is full: a
// session's first and changed password, its step-up, a recovery code
// replaced on a verified proof, and an operator's temporary password.
func TestBackedWorkWithAnonymousShareFull(t *testing.T) {
	t.Parallel()
	f := newSF(t, account.Rules{}, pwOptions{})
	fresh := passwordUser(t, f.mem, nil, "fresh", "")
	alice := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
	carol := passwordUser(t, f.mem, f.hasher, "carol@home", goodPassword)
	bob := passwordUser(t, f.mem, f.hasher, "bob@home", goodPassword)
	secret := sealTOTP(t, f.mem, f.sealer, bob)
	storeRecoveryCode(t, f.mem, bob)
	release := fillAnonymous(t, f.hasher)
	defer release()
	if _, err := f.setPassword(t.Context(), f.sessionPrincipal(t, fresh, f.now()), "", newPassword); err != nil {
		t.Errorf("a first password = %v, want it set", err)
	}
	if _, err := f.setPassword(t.Context(), f.sessionPrincipal(t, alice, f.now()), goodPassword, newPassword); err != nil {
		t.Errorf("a changed password = %v, want it set", err)
	}
	if _, err := f.stepUp(t.Context(), localClient, f.sessionPrincipal(t, carol, f.now()), goodPassword); err != nil {
		t.Errorf("a step-up = %v, want the session rotated", err)
	}
	if _, err := f.svc.RegenerateRecoveryCode(t.Context(), clientAt(1), f.sessionPrincipal(t, bob, f.now()), account.ProofCode(codeAt(secret, f.now()))); err != nil {
		t.Errorf("a recovery code replaced on a right code = %v, want the new code", err)
	}
	if _, err := f.svc.SetTemporaryPassword(t.Context(), account.OutOfBand("cli"), carol.ID, account.TemporaryPasswordOptions{}); err != nil {
		t.Errorf("an operator's temporary password = %v, want it issued", err)
	}
}
