package account_test

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/ratelimit"
	"github.com/cplieger/go/core/masked"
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

// TestATemporaryPasswordHasItsOwnTurn: with one guess at a name running and one behind it,
// a further guess is busy, and whoever was given a temporary password gets in.
func TestATemporaryPasswordHasItsOwnTurn(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		goOn := make(chan struct{})
		var first atomic.Bool
		p := newPW(t, pwOptions{rules: func() account.Rules { return account.Rules{HTTPSOrigin: testHTTPSOrigin} }, hooks: account.Hooks{BeforeVerify: func(context.Context) {
			if first.CompareAndSwap(false, true) {
				<-goOn
			}
		}}})
		alice := passwordUser(t, p.mem, p.hasher, "alice@home", goodPassword)
		issued, err := p.svc.SetTemporaryPassword(t.Context(), account.OutOfBand("cli"), alice.ID, account.TemporaryPasswordOptions{})
		if err != nil {
			t.Fatal(err)
		}
		type answer struct {
			err error
			out account.LoginResult
		}
		from := 0
		try := func(password string) <-chan answer {
			from++
			c, ended := clientAt(from), make(chan answer, 1)
			go func() {
				out, err := p.step1(t.Context(), c, "alice@home", password)
				ended <- answer{err, out}
			}()
			synctest.Wait()
			return ended
		}
		runs, waits := try(wrongPassword), try(wrongPassword)
		if got := <-try(wrongPassword); !errors.Is(got.err, access.ErrHashBusy) {
			t.Errorf("a third guess = %v, want access.ErrHashBusy", got.err)
		}
		given := try(issued.Password.Reveal())
		close(goOn)
		got := <-given
		pending(t, got.out, got.err, account.NextSetCredential, access.MethodPassword)
		for _, ended := range []<-chan answer{runs, waits} {
			if got := <-ended; !errors.Is(got.err, account.ErrInvalidCredentials) {
				t.Errorf("a guess = %v, want ErrInvalidCredentials", got.err)
			}
		}
	})
}

// TestOneNameTakesOnePlace: while a new browser's try on a name runs, one more waits a
// second for it, without a permit and without a read, and a third is busy at once, however
// the name is spelled and whether anybody has it. Another name's new browser signs in
// meanwhile, with one place of the share left.
func TestOneNameTakesOnePlace(t *testing.T) {
	t.Parallel()
	for name, spelled := range map[string]string{"alice@home": "ALICE@home", "nobody@home": "nobody@HOME"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				fs, goOn := newFaultStore(), make(chan struct{})
				var first atomic.Bool
				budget, err := access.NewHashBudget(3 * access.HashCost(fastParams)) // two for new browsers
				if err != nil {
					t.Fatal(err)
				}
				p := newPW(t, pwOptions{budget: budget, wait: time.Millisecond, store: fs, hooks: account.Hooks{BeforeVerify: func(context.Context) {
					if first.CompareAndSwap(false, true) {
						<-goOn
					}
				}}})
				for _, has := range []string{"alice@home", "bob@home"} {
					passwordUser(t, p.mem, p.hasher, has, goodPassword)
				}
				from := 0
				try := func(ctx context.Context, name, password string) <-chan error {
					from++
					c, ended := clientAt(from), make(chan error, 1)
					go func() {
						_, err := p.login(ctx, c, name, password)
						ended <- err
					}()
					synctest.Wait()
					return ended
				}
				runs := try(t.Context(), name, wrongPassword)
				before, at := len(fs.recorded()), time.Now()
				waits := try(t.Context(), spelled, wrongPassword)
				if err := <-try(t.Context(), name, wrongPassword); !errors.Is(err, access.ErrHashBusy) || time.Since(at) != 0 {
					t.Errorf("a third try = %v after %v, want access.ErrHashBusy at once", err, time.Since(at))
				}
				if n := len(fs.recorded()) - before; n != 0 {
					t.Errorf("the tries behind the first made %d store calls, want none", n)
				}
				if err := <-try(t.Context(), "bob@home", goodPassword); err != nil {
					t.Errorf("another name meanwhile = %v, want a sign-in", err)
				}
				if err := <-waits; !errors.Is(err, access.ErrHashBusy) || errors.Is(err, context.DeadlineExceeded) || time.Since(at) != time.Second {
					t.Errorf("the second try = %v after %v, want access.ErrHashBusy after a second", err, time.Since(at))
				}
				gone, leave := context.WithCancel(t.Context())
				waits = try(gone, name, wrongPassword)
				leave()
				if err := <-waits; !errors.Is(err, access.ErrHashBusy) || !errors.Is(err, context.Canceled) {
					t.Errorf("a try whose client left = %v, want access.ErrHashBusy and context.Canceled", err)
				}
				waits = try(t.Context(), spelled, wrongPassword)
				close(goOn)
				for what, ended := range map[string]<-chan error{"the first try": runs, "the one that waited for it": waits} {
					if err := <-ended; !errors.Is(err, account.ErrInvalidCredentials) {
						t.Errorf("%s = %v, want ErrInvalidCredentials", what, err)
					}
				}
				release := fillAnonymous(t, p.hasher)
				if err := <-try(t.Context(), name, wrongPassword); !errors.Is(err, access.ErrHashBusy) {
					t.Errorf("with the share full = %v, want access.ErrHashBusy", err)
				}
				release()
				if err := <-try(t.Context(), name, wrongPassword); !errors.Is(err, account.ErrInvalidCredentials) {
					t.Errorf("after that = %v, want ErrInvalidCredentials: the busy try kept the name", err)
				}
				if n := account.GuestNames(p.svc); n != 0 {
					t.Errorf("%d names are kept after their tries, want none", n)
				}
			})
		})
	}
}

// TestKnownBrowserBehindAFullAddress: people at home share one address. Once somebody there
// has filled its window, a browser that an account knows still signs in to it, with both
// steps, and to no other account. Its own wrong passwords fill nobody's window.
func TestKnownBrowserBehindAFullAddress(t *testing.T) {
	t.Parallel()
	home := clientAt(1)
	f := newSF(t, account.Rules{}, pwOptions{limiter: func(c *ratelimit.Config) { c.IP = ratelimit.Rate{Limit: 3, Window: time.Hour} }})
	alice := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
	passwordUser(t, f.mem, f.hasher, "bob@home", goodPassword)
	secret := sealTOTP(t, f.mem, f.sealer, alice)
	known := home
	known.Device = knownCookie(t, f.mem, alice)
	for range 3 {
		if _, err := f.step1(t.Context(), known, "alice@home", wrongPassword); !errors.Is(err, account.ErrInvalidCredentials) {
			t.Fatalf("the known browser's wrong password = %v, want ErrInvalidCredentials", err)
		}
	}
	for i := range 3 {
		if _, err := f.step1(t.Context(), home, "bob@home", wrongPassword); !errors.Is(err, account.ErrInvalidCredentials) {
			t.Fatalf("try %d of a new browser at that address = %v, want ErrInvalidCredentials", i, err)
		}
	}
	for what, try := range map[string]struct {
		c    account.Client
		name string
	}{"a new browser": {home, "alice@home"}, "the known browser with another name": {known, "bob@home"}} {
		if _, err := f.step1(t.Context(), try.c, try.name, goodPassword); !errors.Is(err, ratelimit.ErrRefused) {
			t.Errorf("%s behind the full address = %v, want ratelimit.ErrRefused", what, err)
		}
	}
	out, err := f.step1(t.Context(), known, "alice@home", goodPassword)
	ticket := pending(t, out, err, account.NextSecondFactor, access.MethodTOTP).Ticket
	if in, err := f.svc.SignInWithCode(t.Context(), known, ticket, codeAt(secret, f.now())); err != nil || in.SignedIn.User == nil {
		t.Errorf("its code = %v, want alice signed in", err)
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
		if _, err := completed(f.svc.AcceptInvitePassword(t.Context(), localClient, account.AcceptInvite{Token: inv.Plaintext, Password: masked.NewSecret(goodPassword)})); err != nil {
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
