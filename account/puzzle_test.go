package account_test

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/ratelimit"
)

// newPuzzle is an app whose sign-in page solves tasks, with alice@home.
func newPuzzle(t *testing.T, o pwOptions) (*pwFixture, *access.User) {
	t.Helper()
	edit := o.edit
	o.edit = func(c *account.Config) {
		c.Puzzle = true
		if edit != nil {
			edit(c)
		}
	}
	f := newPW(t, o)
	return f, passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
}

func (p *pwFixture) proved(t *testing.T, c account.Client, name, pw string) (account.SignedIn, error) {
	t.Helper()
	task, err := p.svc.SignInTask(t.Context(), c)
	if err != nil {
		t.Fatalf("SignInTask: %v", err)
	}
	return completed(p.svc.PasswordLogin(t.Context(), c, account.Credentials{Username: name, Password: access.NewSecret(pw), Proof: access.NewSecret(accesstest.SolveTask(t, task))}))
}

func (p *pwFixture) asksProof(t *testing.T, c account.Client, name, pw, when string) {
	t.Helper()
	if out, err := p.login(t.Context(), c, name, pw); !errors.Is(err, access.ErrProofRequired) {
		t.Errorf("%s a try on %s = %+v, %v; want ErrProofRequired", when, name, out, err)
	}
}

// TestTheFourthTryNeedsAProof, the same for a name that somebody has and one that nobody
// has, and the right password too.
func TestTheFourthTryNeedsAProof(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"alice@home", "nobody@home"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f, _ := newPuzzle(t, pwOptions{})
			for i := range 3 {
				f.failN(t, clientAt(i), name, 1)
			}
			f.asksProof(t, clientAt(9), name, goodPassword, "after three wrong tries")
			if _, err := f.proved(t, clientAt(9), name, wrongPassword); !errors.Is(err, account.ErrInvalidCredentials) {
				t.Errorf("a wrong password with a proof = %v, want ErrInvalidCredentials", err)
			}
		})
	}
}

func TestAProofLetsARightPasswordIn(t *testing.T) {
	t.Parallel()
	f, _ := newPuzzle(t, pwOptions{})
	c := clientAt(1)
	f.failN(t, c, "alice@home", 3)
	f.asksProof(t, c, "alice@home", goodPassword, "after three wrong tries")
	in, err := f.proved(t, c, "alice@home", goodPassword)
	if err != nil {
		t.Fatalf("the right password with a proof = %v, want a session", err)
	}
	known := c
	known.Device = in.DeviceCookie
	f.failN(t, known, "alice@home", 1)
	if _, err := f.login(t.Context(), known, "alice@home", goodPassword); err != nil {
		t.Errorf("their browser, without a proof = %v, want a session", err)
	}
	f.asksProof(t, c, "alice@home", goodPassword, "on a browser without the cookie")
}

// TestOneProofIsOneTry, also when nothing asked for it.
func TestOneProofIsOneTry(t *testing.T) {
	t.Parallel()
	f, _ := newPuzzle(t, pwOptions{})
	c := clientAt(1)
	task, err := f.svc.SignInTask(t.Context(), c)
	if err != nil {
		t.Fatal(err)
	}
	proof := accesstest.SolveTask(t, task)
	try := func(name, proof string) error {
		_, err := completed(f.svc.PasswordLogin(t.Context(), c, account.Credentials{Username: name, Password: access.NewSecret(wrongPassword), Proof: access.NewSecret(proof)}))
		return err
	}
	for name, p := range map[string]string{"alice@home": proof, "bob@home": "no proof at all", "carol@home": ""} {
		if err := try(name, p); !errors.Is(err, account.ErrInvalidCredentials) {
			t.Fatalf("while nothing asks for a proof, one of %q = %v, want ErrInvalidCredentials", p, err)
		}
	}
	if err := try("alice@home", proof); !errors.Is(err, access.ErrProofRequired) {
		t.Errorf("a used proof where one is asked for = %v, want ErrProofRequired", err)
	}
}

// TestATryWithoutAProofCostsNothing but a request of its address: neither the store, nor
// the name's place, nor a hash.
func TestATryWithoutAProofCostsNothing(t *testing.T) {
	t.Parallel()
	fs := newFaultStore()
	f, _ := newPuzzle(t, pwOptions{store: fs, limiter: func(c *ratelimit.Config) {
		c.Request = ratelimit.Rate{Limit: 5, Window: time.Hour}
	}})
	c := clientAt(1)
	f.failN(t, c, "alice@home", 3)
	fs.failCall("UserByUsername")
	for range 5 {
		f.asksProof(t, c, "alice@home", goodPassword, "with a store that fails")
	}
	if _, err := f.login(t.Context(), c, "alice@home", goodPassword); !errors.Is(err, ratelimit.ErrRefused) {
		t.Errorf("the sixth in a minute = %v, want it refused by the address's requests", err)
	}
	if _, err := f.svc.SignInTask(t.Context(), c); !errors.Is(err, ratelimit.ErrRefused) {
		t.Errorf("a task then = %v, want it refused too", err)
	}
	f.asksProof(t, clientAt(2), "alice@home", goodPassword, "from another address")
}

func TestManyTriesAtOneMoment(t *testing.T) {
	t.Parallel()
	f, _ := newPuzzle(t, pwOptions{})
	var (
		wg     sync.WaitGroup
		mu     sync.Mutex
		looked int
	)
	for i := range 20 {
		wg.Go(func() {
			_, err := f.login(context.Background(), clientAt(1), "n"+string(rune('a'+i))+"@home", wrongPassword)
			mu.Lock()
			defer mu.Unlock()
			switch {
			case errors.Is(err, account.ErrInvalidCredentials):
				looked++
			case !errors.Is(err, access.ErrProofRequired) && !errors.Is(err, access.ErrHashBusy):
				t.Errorf("a try = %v", err)
			}
		})
	}
	wg.Wait()
	if looked > 3 {
		t.Errorf("%d of 20 at one moment were looked at, want 3 at most", looked)
	}
}

// TestWhereThePageSolvesAhead: the state says it for the address that asks, over HTTPS and
// in an app whose page solves tasks.
func TestWhereThePageSolvesAhead(t *testing.T) {
	t.Parallel()
	f, _ := newPuzzle(t, pwOptions{})
	says := func(f *pwFixture, c account.Client, want bool, when string) {
		t.Helper()
		if st, err := f.svc.State(t.Context(), c); err != nil || st.LoginProof != want {
			t.Errorf("%s LoginProof = %v, %v; want %v", when, st.LoginProof, err, want)
		}
	}
	c := clientAt(1)
	f.failN(t, c, "alice@home", 2)
	says(f, c, false, "after two wrong tries")
	f.failN(t, c, "alice@home", 1)
	says(f, c, true, "after three")
	says(f, clientAt(2), false, "from another address")
	plain := c
	plain.Secure = false
	says(f, plain, false, "over HTTP")

	off := newPW(t, pwOptions{})
	passwordUser(t, off.mem, off.hasher, "alice@home", goodPassword)
	off.failN(t, c, "alice@home", 5)
	says(off, c, false, "in an app without the puzzle")
}

func TestATaskNeedsHTTPS(t *testing.T) {
	t.Parallel()
	f, _ := newPuzzle(t, pwOptions{})
	if task, err := f.svc.SignInTask(t.Context(), account.Client{Peer: netip.MustParseAddr("192.0.2.1"), Direct: true}); !errors.Is(err, access.ErrHTTPSRequired) || task != "" {
		t.Errorf("SignInTask over HTTP = %q, %v; want ErrHTTPSRequired", task, err)
	}
}

// TestATemporaryPasswordWithAProof: the admin's temporary password is typed into the same
// field, so it gets in during an attack after the same few seconds.
func TestATemporaryPasswordWithAProof(t *testing.T) {
	t.Parallel()
	f := newSF(t, account.Rules{HTTPSOrigin: testHTTPSOrigin}, pwOptions{edit: func(c *account.Config) { c.Puzzle = true }})
	u := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
	temporary := issueTemp(t, f, account.OutOfBand("cli"), u)
	for i := range 3 {
		f.failN(t, clientAt(i), "alice@home", 1)
	}
	task, err := f.svc.SignInTask(t.Context(), clientAt(9))
	if err != nil {
		t.Fatal(err)
	}
	out, err := f.svc.PasswordLogin(t.Context(), clientAt(9), account.Credentials{Username: "alice@home", Password: access.NewSecret(temporary), Proof: access.NewSecret(accesstest.SolveTask(t, task))})
	pending(t, out, err, account.NextSetCredential, access.MethodPassword, access.MethodPasskey)
}
