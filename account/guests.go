package account

import (
	"context"
	"sync"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/ratelimit"
	"github.com/cplieger/go/core/masked"
)

// guestWait is how long a new browser's try waits for the one before it on its name.
const guestWait = time.Second

// guests are the names that browsers their accounts do not know sign in with now. One try
// on a name runs and one waits for it, empty-handed; a further one is busy at once. So a
// flood on one name takes one place of the anonymous hash share, and a second click still
// signs in. A password that has the form of a temporary one has a turn of its own, so
// whoever guesses passwords keeps nobody out who was given one.
type guests struct {
	at map[guestName]*guest
	mu sync.Mutex
}

// guestName is a typed name, and whether the try on it may be a temporary password.
type guestName struct {
	name      ratelimit.Account
	temporary bool
}

// guest is one name's: turn holds a token while no try runs.
type guest struct {
	turn  chan struct{}
	tries int // the one that runs and the one that waits
}

// enter waits for name's turn, which leave ends. access.ErrHashBusy is a name that has a
// try waiting already or a wait that was too long, with ctx's error where ctx ended it.
func (g *guests) enter(ctx context.Context, name guestName) (leave func(), err error) {
	at, ok := g.join(name)
	if !ok {
		return nil, access.ErrHashBusy
	}
	wait := time.NewTimer(guestWait)
	defer wait.Stop()
	select {
	case <-at.turn:
		return func() {
			at.turn <- struct{}{}
			g.quit(name, at)
		}, nil
	case <-ctx.Done():
		err = busy(ctx.Err())
	case <-wait.C:
		err = access.ErrHashBusy
	}
	g.quit(name, at)
	return nil, err
}

func (g *guests) join(name guestName) (*guest, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	at := g.at[name]
	switch {
	case at == nil:
		at = &guest{turn: make(chan struct{}, 1)}
		at.turn <- struct{}{}
		if g.at == nil {
			g.at = map[guestName]*guest{}
		}
		g.at[name] = at
	case at.tries == 2:
		return nil, false
	}
	at.tries++
	return at, true
}

func (g *guests) quit(name guestName, at *guest) {
	g.mu.Lock()
	defer g.mu.Unlock()
	at.tries--
	if at.tries == 0 {
		delete(g.at, name)
	}
}

// guestPermit is a new browser's permit, given back together with its name's turn.
type guestPermit struct {
	hashPermit
	release func()
}

func (p guestPermit) Release() { p.release() }

// newBrowserPermit is the anonymous permit for a new browser's try on canonical with
// password, once it is that name's turn.
func (s *Service) newBrowserPermit(ctx context.Context, canonical string, password masked.Secret) (hashPermit, error) {
	_, temporary := temporaryPasswordForm(password.Reveal())
	leave, err := s.guests.enter(ctx, guestName{ratelimit.NameKey(canonical), temporary})
	if err != nil {
		return nil, err
	}
	entered := true
	defer func() {
		if entered { // not handed over: an error, or a panic
			leave()
		}
	}()
	permit, err := s.hashes.anonymous(ctx)
	if err != nil {
		return nil, err
	}
	entered = false
	return guestPermit{hashPermit: permit, release: sync.OnceFunc(func() {
		defer leave()
		permit.Release()
	})}, nil
}
