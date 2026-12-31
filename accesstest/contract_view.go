package accesstest

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
)

// writePrefixes start the name of every Tx call that writes.
var writePrefixes = []string{"Create", "Update", "Delete", "Set", "Put", "Rotate", "Rename", "Touch", "Consume", "Append", "Prune"}

func writes(call string) bool {
	return slices.ContainsFunc(writePrefixes, func(p string) bool { return strings.HasPrefix(call, p) })
}

func (c *contract) view(t *testing.T) {
	t.Run("sees_committed", c.viewSeesCommitted)
	t.Run("returns_fn_error", c.viewReturnsFnError)
	t.Run("writes_refused", c.viewRefusesWrites)
	t.Run("beside_update", c.viewBesideUpdate)
	t.Run("one_snapshot", c.viewOneSnapshot)
}

// inView runs fn in one View on s and fails the test on View's error.
func inView(t *testing.T, s DirectStore, fn func(tx account.Tx) error) {
	t.Helper()
	if err := s.View(t.Context(), fn); err != nil {
		t.Fatalf("View: %v", err)
	}
}

func (c *contract) viewSeesCommitted(t *testing.T) {
	s, ctx := c.store(t), t.Context()
	u := mustUser(t, s, fresh("view"))
	sess := newSession(u.ID, epoch)
	mustSession(t, s, sess)
	inView(t, s, func(tx account.Tx) error {
		if _, found, err := tx.UserByUsername(ctx, u.Username); err != nil || !found {
			t.Errorf("UserByUsername in View = (%t, %v), want the committed user", found, err)
		}
		if _, found, err := tx.SessionByHash(ctx, sess.TokenHash); err != nil || !found {
			t.Errorf("SessionByHash in View = (%t, %v), want the committed session", found, err)
		}
		return nil
	})
}

func (c *contract) viewReturnsFnError(t *testing.T) {
	s := c.store(t)
	errMine := errors.New("the callback's own error")
	if err := s.View(t.Context(), func(account.Tx) error { return errMine }); !errors.Is(err, errMine) {
		t.Errorf("View = %v, want the callback's error", err)
	}
}

// viewRefusesWrites runs every Tx call, each in a View of its own whose
// callback returns nil: each write must fail, each read succeed, and the store
// must read back as it was. One View for all would not do: PostgreSQL refuses
// every statement after the first that failed.
func (c *contract) viewRefusesWrites(t *testing.T) {
	s, ctx := c.store(t), t.Context()
	sd := seedRows(t, s)
	mustAppend(t, s, logEntry(account.LogClassChange, epoch))
	before := dumpStore(t, s, sd)
	calls := 1
	for i := 0; i < calls; i++ {
		ran := false
		_ = s.View(ctx, func(tx account.Tx) error { // it may fail for the refused write
			all := txCalls(tx, sd)
			calls, ran = len(all), true
			err := all[i].call(ctx)
			switch {
			case !writes(all[i].name) && err != nil:
				t.Errorf("%s in View: %v", all[i].name, err)
			case writes(all[i].name) && err == nil:
				t.Errorf("%s in View returned nil, want an error", all[i].name)
			}
			return nil
		})
		if !ran {
			t.Fatal("View returned without running its callback")
		}
	}
	if after := dumpStore(t, s, sd); !reflect.DeepEqual(after, before) {
		t.Error("after a View of writes the store reads differently, want it unchanged")
	}
}

// dumpStore is every record viewRefusesWrites's calls could change.
func dumpStore(t *testing.T, s DirectStore, sd *seeded) []any {
	t.Helper()
	ctx, id := t.Context(), sd.user.ID
	var d []any
	inView(t, s, func(tx account.Tx) error {
		reads := []func() (any, error){
			func() (any, error) { return tx.ListUsers(ctx) },
			func() (any, error) { return tx.SessionsByUserID(ctx, id) },
			func() (any, error) { return tx.BrowsersByUserID(ctx, id) },
			func() (any, error) { return tx.PasskeysByUserID(ctx, id) },
			func() (any, error) { return tx.AnyPasskey(ctx, "", account.SSOAlongside) },
			func() (any, error) { return tx.ListAPIKeys(ctx) },
			func() (any, error) { return tx.ListLog(ctx, account.LogRange{Limit: 100}) },
			func() (any, error) { return tx.LogStats(ctx) },
			func() (any, error) { return tx.LogHead(ctx) },
			func() (any, error) { return pair(tx.SSOMode(ctx)) },
			func() (any, error) { return pair(tx.SessionPolicy(ctx)) },
			func() (any, error) { return tx.FactorOff(ctx) },
			func() (any, error) { return pair(tx.TOTPByUserID(ctx, id)) },
			func() (any, error) { return pair(tx.RecoveryCodeByUserID(ctx, id)) },
			func() (any, error) { return pair(tx.TemporaryPasswordByUserID(ctx, id)) },
			func() (any, error) { return pair(tx.OneTimeTokenByHash(ctx, sd.token.Hash)) },
			func() (any, error) {
				return pair(tx.AuthFailure(ctx, account.FailureRef{Name: ctxFailure, Method: access.MethodPassword}))
			},
		}
		for _, read := range reads {
			v, err := read()
			if err != nil {
				return err
			}
			d = append(d, v)
		}
		return nil
	})
	return d
}

// pair is a by-key read's value and found bit as one value.
func pair[T any](v T, found bool, err error) (any, error) { return [2]any{v, found}, err }

// viewBesideUpdate holds an Update after its writes: a View must neither
// wait for it nor see its writes, and a View after its commit sees them all.
func (c *contract) viewBesideUpdate(t *testing.T) {
	s, ctx := c.store(t), t.Context()
	owner := mustUser(t, s, fresh("view-owner"))
	pendingUser, pendingSess := newUser(fresh("view-pending")), newSession(owner.ID, epoch)
	release, result := holdUpdate(t, s, func(tx account.Tx) error {
		if err := tx.CreateUser(ctx, pendingUser); err != nil {
			return err
		}
		return tx.CreateSession(ctx, pendingSess)
	})
	defer release()
	seen := func(tx account.Tx) (user, sess bool, err error) {
		_, user, uerr := tx.UserByUsername(ctx, pendingUser.Username)
		_, sess, serr := tx.SessionByHash(ctx, pendingSess.TokenHash)
		return user, sess, errors.Join(uerr, serr)
	}
	got, waited, late := viewWithin(ctx, s, time.Second, seen)
	switch {
	case waited:
		t.Error("View waited over 1 s on an in-progress Update")
	case got.err != nil:
		t.Errorf("View during the held Update: %v", got.err)
	case got.user || got.sess:
		t.Errorf("a View during the held Update sees its user %t, its session %t, want neither", got.user, got.sess)
	}
	release()
	if waited {
		<-late
	}
	if err := <-result; err != nil {
		t.Fatalf("Update: %v", err)
	}
	inView(t, s, func(tx account.Tx) error {
		user, sess, err := seen(tx)
		if !user || !sess {
			t.Errorf("a View after the commit sees its user %t, its session %t, want both", user, sess)
		}
		return err
	})
}

// holdUpdate runs write in an Update on its own goroutine and holds the
// Update open after write until release; result answers once it returns.
func holdUpdate(t *testing.T, s DirectStore, write func(account.Tx) error) (release func(), result <-chan error) {
	t.Helper()
	written, held, out := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	var ready sync.Once
	go func() {
		out <- s.Update(t.Context(), func(tx account.Tx) error {
			if err := write(tx); err != nil {
				return err
			}
			ready.Do(func() { close(written) }) // the store may run this again
			<-held
			return nil
		})
	}()
	var once sync.Once
	release = func() { once.Do(func() { close(held) }) }
	select {
	case <-written:
	case err := <-out:
		t.Fatalf("the held Update returned %v before it wrote", err)
	case <-time.After(5 * time.Second):
		release()
		t.Fatal("the Update callback never wrote")
	}
	return release, out
}

// sight is what one View read of viewBesideUpdate's pending rows saw.
type sight struct {
	err        error
	user, sess bool
}

// viewWithin runs read in one View on its own goroutine. waited reports
// that the View took longer than d; late then answers once it returns.
func viewWithin(ctx context.Context, s DirectStore, d time.Duration, read func(account.Tx) (bool, bool, error)) (got sight, waited bool, late <-chan sight) {
	out := make(chan sight, 1)
	go func() {
		var g sight
		err := s.View(ctx, func(tx account.Tx) error {
			g.user, g.sess, g.err = read(tx)
			return nil
		})
		g.err = errors.Join(g.err, err)
		out <- g
	}()
	select {
	case got = <-out:
		return got, false, nil
	case <-time.After(d):
		return sight{}, true, out
	}
}

// viewOneSnapshot commits an Update while a View is open: the View's later
// reads still answer the state it began with. A store whose Update waits
// for an open View meets the rule without the Update committing, so the
// check runs only once the Update has committed within the View.
func (c *contract) viewOneSnapshot(t *testing.T) {
	s, ctx := c.store(t), t.Context()
	mustUser(t, s, fresh("snapshot"))
	added := newUser(fresh("snapshot-added"))
	done := make(chan error, 1)
	inView(t, s, func(tx account.Tx) error {
		before, err := tx.UserCount(ctx)
		if err != nil {
			return err
		}
		go func() {
			done <- s.Update(ctx, func(tx account.Tx) error { return tx.CreateUser(ctx, added) })
		}()
		select {
		case err := <-done:
			done <- err // read once more after the View
			if err != nil {
				return nil
			}
		case <-time.After(time.Second):
			return nil
		}
		if n, err := tx.UserCount(ctx); err != nil || n != before {
			t.Errorf("UserCount after an Update committed during the View = (%d, %v), want (%d, nil)", n, err, before)
		}
		if _, found, err := tx.UserByUsername(ctx, added.Username); err != nil || found {
			t.Errorf("UserByUsername of the user committed during the View = (%t, %v), want (false, nil)", found, err)
		}
		return nil
	})
	if err := <-done; err != nil {
		t.Fatalf("Update: %v", err)
	}
	if !userFound(t, s, added.Username) {
		t.Error("after the View, the user committed beside it is not found")
	}
}
