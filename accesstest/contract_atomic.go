package accesstest

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
)

// racers is rule 5's goroutine count.
const racers = 64

// atomicity: rule 5's linearisable calls and the delete cascade.
func (c *contract) atomicity(t *testing.T) {
	t.Run("consume_token", c.raceConsume)
	t.Run("initial_user", c.raceInitialUser)
	t.Run("passkey_credential_id", c.racePasskey)
	t.Run("rotate_session", c.raceRotate)
	t.Run("rotate_vs_delete", c.raceRotateDelete)
	t.Run("delete_user_cascade", c.deleteUserCascade)
}

// exactlyOne runs fn on racers goroutines and fails unless exactly one
// reports success.
func exactlyOne(t *testing.T, what string, fn func(i int) bool) {
	t.Helper()
	var wins atomic.Int64
	raceN(racers, func(i int) {
		if fn(i) {
			wins.Add(1)
		}
	})
	if n := wins.Load(); n != 1 {
		t.Errorf("%d concurrent %s: %d succeeded, want exactly 1", racers, what, n)
	}
}

func (c *contract) raceConsume(t *testing.T) {
	s, ctx := c.store(t), t.Context()
	tok := newToken(access.PurposeInvite, epoch.Add(time.Hour))
	mustToken(t, s, tok)
	exactlyOne(t, "consumes", func(int) bool {
		_, found, err := s.ConsumeOneTimeToken(ctx, tok.Hash, epoch)
		if err != nil {
			t.Errorf("ConsumeOneTimeToken: %v", err)
		}
		return found
	})
}

func (c *contract) raceInitialUser(t *testing.T) {
	s, ctx := c.store(t), t.Context()
	exactlyOne(t, "initial users", func(i int) bool {
		err := s.CreateInitialUser(ctx, newUser(fmt.Sprintf("initial-%d", i)))
		if err != nil && !errors.Is(err, account.ErrSetupComplete) {
			t.Errorf("CreateInitialUser: %v, want nil or ErrSetupComplete", err)
		}
		return err == nil
	})
}

func (c *contract) racePasskey(t *testing.T) {
	s, ctx := c.store(t), t.Context()
	users := []*access.User{mustUser(t, s, "a"), mustUser(t, s, "b")}
	credID := []byte(fresh("shared-credential"))
	exactlyOne(t, "passkey inserts", func(i int) bool {
		p := newPasskey(users[i%2].ID)
		p.CredentialID = append([]byte(nil), credID...)
		err := s.CreatePasskey(ctx, p)
		if err != nil && !errors.Is(err, account.ErrDuplicateCredential) {
			t.Errorf("CreatePasskey: %v, want nil or ErrDuplicateCredential", err)
		}
		return err == nil
	})
}

func (c *contract) raceRotate(t *testing.T) {
	s, ctx := c.store(t), t.Context()
	sess := newSession(mustUser(t, s, "rotate").ID, epoch)
	mustSession(t, s, sess)
	exactlyOne(t, "rotations of one ExpectHash", func(int) bool {
		next := *sess
		next.TokenHash = access.NewHash(fresh("rotated"))
		err := s.RotateSession(ctx, account.Rotation{ID: sess.ID, UserID: sess.UserID, ExpectHash: sess.TokenHash, Next: next})
		if err != nil && !errors.Is(err, account.ErrNotFound) {
			t.Errorf("RotateSession: %v, want nil or ErrNotFound", err)
		}
		return err == nil
	})
	if _, found := sessionFound(t, s, sess.TokenHash); found {
		t.Error("the rotated-away hash is still found")
	}
}

func (c *contract) raceRotateDelete(t *testing.T) {
	s, ctx := c.store(t), t.Context()
	u := mustUser(t, s, "rotate")
	for range 20 {
		sess := newSession(u.ID, epoch)
		mustSession(t, s, sess)
		next := *sess
		next.TokenHash = access.NewHash(fresh("rotated"))
		race(
			func() {
				_ = s.RotateSession(ctx, account.Rotation{ID: sess.ID, UserID: u.ID, ExpectHash: sess.TokenHash, Next: next})
			},
			func() { _ = s.DeleteSession(ctx, refOf(sess)) },
		)
		for _, h := range []access.Hash{sess.TokenHash, next.TokenHash} {
			if _, found := sessionFound(t, s, h); found {
				t.Fatal("a rotation racing DeleteSession left a live hash")
			}
		}
	}
}

func (c *contract) deleteUserCascade(t *testing.T) {
	s, ctx := c.store(t), t.Context()
	u, other := mustUser(t, s, "doomed"), mustUser(t, s, "other")
	for _, holder := range []*access.User{u, other} {
		mustSession(t, s, newSession(holder.ID, epoch))
		mustPasskey(t, s, newPasskey(holder.ID))
		mustKey(t, s, newKey(holder.ID))
		if err := s.CreateKeyAttribution(ctx, &access.KeyAttribution{At: epoch, Action: access.AttributionCreated, KeyLineage: []int64{1}, UserID: holder.ID}); err != nil {
			t.Fatalf("CreateKeyAttribution: %v", err)
		}
		check(t, "SetTOTP", s.SetTOTP(ctx, newTOTP(holder.ID, 1)))
		check(t, "SetRecoveryCode", s.SetRecoveryCode(ctx, newRecoveryCode(holder.ID, 1)))
		check(t, "SetTemporaryPassword", s.SetTemporaryPassword(ctx, newTemporaryPassword(holder.ID, 1)))
	}
	if err := s.DeleteUser(ctx, u.ID); err != nil {
		t.Fatalf("DeleteUser: %v", err)
	}
	if got := userRows(t, s, u.ID); got != [7]int{} {
		t.Errorf("after DeleteUser, sessions, passkeys, keys, attributions, TOTP, recovery code, temporary password = %v, want none", got)
	}
	if got := userRows(t, s, other.ID); got != [7]int{1, 1, 1, 1, 1, 1, 1} {
		t.Errorf("another user's rows = %v, want one of each untouched", got)
	}
}

// userRows counts id's sessions, passkeys, keys, key attributions, TOTP
// record, recovery code and temporary password.
func userRows(t *testing.T, s DirectStore, id int64) [7]int {
	t.Helper()
	ctx := t.Context()
	sessions, err1 := s.SessionsByUserID(ctx, id)
	passkeys, err2 := s.PasskeysByUserID(ctx, id)
	keys, err3 := s.ListAPIKeysByUserID(ctx, id)
	attributions, err4 := s.ListKeyAttributions(ctx)
	_, totp, err5 := s.TOTPByUserID(ctx, id)
	_, code, err6 := s.RecoveryCodeByUserID(ctx, id)
	_, temp, err7 := s.TemporaryPasswordByUserID(ctx, id)
	check(t, "reading the user's rows", errors.Join(err1, err2, err3, err4, err5, err6, err7))
	held := func(found bool) int {
		if found {
			return 1
		}
		return 0
	}
	attributed := countIf(attributions, func(a *access.KeyAttribution) bool { return a.UserID == id })
	return [7]int{len(sessions), len(passkeys), len(keys), attributed, held(totp), held(code), held(temp)}
}

func countIf[T any](xs []T, match func(*T) bool) int {
	n := 0
	for i := range xs {
		if match(&xs[i]) {
			n++
		}
	}
	return n
}

// update: rule 5's Update cases.
func (c *contract) update(t *testing.T) {
	t.Run("error_rolls_back", c.updateError)
	t.Run("panic_rolls_back", c.updatePanic)
	t.Run("nil_commits", c.updateCommit)
	t.Run("reads_own_writes", c.updateReadsOwn)
	t.Run("serialisable", c.updateSerialisable)
	t.Run("failure_write_back", c.updateFailureWriteBack)
	t.Run("sweep_beside_update", c.sweepBesideUpdate)
	t.Run("rerun_keeps_last", c.updateRerun)
	t.Run("grouped_commit", c.groupedCommit)
}

// writeThree writes a user, a session and a key through tx.
func writeThree(t *testing.T, tx account.Tx, name string) (*access.Session, *access.Key) {
	ctx := t.Context()
	u := newUser(name)
	if err := tx.CreateUser(ctx, u); err != nil {
		t.Errorf("tx.CreateUser: %v", err)
	}
	sess := newSession(u.ID, epoch)
	if err := tx.CreateSession(ctx, sess); err != nil {
		t.Errorf("tx.CreateSession: %v", err)
	}
	k := newKey(u.ID)
	if err := tx.CreateAPIKey(ctx, k); err != nil {
		t.Errorf("tx.CreateAPIKey: %v", err)
	}
	return sess, k
}

// visible reports which of the three rows writeThree made are found.
func visible(t *testing.T, s DirectStore, name string, sess *access.Session, k *access.Key) [3]bool {
	t.Helper()
	if sess == nil || k == nil {
		t.Fatal("the Update never ran its callback")
	}
	_, keyFound, err := s.APIKeyByHash(t.Context(), k.KeyHash)
	if err != nil {
		t.Fatalf("APIKeyByHash: %v", err)
	}
	_, sessFound := sessionFound(t, s, sess.TokenHash)
	return [3]bool{userFound(t, s, name), sessFound, keyFound}
}

func (c *contract) updateError(t *testing.T) {
	s := c.store(t)
	var sess *access.Session
	var k *access.Key
	err := s.Update(t.Context(), func(tx account.Tx) error {
		sess, k = writeThree(t, tx, "rolled-back")
		return errContract
	})
	if !errors.Is(err, errContract) {
		t.Errorf("Update = %v, want the callback's error", err)
	}
	if got := visible(t, s, "rolled-back", sess, k); got != [3]bool{} {
		t.Errorf("after a failed Update, user, session, key visible = %v, want none", got)
	}
}

func (c *contract) updatePanic(t *testing.T) {
	s := c.store(t)
	var sess *access.Session
	var k *access.Key
	recovered := func() (r any) {
		defer func() { r = recover() }()
		_ = s.Update(t.Context(), func(tx account.Tx) error {
			sess, k = writeThree(t, tx, "panicked")
			panic(errContract)
		})
		return nil
	}()
	if recovered != errContract {
		t.Errorf("Update re-panicked with %v, want the callback's panic value", recovered)
	}
	if got := visible(t, s, "panicked", sess, k); got != [3]bool{} {
		t.Errorf("after a panicking Update, user, session, key visible = %v, want none", got)
	}
}

func (c *contract) updateCommit(t *testing.T) {
	s := c.store(t)
	var sess *access.Session
	var k *access.Key
	if err := s.Update(t.Context(), func(tx account.Tx) error {
		sess, k = writeThree(t, tx, "committed")
		return nil
	}); err != nil {
		t.Fatalf("Update: %v", err)
	}
	if got := visible(t, s, "committed", sess, k); got != [3]bool{true, true, true} {
		t.Errorf("after a committed Update, user, session, key visible = %v, want all", got)
	}
}

func (c *contract) updateReadsOwn(t *testing.T) {
	s := c.store(t)
	err := s.Update(t.Context(), func(tx account.Tx) error {
		ctx := t.Context()
		sess, k := writeThree(t, tx, "own")
		u, found, err := tx.UserByUsername(ctx, "own")
		if err != nil || !found {
			return fmt.Errorf("tx.UserByUsername of the callback's own user = (%t, %w)", found, err)
		}
		readsOwnRows(t, tx, u.ID, sess, k)
		readsOwnRecord(t, tx, totpKind, u.ID)
		readsOwnRecord(t, tx, recoveryKind, u.ID)
		readsOwnRecord(t, tx, temporaryKind, u.ID)
		check(t, "tx.SetSSOMode", tx.SetSSOMode(ctx, account.SSOOnly))
		if mode, set, err := tx.SSOMode(ctx); err != nil || mode != account.SSOOnly || !set {
			t.Errorf("tx.SSOMode after the callback's own SetSSOMode(SSOOnly) = (%d, set %t, %v)", mode, set, err)
		}
		check(t, "tx.SetSessionPolicy", tx.SetSessionPolicy(ctx, sessionPolicies[0]))
		readPolicy(t, tx, "tx.SessionPolicy after the callback's own SetSessionPolicy", sessionPolicies[0], true)
		return nil
	})
	if err != nil {
		t.Fatalf("Update: %v", err)
	}
}

// readsOwnRows reads the callback's own user, session and key back through
// the tx that wrote them.
func readsOwnRows(t *testing.T, tx account.Tx, userID int64, sess *access.Session, k *access.Key) {
	t.Helper()
	ctx := t.Context()
	if _, found, err := tx.UserByID(ctx, userID); err != nil || !found {
		t.Errorf("tx.UserByID of the callback's own user = (%t, %v)", found, err)
	}
	if _, found, err := tx.SessionByHash(ctx, sess.TokenHash); err != nil || !found {
		t.Errorf("tx.SessionByHash of the callback's own session = (%t, %v)", found, err)
	}
	if _, found, err := tx.APIKeyByHash(ctx, k.KeyHash); err != nil || !found {
		t.Errorf("tx.APIKeyByHash of the callback's own key = (%t, %v)", found, err)
	}
}

// readsOwnRecord sets a record of userID through tx and reads it back
// through the same tx.
func readsOwnRecord[T any](t *testing.T, tx account.Tx, k perUser[T], userID int64) {
	t.Helper()
	rec := k.version(userID, 1)
	check(t, "tx set", k.set(t.Context(), tx, rec))
	expectRecord(t, tx, k, "the callback's own record", userID, &rec)
}

func (c *contract) updateSerialisable(t *testing.T) {
	s, ctx := c.store(t), t.Context()
	raceN(32, func(i int) {
		err := s.Update(ctx, func(tx account.Tx) error {
			n, err := tx.UserCount(ctx)
			if err != nil || n >= 1 {
				return err
			}
			return tx.CreateUser(ctx, newUser(fmt.Sprintf("only-%d", i)))
		})
		if err != nil {
			t.Errorf("Update: %v", err)
		}
	})
	if n, err := s.UserCount(ctx); err != nil || n != 1 {
		t.Errorf("32 read-count-then-create Updates left (%d users, %v), want exactly 1", n, err)
	}
}

// writeBackWait is how long failureWriteBack's Update waits, once its
// change has started, for it to return: a store that orders the change
// after the Update makes it wait the whole time.
const writeBackWait = 100 * time.Millisecond

// changeWait bounds the wait for that change once the Update returned, so
// a store whose change never returns fails the case instead of hanging it.
const changeWait = 10 * time.Second

// writtenCount is the Count the write passes of failureWriteBack put.
const writtenCount = 7

// updateFailureWriteBack: an Update that reads a failure record and writes
// it back never undoes a delete or a write another Update committed after its
// read: the change waits for it, or it runs again. A masked sign-in writes its record back so, a new password
// deletes the record, and another attempt's count writes it.
func (c *contract) updateFailureWriteBack(t *testing.T) {
	c.failureWriteBack(t, "delete", false)
	c.failureWriteBack(t, "put", true)
}

// failureWriteBack is one updateFailureWriteBack pass: the change puts the
// record at writtenCount when put is set, else deletes it, in its own Update.
func (c *contract) failureWriteBack(t *testing.T, name string, put bool) {
	s, ctx := c.store(t), t.Context()
	ref := failureRef("rebound", access.MethodPassword, false)
	if err := s.PutAuthFailure(ctx, account.FailureCount{FailureRef: ref, Count: account.FailureCap, Locked: true, LockedAt: epoch}); err != nil {
		t.Fatalf("PutAuthFailure: %v", err)
	}
	ch, err := writeBack(ctx, s, ref, put)
	if err != nil {
		t.Fatalf("%s: the write-back Update: %v", name, err)
	}
	select {
	case <-ch.done:
	case <-time.After(changeWait):
		t.Fatalf("%s: the change had not returned %v after the write-back Update", name, changeWait)
	}
	if ch.err != nil {
		t.Fatalf("%s: the change: %v", name, ch.err)
	}
	rec, found, err := s.AuthFailure(ctx, ref)
	if err != nil || found != put || put && (rec.Count != writtenCount || rec.Locked) {
		t.Errorf("%s: the record after a change made while an Update held its read = (%+v, %t, %v), want it present at count %d, unlocked: %t; the Update wrote back a read older than the change", name, rec, found, err, writtenCount, put)
	}
}

// writeBack is failureWriteBack's Update: it reads ref's record, starts
// the change once, waits up to writeBackWait for it and writes the record
// back as read.
func writeBack(ctx context.Context, s account.Store, ref account.FailureRef, put bool) (*failureChange, error) {
	var ch *failureChange
	err := s.Update(ctx, func(tx account.Tx) error {
		rec, found, err := tx.AuthFailure(ctx, ref)
		switch {
		case err != nil:
			return err
		case !found && ch == nil:
			return errors.New("the record PutAuthFailure committed is absent")
		case !found:
			return nil // a re-run after the delete committed
		}
		if ch == nil {
			ch = startFailureChange(ctx, s, ref, put)
		}
		select {
		case <-ch.done:
		case <-time.After(writeBackWait):
		}
		return tx.PutAuthFailure(ctx, rec)
	})
	return ch, err
}

// failureChange is the change failureWriteBack makes while its Update
// holds its read: done closes once it returned err.
type failureChange struct {
	done chan struct{}
	err  error
}

// startFailureChange starts changeFailure in its own Update in its own
// goroutine, and returns once that goroutine runs.
func startFailureChange(ctx context.Context, s account.Store, ref account.FailureRef, put bool) *failureChange {
	ch, started := &failureChange{done: make(chan struct{})}, make(chan struct{})
	go func() {
		defer close(ch.done)
		close(started)
		ch.err = s.Update(ctx, func(tx account.Tx) error { return changeFailure(ctx, tx, ref, put) })
	}()
	<-started
	return ch
}

// changeFailure puts ref's record at writtenCount when put is set, else
// deletes its name's records of its method.
func changeFailure(ctx context.Context, tx account.Tx, ref account.FailureRef, put bool) error {
	if put {
		return tx.PutAuthFailure(ctx, account.FailureCount{FailureRef: ref, Count: writtenCount})
	}
	return tx.DeleteAuthFailures(ctx, ref.Name, []access.Method{ref.Method})
}

// sweepBesideUpdate: a sweep made while an Update is open and that Update
// both last. A save that publishes the copy it began with, or a sweep outside
// the writers' order, brings the swept session back or loses the save.
func (c *contract) sweepBesideUpdate(t *testing.T) {
	s, ctx := c.store(t), t.Context()
	now := epoch.Add(48 * time.Hour)
	sess := newSession(mustUser(t, s, "swept").ID, epoch)
	mustSession(t, s, sess)
	var swept error
	done := make(chan struct{})
	var once sync.Once
	err := s.Update(ctx, func(tx account.Tx) error {
		if _, _, err := tx.SessionByHash(ctx, sess.TokenHash); err != nil {
			return err
		}
		once.Do(func() {
			go func() {
				defer close(done)
				_, swept = s.CleanupExpiredSessions(ctx, now, access.SessionTimeouts{Idle: time.Hour, TrustedIdle: 24 * time.Hour}, 10)
			}()
		})
		select {
		case <-done:
		case <-time.After(writeBackWait):
		}
		return tx.CreateUser(ctx, newUser("saved"))
	})
	check(t, "Update", err)
	select {
	case <-done:
	case <-time.After(changeWait):
		t.Fatalf("CleanupExpiredSessions had not returned %v after the Update", changeWait)
	}
	check(t, "CleanupExpiredSessions", swept)
	if _, found := sessionFound(t, s, sess.TokenHash); found {
		t.Error("the session a sweep deleted during an Update is back after it")
	}
	if _, found, err := s.UserByUsername(ctx, "saved"); err != nil || !found {
		t.Errorf("the user an Update made during a sweep = (%t, %v), want it found", found, err)
	}
}

func (c *contract) updateRerun(t *testing.T) {
	s, ctx := c.store(t), t.Context()
	runs := 0
	if err := s.Update(ctx, func(tx account.Tx) error {
		runs++
		return tx.CreateUser(ctx, newUser(fmt.Sprintf("run-%d", runs)))
	}); err != nil {
		t.Fatalf("Update: %v", err)
	}
	users, err := s.ListUsers(ctx)
	if err != nil {
		t.Fatalf("ListUsers: %v", err)
	}
	if n := countIf(users, func(u *access.User) bool { return strings.HasPrefix(u.Username, "run-") }); n != 1 {
		t.Errorf("a callback run %d times left %d run rows, want exactly 1", runs, n)
	}
}

// held is a HoldPublish in force; its zero value holds nothing.
type held struct {
	pending func() int
	release func()
}

// holdPublish arms f's HoldPublish, or holds nothing when the medium has
// none (bbolt groups by delay).
func holdPublish(f DurabilityFaults) held {
	if f.HoldPublish == nil {
		return held{}
	}
	pending, release := f.HoldPublish()
	return held{pending: pending, release: release}
}

// await releases the hold once n callbacks are pending and no publish has
// happened since base; it reports false when that never happens in 5 s.
func (h held) await(f DurabilityFaults, base, n int) bool {
	if h.release == nil {
		return true
	}
	defer h.release()
	return waitFor(5*time.Second, func() bool { return f.Publishes() == base && h.pending() >= n })
}

func (c *contract) groupedCommit(t *testing.T) {
	const writers = 32
	s, f := c.faulty(t, "rule 5 (grouped commit)")
	ctx := t.Context()
	base := f.Publishes()
	h := holdPublish(f)
	done := make(chan struct{})
	go func() {
		defer close(done)
		raceN(writers, func(i int) {
			if err := s.Update(ctx, func(tx account.Tx) error {
				return tx.PutAuthFailure(ctx, account.FailureCount{FailureRef: failureRef(fmt.Sprintf("grouped-%d", i), access.MethodPassword, false), Count: 1})
			}); err != nil {
				t.Errorf("Update: %v", err)
			}
		})
	}()
	if !h.await(f, base, writers-1) {
		t.Errorf("the held publish never had %d pending callbacks and no publish within 5 s", writers-1)
	}
	<-done
	for i := range writers {
		if _, found, err := s.AuthFailure(ctx, failureRef(fmt.Sprintf("grouped-%d", i), access.MethodPassword, false)); err != nil || !found {
			t.Errorf("record %d after its Update = (%t, %v), want found", i, found, err)
		}
	}
	limit := 16
	if f.HoldPublish != nil {
		limit = 2
	}
	if n := f.Publishes() - base; n > limit {
		t.Errorf("%d concurrent Updates made %d publishes, want at most %d (grouped commits)", writers, n, limit)
	}
}

// durability: rule 10.
func (c *contract) durability(t *testing.T) {
	if c.cfg.NewFaulty == nil {
		t.Skip("rule 10: needs ContractConfig.NewFaulty")
	}
	for _, w := range []struct {
		write func(t *testing.T, s DirectStore) (visible func() bool, err error)
		name  string
	}{
		{writeUpdateThree, "update"},
		{writeSingleSession, "create_session"},
		{writeFailureUpdate, "failure_update"},
	} {
		t.Run(w.name+"_before_publish", func(t *testing.T) {
			s, f := c.faulty(t, "rule 10")
			f.BeforePublish()
			isVisible, err := w.write(t, s)
			if err == nil {
				t.Error("a write failing before publish returned nil")
			}
			if isVisible() {
				t.Error("a write failing before publish is visible to reads")
			}
		})
		t.Run(w.name+"_after_publish", func(t *testing.T) {
			s, f := c.faulty(t, "rule 10")
			if f.AfterPublish == nil {
				t.Skip("rule 10: the medium reports durability with its commit (AfterPublish nil)")
			}
			f.AfterPublish()
			if _, err := w.write(t, s); err == nil {
				t.Error("a write whose durability failed after publish returned nil")
			}
		})
	}
}

// writeUpdateThree writes a user, a session and a token in one Update and
// returns a probe reporting whether any of them is visible.
func writeUpdateThree(t *testing.T, s DirectStore) (func() bool, error) {
	ctx := t.Context()
	sess := newSession(0, epoch)
	tok := newToken(access.PurposeInvite, epoch.Add(time.Hour))
	err := s.Update(ctx, func(tx account.Tx) error {
		u := newUser("durable")
		if err := tx.CreateUser(ctx, u); err != nil {
			return err
		}
		sess.UserID = u.ID
		if err := tx.CreateSession(ctx, sess); err != nil {
			return err
		}
		return tx.CreateOneTimeToken(ctx, tok)
	})
	return func() bool {
		_, tokFound, _ := s.OneTimeTokenByHash(ctx, tok.Hash)
		_, sessFound := sessionFound(t, s, sess.TokenHash)
		return userFound(t, s, "durable") || sessFound || tokFound
	}, err
}

func writeSingleSession(t *testing.T, s DirectStore) (func() bool, error) {
	sess := newSession(1, epoch)
	err := s.CreateSession(t.Context(), sess)
	return func() bool { _, found := sessionFound(t, s, sess.TokenHash); return found }, err
}

func writeFailureUpdate(t *testing.T, s DirectStore) (func() bool, error) {
	ctx := t.Context()
	ref := account.FailureRef{Name: "durable", Method: access.MethodPassword}
	err := s.Update(ctx, func(tx account.Tx) error {
		return tx.PutAuthFailure(ctx, account.FailureCount{FailureRef: ref, Count: 1})
	})
	return func() bool { _, found, _ := s.AuthFailure(ctx, ref); return found }, err
}

// readsNeverWait: rule 16.
func (c *contract) readsNeverWait(t *testing.T) {
	t.Run("update", c.readsDuringUpdate)
	t.Run("sweeper_write", c.readsDuringSweeperWrite)
}

func seedReader(t *testing.T, s DirectStore) *access.User {
	t.Helper()
	u := mustUser(t, s, "reader")
	sized := newSession(u.ID, epoch)
	mustSession(t, s, sized)
	if err := s.DeleteSession(t.Context(), refOf(sized)); err != nil {
		t.Fatalf("DeleteSession: %v", err)
	}
	return u
}

func (c *contract) readsDuringUpdate(t *testing.T) {
	s, ctx := c.store(t), t.Context()
	u := seedReader(t, s)
	pendingSess := newSession(u.ID, epoch)
	written, release, result := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	go func() {
		result <- s.Update(ctx, func(tx account.Tx) error {
			if err := tx.CreateSession(ctx, pendingSess); err != nil {
				return err
			}
			close(written)
			<-release
			return nil
		})
	}()
	released := false
	defer func() {
		if !released {
			close(release)
		}
	}()
	if !waitFor(5*time.Second, func() bool {
		select {
		case <-written:
			return true
		default:
			return false
		}
	}) {
		t.Fatal("the Update callback never wrote its session")
	}
	readsBeforeWrite(t, s, u.Username, pendingSess, false, "an in-progress Update")
	close(release)
	released = true
	if err := <-result; err != nil {
		t.Fatalf("Update: %v", err)
	}
	if _, found := sessionFound(t, s, pendingSess.TokenHash); !found {
		t.Error("after the Update committed, its session is not found")
	}
}

func (c *contract) readsDuringSweeperWrite(t *testing.T) {
	s, f := c.faulty(t, "rule 16")
	if f.HoldPublish == nil {
		t.Skip("rule 16: needs DurabilityFaults.HoldPublish")
	}
	u := seedReader(t, s)
	expired := newSession(u.ID, epoch)
	mustSession(t, s, expired)
	pending, release := f.HoldPublish()
	released := false
	defer func() {
		if !released {
			release()
		}
	}()
	result := make(chan error, 1)
	go func() {
		_, err := s.CleanupExpiredSessions(t.Context(), epoch.Add(48*time.Hour), access.SessionTimeouts{Idle: time.Hour, TrustedIdle: 24 * time.Hour}, 10)
		result <- err
	}()
	if !waitFor(5*time.Second, func() bool { return pending() > 0 }) {
		t.Fatal("CleanupExpiredSessions never reached the held publish")
	}
	readsBeforeWrite(t, s, u.Username, expired, true, "a held CleanupExpiredSessions publish")
	release()
	released = true
	if err := <-result; err != nil {
		t.Fatalf("CleanupExpiredSessions: %v", err)
	}
	if _, found := sessionFound(t, s, expired.TokenHash); found {
		t.Error("after CleanupExpiredSessions published, its session is still found")
	}
}

// readsBeforeWrite requires each read to return, within 1 s, the state
// before the write during names: pending's session found as before.
func readsBeforeWrite(t *testing.T, s DirectStore, username string, pending *access.Session, before bool, during string) {
	t.Helper()
	ctx := t.Context()
	reads := map[string]func() error{
		opSessionByHash: func() error {
			if _, found, err := s.SessionByHash(ctx, pending.TokenHash); err != nil || found != before {
				return fmt.Errorf("= (%t, %v), want the state before the write (%t, nil)", found, err, before)
			}
			return nil
		},
		opUserByUsername: func() error {
			if _, found, err := s.UserByUsername(ctx, username); err != nil || !found {
				return fmt.Errorf("= (%t, %v), want (true, nil)", found, err)
			}
			return nil
		},
		"UserCount": func() error {
			if n, err := s.UserCount(ctx); err != nil || n != 1 {
				return fmt.Errorf("= (%d, %v), want (1, nil)", n, err)
			}
			return nil
		},
	}
	for name, read := range reads {
		var err error
		if !within(time.Second, func() { err = read() }) {
			t.Errorf("%s waited over 1 s on %s", name, during)
			continue
		}
		if err != nil {
			t.Errorf("%s during %s %v", name, during, err)
		}
	}
}
