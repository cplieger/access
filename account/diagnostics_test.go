package account_test

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/internal/capture"
)

// foreignText is what a store's driver puts in its errors and panics: a
// connection string with its credentials, and a record's data.
const foreignText = "postgres://access:hunter2@db.internal/auth row(alice,203.0.113.9)" // gitleaks:allow (test fixture)

// driverError is a driver's error type, so a line's err_class tells the
// store's error from the errors.New values account wraps it in.
type driverError struct{ msg string }

func (e *driverError) Error() string { return e.msg }

const driverClass = "*account_test.driverError"

var errForeign error = &driverError{msg: "pq: dial " + foreignText + ": connection refused"}

// foreignStore fails as a database driver does, with foreignText in its
// error or panic.
type foreignStore struct {
	account.Store
	panicTokens atomic.Bool // the next token cleanup panics
	failUpdates atomic.Bool // every Update rolls back, answering errForeign
	failDeletes atomic.Bool // likewise each Update deleting a temporary password
	failSweeps  atomic.Bool // every sweep call outside an Update fails, answering errForeign
}

// deleteSpy records whether its Update deleted a temporary password.
type deleteSpy struct {
	account.Tx
	deleted bool
}

func (tx *deleteSpy) DeleteTemporaryPassword(ctx context.Context, userID int64) error {
	tx.deleted = true
	return tx.Tx.DeleteTemporaryPassword(ctx, userID)
}

func (s *foreignStore) CleanupExpiredOneTimeTokens(ctx context.Context, now time.Time) (int64, error) {
	if s.panicTokens.CompareAndSwap(true, false) {
		panic(errForeign)
	}
	if s.failSweeps.Load() {
		return 0, errForeign
	}
	return s.Store.CleanupExpiredOneTimeTokens(ctx, now)
}

func (s *foreignStore) CleanupExpiredSessions(ctx context.Context, now time.Time, to access.SessionTimeouts, limit int) ([]access.SessionRef, error) {
	if s.failSweeps.Load() {
		return nil, errForeign
	}
	return s.Store.CleanupExpiredSessions(ctx, now, to, limit)
}

func (s *foreignStore) ClearRetiredAPIKeySecrets(ctx context.Context, now time.Time, limit int) (int, error) {
	if s.failSweeps.Load() {
		return 0, errForeign
	}
	return s.Store.ClearRetiredAPIKeySecrets(ctx, now, limit)
}

func (s *foreignStore) UsersWaiting(ctx context.Context, limit int) ([]access.User, error) {
	if s.failSweeps.Load() {
		return nil, errForeign
	}
	return s.Store.UsersWaiting(ctx, limit)
}

func (s *foreignStore) Update(ctx context.Context, fn func(account.Tx) error) error {
	return s.Store.Update(ctx, func(tx account.Tx) error {
		spy := &deleteSpy{Tx: tx}
		if err := fn(spy); err != nil {
			return err
		}
		if s.failUpdates.Load() || spy.deleted && s.failDeletes.Load() {
			return errForeign
		}
		return nil
	})
}

// attrsOf is r's attributes by key.
func attrsOf(r *slog.Record) map[string]slog.Value {
	m := map[string]slog.Value{}
	r.Attrs(func(a slog.Attr) bool { m[a.Key] = a.Value; return true })
	return m
}

// userIDOf is attrs' user_id, or 0 when it holds none.
func userIDOf(attrs map[string]slog.Value) int64 {
	if v, ok := attrs["user_id"]; ok && v.Kind() == slog.KindInt64 {
		return v.Int64()
	}
	return 0
}

// requireNoForeignText fails for each record of rec holding foreignText,
// naming the record by its message alone.
func requireNoForeignText(t *testing.T, rec *capture.Recorder) {
	t.Helper()
	for _, r := range rec.Records("") {
		if text := recordText(r); strings.Contains(text, "hunter2") || strings.Contains(text, "row(alice") {
			t.Errorf("the %s record %q holds the store's text", r.Level, r.Message)
		}
	}
}

// logRecords is rec's records at level whose message holds msg, at least
// one.
func logRecords(t *testing.T, rec *capture.Recorder, level slog.Level, msg string) []slog.Record {
	t.Helper()
	var got []slog.Record
	for _, r := range rec.Records("") {
		if r.Level == level && strings.Contains(r.Message, msg) {
			got = append(got, r)
		}
	}
	if len(got) == 0 {
		t.Fatalf("no %s record holds %q", level, msg)
	}
	return got
}

// requireClassed checks every record of rec at level holding msg carries
// err_class driverClass and, when userID is not 0, user_id.
func requireClassed(t *testing.T, rec *capture.Recorder, level slog.Level, msg string, userID int64) {
	t.Helper()
	for _, r := range logRecords(t, rec, level, msg) {
		attrs := attrsOf(&r)
		if attrs["err_class"].String() != driverClass || userID != 0 && userIDOf(attrs) != userID {
			t.Errorf("the %s %q carries %v, want err_class %s and user_id %d", level, msg, attrs, driverClass, userID)
		}
	}
}

// requirePanicNamed checks r names the panic by its type, typ, and the stack
// by its function names, through frame.
func requirePanicNamed(t *testing.T, r *slog.Record, typ, frame string) {
	t.Helper()
	attrs := attrsOf(r)
	if got := attrs["panic_type"].String(); got != typ {
		t.Errorf("%q panic_type = %q, want %s", r.Message, got, typ)
	}
	frames, _ := attrs["frames"].Any().([]string)
	found := false
	for _, f := range frames {
		found = found || strings.HasSuffix(f, frame)
	}
	if !found {
		t.Errorf("%q frames = %v, want one ending in %s", r.Message, frames, frame)
	}
}

// OWASP Logging Cheat Sheet, "Data to exclude": database connection strings
// and sensitive personal data stay out of logs. A diagnostic of account
// names the operation, the error's class, the user ID where one applies and
// the function names on a panic's stack, never a panic's value, a frame's
// arguments or a driver's text; a refused rule names its field, never the
// value.
func TestDiagnosticsCarryNoForeignText(t *testing.T) {
	t.Run("sweep_panic", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			fs := &foreignStore{}
			f := newFixture(t, options{edit: func(c *account.Config) {
				withInterval(c)
				fs.Store = c.Store
				c.Store = fs
			}})
			fs.panicTokens.Store(true)
			tick()
			requireNoForeignText(t, f.logs)
			requirePanicNamed(t, &logRecords(t, f.logs, slog.LevelError, "sweep pass panicked")[0], driverClass, "account.(*Service).sweep")
			if err := f.svc.Shutdown(t.Context()); err != nil {
				t.Errorf("Shutdown = %v, want nil", err)
			}
		})
	})
	t.Run("event_hook_panic", func(t *testing.T) {
		p := newPW(t, pwOptions{edit: func(c *account.Config) {
			c.OnEvent = func(account.Event) { panic(errForeign) }
		}})
		passwordUser(t, p.mem, p.hasher, "alice", goodPassword)
		if _, err := p.login(t.Context(), localClient, "alice", goodPassword); err != nil {
			t.Fatalf("PasswordLogin: %v", err)
		}
		requireNoForeignText(t, p.logs)
		requirePanicNamed(t, &logRecords(t, p.logs, slog.LevelError, "OnEvent panicked")[0], driverClass, "account.(*Service).deliver")
	})
	t.Run("settlement_errors", func(t *testing.T) {
		fs := &foreignStore{}
		f := newSF(t, account.Rules{}, pwOptions{posture: access.PosturePerRequest, edit: func(c *account.Config) {
			fs.Store = c.Store
			c.Store = fs
		}})
		mustOwner(t, f.mem, "root")
		alice := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
		secret := issueTemp(t, f, account.OutOfBand("cli"), alice)
		// Before the fixture's Shutdown, which settles what stays owed.
		t.Cleanup(func() { fs.failUpdates.Store(false); fs.failDeletes.Store(false); fs.failSweeps.Store(false) })
		fs.failDeletes.Store(true)
		if _, err := f.step1(t.Context(), plain(localClient), "alice", secret); !errors.Is(err, access.ErrAuthBackend) {
			t.Fatalf("a plain entry whose spend and settlement fail = %v, want access.ErrAuthBackend", err)
		}
		waiting := mustUser(t, f.mem, "waiting", access.RoleUser)
		waiting.CreatedAt, waiting.Enabled, waiting.WaitingApproval = time.Now().Add(-31*24*time.Hour), false, true
		if err := f.mem.UpdateUser(t.Context(), waiting); err != nil {
			t.Fatalf("UpdateUser: %v", err)
		}
		fs.failUpdates.Store(true)
		fs.failSweeps.Store(true)
		account.SweepOnce(t.Context(), f.svc)
		// The waiting registration's own Update fails once its read succeeds.
		fs.failSweeps.Store(false)
		account.SweepOnce(t.Context(), f.svc)
		if _, err := f.step1(t.Context(), localClient, "alice", wrongPassword); err == nil {
			t.Error("a sign-in while every Update fails = nil, want an error")
		}
		requireNoForeignText(t, f.logs)
		requireClassed(t, f.logs, slog.LevelError, "could not be cancelled", alice.ID)
		requireClassed(t, f.logs, slog.LevelWarn, "settling an owed temporary-password cancellation failed", 0)
		requireClassed(t, f.logs, slog.LevelWarn, "settling a temporary password's owed cancellation failed", alice.ID)
		requireClassed(t, f.logs, slog.LevelWarn, "security-log age prune failed", 0)
		requireClassed(t, f.logs, slog.LevelError, "failure-record sweep failed", 0)
		for _, leg := range []string{"expired-session", "expired-token", "retired key-secret", "waiting-registration"} {
			requireClassed(t, f.logs, slog.LevelWarn, "account: "+leg+" sweep failed", 0)
		}
		named := 0
		for _, r := range logRecords(t, f.logs, slog.LevelWarn, "waiting-registration sweep failed") {
			if userIDOf(attrsOf(&r)) == waiting.ID {
				named++
			}
		}
		if named != 1 {
			t.Errorf("waiting-registration WARNs naming user %d = %d, want 1 for its failed Update", waiting.ID, named)
		}
	})
	t.Run("rules_origin", func(t *testing.T) {
		err := account.Rules{HTTPSOrigin: "https://access:hunter2@app.example.com"}.Validate() // gitleaks:allow (test fixture)
		var re *account.RulesError
		if !errors.As(err, &re) || re.Field != "HTTPSOrigin" || strings.Contains(err.Error(), "hunter2") {
			t.Errorf("Validate() of an origin holding credentials = %v, want a *RulesError for HTTPSOrigin that echoes no part of it", err)
		}
	})
}
