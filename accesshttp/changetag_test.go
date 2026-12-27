package accesshttp

import (
	"log/slog"
	"net/http"
	"slices"
	"sync/atomic"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
)

// lastEntry is the newest security-log entry e's store holds.
func lastEntry(t *testing.T, e *env) account.LogEntry {
	t.Helper()
	got, err := e.mem.ListLog(t.Context(), account.LogRange{Limit: 1, Descending: true})
	if err != nil || len(got) != 1 {
		t.Fatalf("ListLog = %v, %v; want the newest entry", got, err)
	}
	return got[0]
}

// TestChangeTag: Config.ChangeTag runs after the route's guard with the
// principal it admitted, never on a public route, and its tag lands on the
// leading entry of the change the request commits; a malformed tag runs
// the request untagged with its normal answer and one WARN.
func TestChangeTag(t *testing.T) {
	t.Parallel()
	t.Run("tags_the_change", func(t *testing.T) {
		t.Parallel()
		var seen atomic.Int64
		e := newEnv(t, envOptions{handler: func(c *Config) {
			c.ChangeTag = func(_ *http.Request, p access.Principal) string {
				if p.User != nil {
					seen.Store(p.User.ID)
				}
				return "toast_7"
			}
		}})
		cookie := e.aliceSession(t)
		e.sessionCookie(t, "alice")
		rt := e.route(t, "authSessionsRevokeOthers")
		e.requireStatus(t, do(rt, request(rt, "", cookie)), http.StatusNoContent)
		entry := lastEntry(t, e)
		alice, _, _ := e.mem.UserByUsername(t.Context(), "alice")
		if entry.Event.Kind != account.EventUserSessionsRevoked || entry.Tag != "toast_7" || entry.Event.Change != entry.Event.Seq {
			t.Errorf("entry = %+v, want the change's user_sessions_revoked leading it, tagged toast_7", entry)
		}
		if got := seen.Load(); got != alice.ID {
			t.Errorf("ChangeTag saw user %d, want the admitted principal's %d", got, alice.ID)
		}
	})
	t.Run("never_on_a_public_route", func(t *testing.T) {
		t.Parallel()
		var calls atomic.Int64
		e := newEnv(t, envOptions{handler: func(c *Config) {
			c.ChangeTag = func(*http.Request, access.Principal) string { calls.Add(1); return "x" }
		}})
		cookie := e.aliceSession(t)
		rt := e.route(t, "authLogout")
		e.requireStatus(t, do(rt, request(rt, "", cookie)), http.StatusNoContent)
		if n := calls.Load(); n != 0 || lastEntry(t, e).Tag != "" {
			t.Errorf("a public route called ChangeTag %d times and tagged %q, want none", n, lastEntry(t, e).Tag)
		}
	})
	t.Run("malformed_runs_untagged", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t, envOptions{handler: func(c *Config) {
			c.ChangeTag = func(*http.Request, access.Principal) string { return "Bad.Tag" }
		}})
		const msg = "accesshttp: Config.ChangeTag answered a malformed tag; requests run untagged"
		rt := e.route(t, "authSessionsRevokeOthers")
		cookie := e.aliceSession(t)
		for range 3 {
			e.sessionCookie(t, "alice")
			e.requireStatus(t, do(rt, request(rt, "", cookie)), http.StatusNoContent)
			if tag := lastEntry(t, e).Tag; tag != "" {
				t.Errorf("a malformed tag wrote %q, want none", tag)
			}
		}
		if n := len(e.logs.Records(msg)); n != 1 {
			t.Errorf("%q logged %d times over 3 requests, want once", msg, n)
		}
		if !slices.ContainsFunc(e.logs.Records(msg), func(r slog.Record) bool { return r.Level == slog.LevelWarn }) {
			t.Errorf("%q not at WARN", msg)
		}
	})
}
