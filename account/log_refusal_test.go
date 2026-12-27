package account_test

import (
	"context"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/ratelimit"
)

// refusals is the log's refusal-class entries, oldest first.
func refusals(t *testing.T, s account.Store) []account.LogEntry {
	t.Helper()
	var out []account.LogEntry
	for _, e := range logOf(t, s) {
		if e.Class == account.LogClassRefusal {
			out = append(out, e)
		}
	}
	return out
}

// withRefusalRate gives the fixture a Limiter recording at most limit
// refusals per address per hour.
func withRefusalRate(t *testing.T, limit int) func(*account.Config) {
	return func(c *account.Config) {
		lcfg := ratelimit.DefaultConfig()
		lcfg.Devices = access.NewEphemeralSealer()
		lcfg.Refusal = ratelimit.Rate{Limit: limit, Window: time.Hour}
		l, err := ratelimit.New(t.Context(), lcfg)
		if err != nil {
			t.Fatalf("ratelimit.New: %v", err)
		}
		t.Cleanup(func() { _ = l.Shutdown(context.Background()) })
		c.Limiter = l
	}
}

// TestRecordRefusal checks the standard's rule 10.5: every refused
// authentication is recorded durably with its method and every internal ID
// known, in the accounts store, as a capped class of its own that never
// evicts another class's entry.
func TestRecordRefusal(t *testing.T) {
	t.Parallel()
	t.Run("one_refused_entry", func(t *testing.T) {
		t.Parallel()
		f := newFixture(t, options{})
		alice := mustUser(t, f.mem, "alice", access.RoleUser)
		_, hash := access.GenerateSessionToken()
		sess := &access.Session{ID: newSessionID(t), UserID: alice.ID, TokenHash: hash, AuthMethod: access.MethodPassword, UserAgent: "Firefox", Label: "laptop", CreatedAt: time.Now(), LastActivity: time.Now(), AuthTime: time.Now()}
		if err := f.mem.CreateSession(t.Context(), sess); err != nil {
			t.Fatalf("CreateSession: %v", err)
		}
		e := access.AuditEvent{Kind: "step_up.failure", Reason: "invalid_credentials", Method: access.MethodPassword, IP: "203.0.113.9", UserID: alice.ID, SessionID: sess.ID, KeyID: 4}
		if err := f.svc.RecordRefusal(t.Context(), e); err != nil {
			t.Fatalf("RecordRefusal = %v", err)
		}
		got := refusals(t, f.mem)
		if len(got) != 1 || len(logOf(t, f.mem)) != 1 {
			t.Fatalf("log = %+v, want one refusal-class entry", logOf(t, f.mem))
		}
		r := got[0]
		ev := r.Event
		if ev.Kind != account.EventRefused || ev.Refusal != "step_up.failure" || r.Detail != "invalid_credentials" || ev.Method != access.MethodPassword {
			t.Errorf("entry kind %q refusal %q detail %q method %q, want refused, step_up.failure, invalid_credentials, password", ev.Kind, ev.Refusal, r.Detail, ev.Method)
		}
		if ev.UserID != alice.ID || ev.KeyID != 4 || ev.Actor != (account.EventActor{SessionID: sess.ID, UserID: alice.ID}) {
			t.Errorf("entry user %d key %d actor %+v, want alice, key 4 and alice's session", ev.UserID, ev.KeyID, ev.Actor)
		}
		if r.IP.String() != "203.0.113.9" || r.ActorUserAgent != "Firefox" || r.ActorLabel != "laptop" {
			t.Errorf("entry IP %v agent %q label %q, want the event's address and the session's agent and label", r.IP, r.ActorUserAgent, r.ActorLabel)
		}
		if ev.Seq == 0 || ev.Change != ev.Seq || ev.At.IsZero() {
			t.Errorf("entry Seq %d Change %d At %v, want its own change, stamped", ev.Seq, ev.Change, ev.At)
		}
	})
	t.Run("username_names_the_subject", func(t *testing.T) {
		t.Parallel()
		f := newFixture(t, options{})
		alice := mustUser(t, f.mem, "alice", access.RoleUser)
		for _, name := range []string{"alice", "nobody"} {
			if err := f.svc.RecordRefusal(t.Context(), access.AuditEvent{Kind: "login.failure", Username: name}); err != nil {
				t.Fatalf("RecordRefusal(%s) = %v", name, err)
			}
		}
		got := refusals(t, f.mem)
		if len(got) != 2 {
			t.Fatalf("entries %+v, want two", got)
		}
		if got[0].Event.UserID != alice.ID || got[1].Event.UserID != 0 {
			t.Errorf("entries %+v, want alice's ID, then none for a name no account holds", got)
		}
		if got[1].IP.IsValid() {
			t.Errorf("an event with no address recorded IP %v, want none", got[1].IP)
		}
	})
	t.Run("flood_evicts_only_refusals", func(t *testing.T) {
		t.Parallel()
		f := newFixture(t, options{edit: func(c *account.Config) { c.LogMaxRefusals = 3 }})
		changes := createUsers(t, f, 2)
		alice := mustUser(t, f.mem, "alice", access.RoleUser)
		sessions := revokeSessions(t, f, alice, 1)
		for range 10 {
			if err := f.svc.RecordRefusal(t.Context(), access.AuditEvent{Kind: "login.failure", IP: "198.51.100.1"}); err != nil {
				t.Fatalf("RecordRefusal = %v", err)
			}
		}
		st := statsOf(t, f.mem)
		if r := st[account.LogClassRefusal]; r.Count != 3 || r.Evicted != 7 {
			t.Errorf("refusal class %+v, want Count 3, Evicted 7", r)
		}
		if c, s := st[account.LogClassChange], st[account.LogClassSession]; c.Count != len(changes) || c.Evicted != 0 || s.Count != len(sessions) || s.Evicted != 0 {
			t.Errorf("change %+v and session %+v classes, want %d and %d entries, none evicted", c, s, len(changes), len(sessions))
		}
	})
	t.Run("window_records_one_past_its_limit", func(t *testing.T) {
		t.Parallel()
		f := newFixture(t, options{edit: withRefusalRate(t, 2)})
		for range 6 {
			if err := f.svc.RecordRefusal(t.Context(), access.AuditEvent{Kind: "login.failure", Reason: "invalid_credentials", IP: "198.51.100.1"}); err != nil {
				t.Fatalf("RecordRefusal = %v", err)
			}
		}
		if err := f.svc.RecordRefusal(t.Context(), access.AuditEvent{Kind: "login.failure", Reason: "invalid_credentials", IP: "198.51.100.2"}); err != nil {
			t.Fatalf("RecordRefusal(other address) = %v", err)
		}
		got := refusals(t, f.mem)
		var details []string
		for _, e := range got {
			details = append(details, e.IP.String()+" "+e.Detail)
		}
		want := []string{"198.51.100.1 invalid_credentials", "198.51.100.1 invalid_credentials", "198.51.100.1 " + account.LogDetailRefusalsLimited, "198.51.100.2 invalid_credentials"}
		if len(details) != len(want) {
			t.Fatalf("recorded %v, want %v", details, want)
		}
		for i := range want {
			if details[i] != want[i] {
				t.Errorf("entry %d = %q, want %q", i, details[i], want[i])
			}
		}
	})
	t.Run("no_change_of_the_request", func(t *testing.T) {
		t.Parallel()
		f := newFixture(t, options{})
		ctx, rec, err := account.TrackChange(t.Context(), "toast")
		if err != nil {
			t.Fatal(err)
		}
		if err := f.svc.RecordRefusal(ctx, access.AuditEvent{Kind: "login.failure"}); err != nil {
			t.Fatalf("RecordRefusal = %v", err)
		}
		if got := refusals(t, f.mem); len(got) != 1 || got[0].Tag != "" || rec.ID() != 0 {
			t.Errorf("entries %+v, record ID %d, want one untagged entry and no change recorded", got, rec.ID())
		}
	})
	t.Run("admin_only", func(t *testing.T) {
		t.Parallel()
		f := newFixture(t, options{})
		admin := mustUser(t, f.mem, "root", access.RoleAdmin)
		alice := mustUser(t, f.mem, "alice", access.RoleUser)
		if err := f.svc.RecordRefusal(t.Context(), access.AuditEvent{Kind: "login.failure", UserID: alice.ID}); err != nil {
			t.Fatalf("RecordRefusal = %v", err)
		}
		page, err := f.svc.SecurityLog(t.Context(), f.sessionPrincipal(t, admin, time.Now()), account.LogFilter{})
		if err != nil || len(page.Entries) != 1 || page.Entries[0].Class != account.LogClassRefusal {
			t.Errorf("admin SecurityLog = %+v, %v, want the refused entry", page.Entries, err)
		}
		if _, err := f.svc.SecurityLog(t.Context(), f.sessionPrincipal(t, alice, time.Now()), account.LogFilter{UserID: alice.ID}); err == nil {
			t.Error("a regular user's SecurityLog of its own entries = nil, want refused")
		}
	})
}
