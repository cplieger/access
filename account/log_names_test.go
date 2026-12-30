package account_test

import (
	"testing"
	"time"

	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
)

// logRow is who an entry says it is about and by.
type logRow struct {
	kind              account.EventKind
	about, by, former string
}

func requireLogRows(t *testing.T, entries []account.LogEntry, want ...logRow) {
	t.Helper()
	if len(entries) != len(want) {
		t.Fatalf("%d entries, want %d: %+v", len(entries), len(want), entries)
	}
	for i := range entries {
		e := &entries[i]
		if got := (logRow{e.Event.Kind, e.Username, e.ActorUsername, e.FormerName}); got != want[i] {
			t.Errorf("entry %d = %+v, want %+v", i, got, want[i])
		}
	}
}

// The security log says who it was: each entry by the name its people had at
// that moment, also once somebody is renamed or deleted.
func TestSecurityLogNamesPeople(t *testing.T) {
	t.Parallel()
	f := newPW(t, pwOptions{})
	root := mustOwner(t, f.mem, "root@home")
	alice := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
	right := alice.Rights[0]
	admin := f.sessionPrincipal(t, root, time.Now())
	signIn := func(name string) {
		t.Helper()
		if _, err := f.login(t.Context(), clientAt(1), name, goodPassword); err != nil {
			t.Fatalf("%s's sign-in = %v", name, err)
		}
	}

	signIn("alice@home")
	name := "alice@work"
	if _, err := f.svc.UpdateUser(t.Context(), admin, alice.ID, account.UserChange{Username: &name}); err != nil {
		t.Fatalf("UpdateUser = %v", err)
	}
	signIn("alice@work")
	if _, err := f.svc.CreateAPIKey(t.Context(), account.OutOfBand("cli"), alice.ID, account.NewKey{Label: "ci", Rights: []string{right}}); err != nil {
		t.Fatalf("CreateAPIKey = %v", err)
	}
	if _, err := f.svc.DeleteUsers(t.Context(), admin, account.Deletion{Users: []int64{alice.ID}}); err != nil {
		t.Fatalf("DeleteUsers = %v", err)
	}
	// Somebody new by the old name is somebody else.
	passwordUser(t, f.mem, f.hasher, "alice@work", goodPassword)

	page, err := f.svc.SecurityLog(t.Context(), f.sessionPrincipal(t, root, time.Now()), account.LogFilter{OldestFirst: true})
	if err != nil {
		t.Fatalf("SecurityLog = %v", err)
	}
	requireLogRows(t, page.Entries,
		logRow{account.EventSignedIn, "alice@home", "", ""},
		logRow{account.EventUserRenamed, "alice@work", "root@home", "alice@home"},
		logRow{account.EventSignedIn, "alice@work", "", ""},
		logRow{account.EventKeyMinted, "alice@work", "", ""},
		logRow{account.EventUserDeleted, "alice@work", "root@home", ""},
		logRow{account.EventKeyRevoked, "alice@work", "root@home", ""},
	)
}

// The log's size takes the entry of a rename before the sign-ins under it. They
// keep the name of their time all the same.
func TestASignInKeepsItsNameWithoutTheRename(t *testing.T) {
	t.Parallel()
	f := newPW(t, pwOptions{edit: func(c *account.Config) { c.LogMaxChanges = 1 }})
	root := mustOwner(t, f.mem, "root@home")
	alice := passwordUser(t, f.mem, f.hasher, "first@home", goodPassword)
	admin := f.sessionPrincipal(t, root, time.Now())
	if _, err := f.login(t.Context(), clientAt(1), "first@home", goodPassword); err != nil {
		t.Fatalf("sign-in = %v", err)
	}
	for _, name := range []string{"second@home", "third@home"} {
		if _, err := f.svc.UpdateUser(t.Context(), admin, alice.ID, account.UserChange{Username: &name}); err != nil {
			t.Fatalf("UpdateUser = %v", err)
		}
	}
	requireLogRows(t, logOf(t, f.mem),
		logRow{account.EventSignedIn, "first@home", "", ""},
		logRow{account.EventUserRenamed, "third@home", "root@home", "second@home"},
	)
}

// A registration nobody approved ends with its name.
func TestAnExpiredRegistrationKeepsItsName(t *testing.T) {
	t.Parallel()
	p := newPW(t, pwOptions{})
	u := passwordUser(t, p.mem, p.hasher, "waiting@home", goodPassword)
	u.Enabled, u.WaitingApproval, u.CreatedAt = false, true, time.Now().Add(-account.WaitingRegistrationLifetime-time.Hour)
	if err := p.mem.UpdateUser(t.Context(), u); err != nil {
		t.Fatalf("UpdateUser: %v", err)
	}
	if n := account.SweepRegistrations(t.Context(), p.svc); n != 1 {
		t.Fatalf("SweepRegistrations = %d, want 1", n)
	}
	requireLogRows(t, logOf(t, p.mem), logRow{account.EventRegistrationExpired, "waiting@home", "", ""})
}

// An app's own work may end after its person was deleted: its entry still says
// who that was, by the name the request came with.
func TestAnAppsEntryNamesAnActorDeletedSince(t *testing.T) {
	t.Parallel()
	f := newFixture(t, options{})
	alice := mustUser(t, f.mem, "alice@home", userRights)
	p := f.sessionPrincipal(t, alice, time.Now())
	if err := accesstest.Direct(f.mem).DeleteUser(t.Context(), alice.ID); err != nil {
		t.Fatalf("DeleteUser: %v", err)
	}
	e, err := appendApp(t.Context(), f.svc, f.mem, account.AppEntry{Kind: "app.x", Actor: account.As(p)})
	if err != nil {
		t.Fatalf("AppendLog = %v", err)
	}
	if e.ActorUsername != "alice@home" || e.Event.Actor.UserID != alice.ID {
		t.Errorf("the entry is by %q, user %d; want alice@home, user %d", e.ActorUsername, e.Event.Actor.UserID, alice.ID)
	}
}

// A rename since the request came counts: the entry has the name of its time.
func TestAnAppsEntryNamesAnActorRenamedSince(t *testing.T) {
	t.Parallel()
	f := newFixture(t, options{})
	alice := mustUser(t, f.mem, "alice@home", userRights)
	p := f.sessionPrincipal(t, alice, time.Now())
	renamed := storedUser(t, f.mem, alice.ID)
	renamed.Username = "alice@work"
	if err := f.mem.UpdateUser(t.Context(), renamed); err != nil {
		t.Fatalf("UpdateUser: %v", err)
	}
	e, err := appendApp(t.Context(), f.svc, f.mem, account.AppEntry{Kind: "app.x", Actor: account.As(p)})
	if err != nil || e.ActorUsername != "alice@work" {
		t.Errorf("AppendLog = %q, %v; want alice@work", e.ActorUsername, err)
	}
}
