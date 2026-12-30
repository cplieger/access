package account_test

import (
	"testing"
	"time"

	"github.com/cplieger/access/account"
)

// The security log says who it was: each entry by the name its people had at
// that moment, also once somebody is renamed or deleted.
func TestSecurityLogNamesPeople(t *testing.T) {
	t.Parallel()
	f := newPW(t, pwOptions{})
	root := mustOwner(t, f.mem, "root@home")
	alice := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
	right := alice.Rights[0]
	admin := f.sessionPrincipal(t, root, time.Now())
	page := func() account.LogPage {
		t.Helper()
		p, err := f.svc.SecurityLog(t.Context(), f.sessionPrincipal(t, root, time.Now()), account.LogFilter{OldestFirst: true})
		if err != nil {
			t.Fatalf("SecurityLog = %v", err)
		}
		return p
	}
	type row struct {
		kind             account.EventKind
		about, by, ended string
	}
	requireRows := func(when string, want ...row) {
		t.Helper()
		p := page()
		if len(p.Entries) != len(want) {
			t.Fatalf("%s: %d entries, want %d: %+v", when, len(p.Entries), len(want), p.Entries)
		}
		for i := range p.Entries {
			ev := &p.Entries[i].Event
			got := row{ev.Kind, p.Username(ev.UserID, ev.Seq), p.Username(ev.Actor.UserID, ev.Seq), p.Entries[i].FormerName}
			if got != want[i] {
				t.Errorf("%s: entry %d = %+v, want %+v", when, i, got, want[i])
			}
		}
	}
	signIn := func(name string) {
		t.Helper()
		if _, err := f.login(t.Context(), clientAt(1), name, goodPassword); err != nil {
			t.Fatalf("%s's sign-in = %v", name, err)
		}
	}

	signIn("alice@home")
	requireRows("signed in", row{account.EventSignedIn, "alice@home", "", ""})

	name := "alice@work"
	if _, err := f.svc.UpdateUser(t.Context(), admin, alice.ID, account.UserChange{Username: &name}); err != nil {
		t.Fatalf("UpdateUser = %v", err)
	}
	signIn("alice@work")
	renamed := []row{
		{account.EventSignedIn, "alice@home", "", ""},
		{account.EventUserRenamed, "alice@home", "root@home", "alice@home"},
		{account.EventSignedIn, "alice@work", "", ""},
	}
	requireRows("renamed", renamed...)

	if _, err := f.svc.CreateAPIKey(t.Context(), account.OutOfBand("cli"), alice.ID, account.NewKey{Label: "ci", Rights: []string{right}}); err != nil {
		t.Fatalf("CreateAPIKey = %v", err)
	}
	if _, err := f.svc.DeleteUsers(t.Context(), admin, account.Deletion{Users: []int64{alice.ID}}); err != nil {
		t.Fatalf("DeleteUsers = %v", err)
	}
	// Somebody new by the old name is somebody else.
	passwordUser(t, f.mem, f.hasher, "alice@work", goodPassword)
	requireRows("deleted", append(renamed,
		row{account.EventKeyMinted, "alice@work", "", ""},
		row{account.EventUserDeleted, "alice@work", "root@home", "alice@work"},
		row{account.EventKeyRevoked, "alice@work", "root@home", ""},
	)...)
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
	if entries := logOf(t, p.mem); len(entries) != 1 || entries[0].FormerName != "waiting@home" {
		t.Errorf("log = %+v, want one entry with the name", entries)
	}
}

// Whoever follows the app's own log reads numbers: no event carries a name.
func TestUsernameOfNobody(t *testing.T) {
	t.Parallel()
	p := account.LogPage{Names: []account.LogName{{UserID: 1, Name: "old", Until: 5}, {UserID: 1, Name: "new"}, {UserID: 2, Name: "two"}}}
	for _, tc := range []struct {
		want string
		id   int64
		seq  uint64
	}{{"old", 1, 5}, {"new", 1, 6}, {"two", 2, 1}, {"", 0, 1}, {"", 3, 1}} {
		if got := p.Username(tc.id, tc.seq); got != tc.want {
			t.Errorf("Username(%d, %d) = %q, want %q", tc.id, tc.seq, got, tc.want)
		}
	}
}
