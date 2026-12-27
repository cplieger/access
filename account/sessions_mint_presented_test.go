package account_test

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
)

// sessionOf stores a full password session of u, last active ago before
// now.
func sessionOf(t *testing.T, s account.Store, u *access.User, ago time.Duration) access.Session {
	t.Helper()
	now := time.Now()
	return putSession(t, s, access.Session{
		ID: newSessionID(t), UserID: u.ID, AuthMethod: access.MethodPassword,
		CreatedAt: now.Add(-time.Hour), LastActivity: now.Add(-ago), AuthTime: now.Add(-time.Hour),
	})
}

// signedInAgain is every session_revoked entry carrying the signed_in_again
// detail, by the sessions it names.
func signedInAgain(t *testing.T, s account.Store) [][]string {
	t.Helper()
	var out [][]string
	for _, e := range revokedEntries(t, s) {
		if e.Detail == account.LogDetailSignedInAgain {
			out = append(out, e.Event.SessionIDs)
		}
	}
	return out
}

// TestFreshSignInReplacesPresented pins the fresh sign-in: the session the
// request presented is deleted before the MaxSessionsPerUser count and
// journalled as signed_in_again; a token no session holds changes nothing.
func TestFreshSignInReplacesPresented(t *testing.T) {
	t.Parallel()
	if account.LogDetailSignedInAgain != "signed_in_again" {
		t.Fatalf("LogDetailSignedInAgain = %q, want signed_in_again", account.LogDetailSignedInAgain)
	}
	// world is a fixture under MaxSessionsPerUser max holding password
	// user alice.
	world := func(t *testing.T, maxSessions int) (*pwFixture, *access.User) {
		t.Helper()
		p := newPW(t, pwOptions{
			rules: rulesWith(func(r *account.Rules) { r.MaxSessionsPerUser = maxSessions }),
		})
		return p, passwordUser(t, p.mem, p.hasher, "alice@home", goodPassword)
	}
	signIn := func(t *testing.T, p *pwFixture, presented access.Hash) account.SignedIn {
		t.Helper()
		c := clientAt(1)
		c.Presented = presented
		in, err := p.login(t.Context(), c, "alice@home", goodPassword)
		if err != nil {
			t.Fatalf("PasswordLogin = %v", err)
		}
		return in
	}
	t.Run("replaces_before_the_count", func(t *testing.T) {
		t.Parallel()
		p, alice := world(t, 2)
		other := sessionOf(t, p.mem, alice, 2*time.Minute)
		presented := sessionOf(t, p.mem, alice, time.Minute)
		in := signIn(t, p, presented.TokenHash)
		got := sessionIDsOf(t, p.fixture, alice.ID)
		want := []string{other.ID, in.Session.ID}
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Errorf("alice's sessions = %v, want the other device's %s and the new %s", got, other.ID, in.Session.ID)
		}
		if again := signedInAgain(t, p.mem); !slices.EqualFunc(again, [][]string{{presented.ID}}, slices.Equal[[]string]) {
			t.Errorf("signed_in_again entries = %v, want one naming %s", again, presented.ID)
		}
		if n := len(revokedEntries(t, p.mem)); n != 1 {
			t.Errorf("session_revoked entries = %d, want only the replacement's", n)
		}
	})
	t.Run("replacement_before_eviction", func(t *testing.T) {
		t.Parallel()
		p, alice := world(t, 1)
		older := sessionOf(t, p.mem, alice, 2*time.Minute)
		presented := sessionOf(t, p.mem, alice, time.Minute)
		in := signIn(t, p, presented.TokenHash)
		if got := sessionIDsOf(t, p.fixture, alice.ID); !slices.Equal(got, []string{in.Session.ID}) {
			t.Errorf("alice's sessions = %v, want only the new %s", got, in.Session.ID)
		}
		var named [][]string
		var details []string
		for _, e := range revokedEntries(t, p.mem) {
			named, details = append(named, e.Event.SessionIDs), append(details, e.Detail)
		}
		if !slices.EqualFunc(named, [][]string{{presented.ID}, {older.ID}}, slices.Equal[[]string]) || !slices.Equal(details, []string{account.LogDetailSignedInAgain, ""}) {
			t.Errorf("session_revoked entries = %v with details %q, want [%s] signed_in_again then the eviction of [%s]", named, details, presented.ID, older.ID)
		}
	})
	t.Run("missing_changes_nothing", func(t *testing.T) {
		t.Parallel()
		p, _ := world(t, 0)
		_, presented := access.GenerateSessionToken()
		signIn(t, p, presented)
		if n := len(revokedEntries(t, p.mem)); n != 0 {
			t.Errorf("session_revoked entries = %d, want none", n)
		}
	})
}

// TestSignInEndsPresentedOtherUser pins ASVS 5.0 V7.2.4 and the standard's
// rule 2.7: a sign-in ends the session its request presented even when that
// session is another account's, journalled as that account's
// session_revoked with signed_in_again. Setup is not a case: it runs on a
// store with no account, so no session can be presented.
func TestSignInEndsPresentedOtherUser(t *testing.T) {
	t.Parallel()
	for _, path := range creationPaths() {
		if strings.HasPrefix(path.name, "setup_") {
			continue
		}
		t.Run(path.name, func(t *testing.T) {
			t.Parallel()
			f := newOIDCFixture(t, rigFor(t, "subject-"+path.name), pwOptions{rules: func() account.Rules {
				return account.Rules{Provisioning: account.Provisioning{Enabled: true, Rights: userRights}}
			}})
			bob := passwordUser(t, f.mem, f.hasher, "bob@home", goodPassword)
			presented := sessionOf(t, f.mem, bob, time.Minute)
			c := localClient
			c.Presented = presented.TokenHash
			in, _, err := path.run(t, f, c)
			if err != nil || in.User == nil || in.User.ID == bob.ID {
				t.Fatalf("sign-in presenting bob's session = %+v, %v; want another account signed in", in.User, err)
			}
			if _, found, err := f.mem.SessionByHash(t.Context(), presented.TokenHash); err != nil || found {
				t.Errorf("bob's presented session after the sign-in: found %t, %v; want it ended", found, err)
			}
			var entries []account.LogEntry
			for _, e := range revokedEntries(t, f.mem) {
				if e.Event.UserID == bob.ID {
					entries = append(entries, e)
				}
			}
			if len(entries) != 1 || entries[0].Detail != account.LogDetailSignedInAgain || !slices.Equal(entries[0].Event.SessionIDs, []string{presented.ID}) {
				t.Errorf("bob's session_revoked entries = %+v, want one signed_in_again naming %s", entries, presented.ID)
			}
			if evs := eventsOf(f.events, account.EventSessionRevoked); !slices.ContainsFunc(evs, func(ev account.Event) bool {
				return ev.UserID == bob.ID && slices.Equal(ev.SessionIDs, []string{presented.ID})
			}) {
				t.Errorf("EventSessionRevoked = %+v, want one for bob naming %s", evs, presented.ID)
			}
		})
	}
}
