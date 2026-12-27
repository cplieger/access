package account_test

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
)

// adminFixture is a passkey-capable Service with the three key scopes,
// an owner root and a RoleUser alice, each holding goodPassword.
type adminFixture struct {
	*pkFixture
	root, alice *access.User
}

func newAdminFixture(t *testing.T, policy account.Policy, rules account.Rules) *adminFixture {
	t.Helper()
	rules.Scopes = keyRules().Scopes
	p := newPK(t, pwOptions{options: keyOptions(options{rules: func() account.Rules { return rules }}, policy)})
	return &adminFixture{
		pkFixture: p,
		root:      passwordOwner(t, p.pwFixture, "root"),
		alice:     passwordUser(t, p.mem, p.hasher, "alice", goodPassword),
	}
}

// signedIn stores a full session of u and returns its token.
func (f *adminFixture) signedIn(t *testing.T, u *access.User) (access.Session, access.Secret) {
	t.Helper()
	p, token := f.signedInVia(t, u, access.MethodPassword)
	for _, s := range sessionsOf(t, f.mem, u.ID) {
		if s.ID == p.SessionID {
			return s, token
		}
	}
	t.Fatalf("session %s not stored", p.SessionID)
	return access.Session{}, token
}

func idsOf(ss []access.Session) []string {
	ids := make([]string, len(ss))
	for i := range ss {
		ids[i] = ss[i].ID
	}
	return ids
}

// TestRevokeUserSessionsEndsOneThenAll pins ASVS 5.0 V7.4.5 (an
// administrator can terminate an individual user's sessions) and the
// security standard's rule 3.12 (offboarding ends the person's sessions):
// an owner lists alice's live sessions, oldest first, ends one, which then
// no longer authenticates, then ends the rest and is told how many, each
// change journalled with the owner as its actor.
func TestRevokeUserSessionsEndsOneThenAll(t *testing.T) {
	t.Parallel()
	f := newAdminFixture(t, nil, account.Rules{})
	first, firstToken := f.signedIn(t, f.alice)
	second, secondToken := f.signedIn(t, f.alice)
	third, _ := f.signedIn(t, f.alice)
	stale := liveSession(t, f.alice)
	stale.CreatedAt, stale.LastActivity = time.Now().Add(-48*time.Hour), time.Now().Add(-48*time.Hour)
	putSession(t, f.mem, stale)
	p := f.sessionPrincipal(t, f.root, time.Now())
	actor := account.EventActor{SessionID: p.SessionID, UserID: f.root.ID}

	listed, err := f.svc.UserSessions(t.Context(), account.As(p), f.alice.ID)
	if err != nil {
		t.Fatalf("UserSessions = %v", err)
	}
	if got, want := idsOf(listed), idsOf([]access.Session{first, second, third}); !slices.Equal(got, want) {
		t.Errorf("UserSessions = %v, want the three live sessions oldest first %v", got, want)
	}

	n, err := f.svc.RevokeUserSessions(t.Context(), account.As(p), f.alice.ID, first.ID)
	if err != nil || n != 1 {
		t.Fatalf("RevokeUserSessions(one) = %d, %v; want 1, nil", n, err)
	}
	if _, err := f.authenticate(t.Context(), firstToken); !errors.Is(err, access.ErrUnauthenticated) {
		t.Errorf("the ended session authenticates: %v", err)
	}
	if _, err := f.authenticate(t.Context(), secondToken); err != nil {
		t.Errorf("a session left alive no longer authenticates: %v", err)
	}
	ended := eventsOf(f.events, account.EventSessionRevoked)
	if len(ended) != 1 || ended[0].UserID != f.alice.ID || !slices.Equal(ended[0].SessionIDs, []string{first.ID}) || ended[0].Actor != actor {
		t.Errorf("session_revoked = %+v, want alice's %s by root", ended, first.ID)
	}

	n, err = f.svc.RevokeUserSessions(t.Context(), account.As(p), f.alice.ID, "")
	if err != nil || n != 3 {
		t.Fatalf("RevokeUserSessions(all) = %d, %v; want the 3 left, nil", n, err)
	}
	if left := sessionsOf(t, f.mem, f.alice.ID); len(left) != 0 {
		t.Errorf("alice holds %d sessions after all were ended", len(left))
	}
	want := []string{second.ID, third.ID, stale.ID}
	slices.Sort(want)
	all := eventsOf(f.events, account.EventUserSessionsRevoked)
	if len(all) != 1 || all[0].UserID != f.alice.ID || !slices.Equal(all[0].SessionIDs, want) || all[0].Actor != actor {
		t.Errorf("user_sessions_revoked = %+v, want alice's %v by root", all, want)
	}
	if _, err := f.authenticate(t.Context(), secondToken); !errors.Is(err, access.ErrUnauthenticated) {
		t.Errorf("a session ended with all authenticates: %v", err)
	}

	mark := len(f.events.all())
	if n, err := f.svc.RevokeUserSessions(t.Context(), account.As(p), f.alice.ID, ""); err != nil || n != 0 {
		t.Errorf("RevokeUserSessions(all) of a user with none = %d, %v; want 0, nil", n, err)
	}
	if got := len(f.events.all()) - mark; got != 0 {
		t.Errorf("ending no session emitted %d events, want none", got)
	}
}

// TestRevokeUserSessionsNotFound checks existence after authority: an
// unknown session, another user's session named under alice, and an
// unknown user are ErrNotFound and end nothing.
func TestRevokeUserSessionsNotFound(t *testing.T) {
	t.Parallel()
	f := newAdminFixture(t, nil, account.Rules{})
	bob := passwordUser(t, f.mem, f.hasher, "bob", goodPassword)
	bobs, _ := f.signedIn(t, bob)
	f.signedIn(t, f.alice)
	a := account.As(f.sessionPrincipal(t, f.root, time.Now()))
	for name, call := range map[string]func() error{
		"unknown_session": func() error {
			_, err := f.svc.RevokeUserSessions(t.Context(), a, f.alice.ID, newSessionID(t))
			return err
		},
		"other_users":  func() error { _, err := f.svc.RevokeUserSessions(t.Context(), a, f.alice.ID, bobs.ID); return err },
		"unknown_user": func() error { _, err := f.svc.RevokeUserSessions(t.Context(), a, 999999, ""); return err },
		"list_unknown": func() error { _, err := f.svc.UserSessions(t.Context(), a, 999999); return err },
	} {
		if err := call(); !errors.Is(err, account.ErrNotFound) {
			t.Errorf("%s = %v, want ErrNotFound", name, err)
		}
	}
	if len(sessionsOf(t, f.mem, bob.ID)) != 1 || len(sessionsOf(t, f.mem, f.alice.ID)) != 1 {
		t.Error("a refused call ended a session")
	}
}

// TestUserSessionsAdmission pins who may act (the security standard's
// rules 1.13 and 3.12, and its owner protections): a RoleUser is refused
// not_admin, an admin that is no owner never reaches an owner
// (owner_target), a manage_users key never ends an admin's sessions
// (admin_target), an admin-scope key lists, and the admin socket reaches
// anyone. A refusal ends nothing.
func TestUserSessionsAdmission(t *testing.T) {
	t.Parallel()
	f := newAdminFixture(t, nil, account.Rules{})
	admin := mustUser(t, f.mem, "admin", access.RoleAdmin)
	bob := passwordUser(t, f.mem, f.hasher, "bob", goodPassword)
	for _, u := range []*access.User{f.root, admin, f.alice} {
		f.signedIn(t, u)
	}
	held := func() int {
		return len(sessionsOf(t, f.mem, f.root.ID)) + len(sessionsOf(t, f.mem, admin.ID)) + len(sessionsOf(t, f.mem, f.alice.ID))
	}
	users := account.As(f.keyPrincipal(t, f.root, scopeUsers))
	asBob, asAdmin := account.As(f.sessionPrincipal(t, bob, time.Now())), account.As(f.sessionPrincipal(t, admin, time.Now()))
	before := held()
	for _, tc := range []struct {
		actor  account.Actor
		name   string
		reason string
		target int64
	}{
		{name: "user_on_user", actor: asBob, target: f.alice.ID, reason: account.ReasonNotAdmin},
		{name: "admin_on_owner", actor: asAdmin, target: f.root.ID, reason: account.ReasonOwnerTarget},
		{name: "key_on_admin", actor: users, target: admin.ID, reason: account.ReasonAdminTarget},
		{name: "key_on_owner", actor: users, target: f.root.ID, reason: account.ReasonAdminTarget},
	} {
		if _, err := f.svc.RevokeUserSessions(t.Context(), tc.actor, tc.target, ""); reason(err) != tc.reason {
			t.Errorf("%s: RevokeUserSessions = %v, want %s", tc.name, err, tc.reason)
		}
	}
	if _, err := f.svc.UserSessions(t.Context(), asBob, f.alice.ID); reason(err) != account.ReasonNotAdmin {
		t.Errorf("a RoleUser's UserSessions = %v, want not_admin", err)
	}
	if _, err := f.svc.UserSessions(t.Context(), asAdmin, f.root.ID); reason(err) != account.ReasonOwnerTarget {
		t.Errorf("an admin's UserSessions of an owner = %v, want owner_target", err)
	}
	if got := held(); got != before {
		t.Fatalf("refused calls left %d of %d sessions", got, before)
	}
	if _, err := f.svc.UserSessions(t.Context(), account.As(f.keyPrincipal(t, f.root, scopeAdmin)), admin.ID); err != nil {
		t.Errorf("an admin-scope key's UserSessions = %v, want nil", err)
	}
	if _, err := f.svc.UserSessions(t.Context(), account.As(f.keyPrincipal(t, f.root, scopeUsers)), admin.ID); !errors.Is(err, account.ErrScopeRequired) {
		t.Errorf("a manage_users key's UserSessions = %v, want ErrScopeRequired", err)
	}
	if n, err := f.svc.RevokeUserSessions(t.Context(), users, f.alice.ID, ""); err != nil || n != 1 {
		t.Errorf("a manage_users key's RevokeUserSessions of a RoleUser = %d, %v; want 1, nil", n, err)
	}
	if n, err := f.svc.RevokeUserSessions(t.Context(), account.OutOfBand("socket"), f.root.ID, ""); err != nil || n != 1 {
		t.Errorf("the admin socket's RevokeUserSessions of the owner = %d, %v; want 1, nil", n, err)
	}
	stale := f.sessionPrincipal(t, f.root, time.Now().Add(-time.Hour))
	if _, err := f.svc.RevokeUserSessions(t.Context(), account.As(stale), admin.ID, ""); !errors.Is(err, access.ErrRecentAuthRequired) {
		t.Errorf("an owner's session past RecentAuth = %v, want ErrRecentAuthRequired", err)
	}
}

// TestUserSessionsSingleOwner checks SingleOwnerPolicy's arm: the owner
// reaches its own sessions and the admin socket reaches them too.
func TestUserSessionsSingleOwner(t *testing.T) {
	t.Parallel()
	p := newPK(t, pwOptions{edit: func(c *account.Config) { c.Policy = account.SingleOwnerPolicy{} }})
	owner := passwordOwner(t, p.pwFixture, "owner")
	pr := p.sessionPrincipal(t, owner, time.Now())
	if listed, err := p.svc.UserSessions(t.Context(), account.As(pr), owner.ID); err != nil || len(listed) != 1 {
		t.Errorf("the owner's UserSessions = %d sessions, %v; want its 1, nil", len(listed), err)
	}
	if n, err := p.svc.RevokeUserSessions(t.Context(), account.OutOfBand("socket"), owner.ID, ""); err != nil || n != 1 {
		t.Errorf("the admin socket's RevokeUserSessions = %d, %v; want 1, nil", n, err)
	}
}

// TestAdminReadsRereadKey checks that the two admin reads decide a key's
// authority from its stored records inside their read, never from the
// request's Principal (the security standard's rule 3.11, checked per use
// against the current principal): an admin-scope key whose admin was
// disabled, or whose record was deleted, after it authenticated is refused
// key_not_current and reads nothing.
func TestAdminReadsRereadKey(t *testing.T) {
	t.Parallel()
	for name, revoke := range map[string]func(t *testing.T, f *adminFixture, kim *access.User, k access.Key){
		"user_disabled": func(t *testing.T, f *adminFixture, kim *access.User, _ access.Key) {
			kim.Enabled = false
			if err := f.mem.UpdateUser(t.Context(), kim); err != nil {
				t.Fatalf("UpdateUser: %v", err)
			}
		},
		"key_deleted": func(t *testing.T, f *adminFixture, kim *access.User, k access.Key) {
			if err := f.mem.DeleteAPIKey(t.Context(), access.KeyRef{ID: k.ID, UserID: kim.ID}); err != nil {
				t.Fatalf("DeleteAPIKey: %v", err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newAdminFixture(t, nil, account.Rules{})
			kim := mustUser(t, f.mem, "kim", access.RoleAdmin)
			p, k := f.keyPrincipalFor(t, f.authn, kim, time.Time{}, nil, scopeAdmin)
			revoke(t, f, kim, k)
			if _, err := f.svc.UserSessions(t.Context(), account.As(p), f.alice.ID); reason(err) != account.ReasonKeyNotCurrent {
				t.Errorf("UserSessions = %v, want key_not_current", err)
			}
			if _, err := f.svc.UserPasskeys(t.Context(), account.As(p), f.alice.ID); reason(err) != account.ReasonKeyNotCurrent {
				t.Errorf("UserPasskeys = %v, want key_not_current", err)
			}
		})
	}
}
