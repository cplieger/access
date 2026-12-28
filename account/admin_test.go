package account_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/webauthn"
)

// writeCalls names every faultStore call that writes.
var writeCalls = []string{
	"CreateUser", "CreateInitialUser", "UpdateUser", "DeleteUser", "CreateSession", "UpdateSessionActivity",
	"RotateSession", "UpdateSessionLabel", "DeleteSession", "DeleteSessionByHash", "DeleteUserSessions",
	"CreatePasskey", "UpdatePasskeyAfterLogin", "RenamePasskey", "DeletePasskey", "DeleteUserPasskeys",
	"CreateAPIKey", "DeleteAPIKey", "DeleteUserAPIKeys", "TouchAPIKey", "UpdateAPIKeySecret", "UpdateAPIKeyLabel",
	"CreateOneTimeToken",
	"ConsumeOneTimeToken", "DeleteOneTimeToken", "DeleteOneTimeTokens", "DeleteOneTimeTokensIssuedBy", "CreateKeyAttribution",
	"PutAuthFailure", "DeleteAuthFailures", "PruneAuthFailures", "Descope",
}

// writesOf is the recorded write calls, by name, in order.
func writesOf(fs *faultStore) []string {
	var names []string
	for _, c := range fs.recorded() {
		if slices.Contains(writeCalls, c.name) {
			names = append(names, c.name)
		}
	}
	return names
}

// adminWorld is a key-scoped fixture over a faultStore with an admin root,
// root's recent full session pr, and a user without users alice.
type adminWorld struct {
	f     *fixture
	fs    *faultStore
	root  *access.User
	alice *access.User
	pr    access.Principal
}

func newAdminWorld(t *testing.T, o options, policy account.Policy) *adminWorld {
	t.Helper()
	fs := newFaultStore()
	o.store = fs
	f := newFixture(t, keyOptions(o, policy))
	w := &adminWorld{f: f, fs: fs, root: mustOwner(t, f.mem, "root@home"), alice: mustUser(t, f.mem, "alice@home", userRights)}
	w.pr = f.sessionPrincipal(t, w.root, time.Now())
	return w
}

// stored reads user id from the store, nil when it is gone.
func stored(t *testing.T, f *fixture, id int64) *access.User {
	t.Helper()
	u, found, err := f.mem.UserByID(t.Context(), id)
	if err != nil {
		t.Fatalf("UserByID: %v", err)
	}
	if !found {
		return nil
	}
	return u
}

// fastHasher hashes at fastParams, for users a test seeds with a password.
func fastHasher(t testing.TB) *access.Hasher {
	t.Helper()
	h, err := access.NewHasher(access.HasherConfig{Params: fastParams})
	if err != nil {
		t.Fatalf("NewHasher: %v", err)
	}
	return h
}

// accept redeems an invite with goodPassword.
func (f *fixture) accept(t testing.TB, token access.Secret) (account.SignedIn, error) {
	t.Helper()
	return completed(f.svc.AcceptInvitePassword(t.Context(), localClient, account.AcceptInvite{Token: token, Password: access.NewSecret(goodPassword)}))
}

func TestUpdateUser(t *testing.T) {
	t.Parallel()
	t.Run("both_or_neither", func(t *testing.T) {
		t.Parallel()
		for n := 1; n <= 4; n++ {
			w := newAdminWorld(t, options{}, nil)
			w.f.sessionPrincipal(t, w.alice, time.Now())
			w.f.mint(t, account.OutOfBand("socket"), w.alice.ID, account.NewKey{Label: uniqueLabel(), Rights: []string{"read"}})
			before := w.f.events.all()
			w.fs.failWrite(n)
			got, err := w.f.svc.UpdateUser(t.Context(), w.pr, w.alice.ID, account.UserChange{Rights: new(adminRights), Enabled: new(false)})
			w.fs.failWrite(0)
			if !errors.Is(err, access.ErrAuthBackend) || got != nil {
				t.Errorf("write %d failing: UpdateUser = %v, %v; want ErrAuthBackend and no user", n, got, err)
			}
			if u := stored(t, w.f, w.alice.ID); u.May(access.RightUsers) || !u.Enabled {
				t.Errorf("write %d failing: alice is %s, enabled %t; want both old values", n, u.Rights, u.Enabled)
			}
			if len(sessionsOf(t, w.f.mem, w.alice.ID)) != 1 || len(keysOf(t, w.f.mem, w.alice.ID)) != 1 {
				t.Errorf("write %d failing: alice's session or key is gone", n)
			}
			if after := w.f.events.all(); len(after) != len(before) {
				t.Errorf("write %d failing: %d events fired", n, len(after)-len(before))
			}
		}
	})
	t.Run("combined_user_set", func(t *testing.T) {
		t.Parallel()
		pol := &recordingPolicy{inner: account.RightsPolicy{}}
		w := newAdminWorld(t, options{}, pol)
		ann := mustUser(t, w.f.mem, "ann@home", adminRights)
		if _, err := w.f.svc.UpdateUser(t.Context(), w.pr, ann.ID, account.UserChange{Rights: new(userRights), Enabled: new(false)}); err != nil {
			t.Fatalf("demote and disable ann = %v", err)
		}
		ds := pol.taken()
		if len(ds) != 2 || ds[0].Op != account.OpSetRights || ds[1].Op != account.OpSetEnabled {
			t.Fatalf("decisions = %+v, want OpSetRights then OpSetEnabled", ds)
		}
		for _, u := range ds[1].Users {
			if u.ID == ann.ID && u.May(access.RightUsers) {
				t.Errorf("OpSetEnabled saw ann as %s, want the demotion applied", u.Rights)
			}
		}
	})
	t.Run("no_change", func(t *testing.T) {
		t.Parallel()
		w := newAdminWorld(t, options{}, nil)
		if _, err := w.f.svc.UpdateUser(t.Context(), w.pr, w.alice.ID, account.UserChange{}); !errors.Is(err, account.ErrNoChange) {
			t.Errorf("UpdateUser with no field = %v, want ErrNoChange", err)
		}
	})
	t.Run("returns_the_committed_user", func(t *testing.T) {
		t.Parallel()
		w := newAdminWorld(t, options{}, nil)
		got, err := w.f.svc.UpdateUser(t.Context(), w.pr, w.alice.ID, account.UserChange{Enabled: new(false)})
		if err != nil {
			t.Fatalf("UpdateUser = %v", err)
		}
		rows, err := w.f.svc.Users(t.Context(), w.pr, account.UserFilter{})
		if err != nil {
			t.Fatalf("Users = %v", err)
		}
		i := slices.IndexFunc(rows, func(r account.ListedUser) bool { return r.User.ID == w.alice.ID })
		if i < 0 || !rows[i].User.UpdatedAt.Equal(got.UpdatedAt) || rows[i].User.Enabled || got.Enabled || !slices.Equal(rows[i].User.Rights, got.Rights) {
			t.Errorf("returned %+v, want the Users row %+v", got, rows)
		}
	})
	t.Run("policy_before_existence", func(t *testing.T) {
		t.Parallel()
		pol := &recordingPolicy{inner: account.RightsPolicy{}}
		w := newAdminWorld(t, options{}, pol)
		up := w.f.sessionPrincipal(t, w.alice, time.Now())
		same := account.UserChange{Rights: new(adminRights), Enabled: new(true)}
		for name, id := range map[string]int64{"existing": w.root.ID, "missing": 9999} {
			got, err := w.f.svc.UpdateUser(t.Context(), up, id, same)
			if !errors.Is(err, account.ErrPolicyRefused) || got != nil {
				t.Errorf("%s: a user without users's all-equal UpdateUser = %v, %v; want ErrPolicyRefused and no user", name, got, err)
			}
		}
		if ds := pol.taken(); len(ds) != 2 || ds[0].Op != account.OpSetRights || ds[1].Op != account.OpSetRights || (ds[0].Target == nil) == (ds[1].Target == nil) {
			t.Errorf("decisions = %d, want one OpSetRights with the admin and one with a nil Target", len(ds))
		}
		w.fs.resetRecord()
		events := len(w.f.events.all())
		got, err := w.f.svc.UpdateUser(t.Context(), w.pr, w.alice.ID, account.UserChange{Rights: new(userRights), Enabled: new(true)})
		if err != nil || got.ID != w.alice.ID {
			t.Errorf("an admin's all-equal UpdateUser = %v, %v; want alice", got, err)
		}
		if ws := writesOf(w.fs); len(ws) != 0 {
			t.Errorf("an all-equal UpdateUser wrote %v", ws)
		}
		if ds := pol.taken()[2:]; len(ds) != 2 || ds[0].Op != account.OpSetRights || ds[1].Op != account.OpSetEnabled {
			t.Errorf("the all-equal call asked %+v, want OpSetRights and OpSetEnabled", ds)
		}
		if n := len(w.f.events.all()); n != events {
			t.Errorf("an all-equal UpdateUser emitted %d events", n-events)
		}
		if _, err := w.f.svc.UpdateUser(t.Context(), w.pr, 9999, same); !errors.Is(err, account.ErrNotFound) {
			t.Errorf("an admin's UpdateUser on a missing ID = %v, want ErrNotFound", err)
		}
	})
	t.Run("role_change_revokes_sessions", func(t *testing.T) {
		t.Parallel()
		w := newAdminWorld(t, options{}, nil)
		sp := w.f.sessionPrincipal(t, w.alice, time.Now())
		key := w.f.mint(t, account.OutOfBand("socket"), w.alice.ID, account.NewKey{Label: uniqueLabel(), Rights: []string{"read"}})
		if _, err := w.f.svc.UpdateUser(t.Context(), w.pr, w.alice.ID, account.UserChange{Rights: new(adminRights)}); err != nil {
			t.Fatalf("promote alice = %v", err)
		}
		if n := len(sessionsOf(t, w.f.mem, w.alice.ID)); n != 0 {
			t.Errorf("alice keeps %d sessions after her rights change", n)
		}
		if !slices.Contains(keyIDs(keysOf(t, w.f.mem, w.alice.ID)), key.key.ID) {
			t.Error("a rights change deleted alice's key")
		}
		evs := eventsOf(w.f.events, account.EventRightsChanged)
		if len(evs) != 1 || evs[0].UserID != w.alice.ID || !slices.Equal(evs[0].SessionIDs, []string{sp.SessionID}) || evs[0].Actor.SessionID != w.pr.SessionID {
			t.Errorf("EventRightsChanged = %+v, want one for alice naming her session and the admin", evs)
		}
	})
}

// TestLastOwnerConcurrent: at least one enabled owner always
// exists; two owners removing each other concurrently leave one.
func TestLastOwnerConcurrent(t *testing.T) {
	t.Parallel()
	for round := range 20 {
		f := newFixture(t, options{})
		a := mustOwner(t, f.mem, "ann@home")
		b := mustOwner(t, f.mem, "ben")
		pa := f.sessionPrincipal(t, a, time.Now())
		pb := f.sessionPrincipal(t, b, time.Now())
		var wg sync.WaitGroup
		errs := make([]error, 2)
		start := make(chan struct{})
		wg.Go(func() {
			<-start
			_, errs[0] = f.svc.SetOwner(t.Context(), account.As(pa), b.ID, false)
		})
		wg.Go(func() {
			<-start
			_, errs[1] = f.svc.SetOwner(t.Context(), account.As(pb), a.ID, false)
		})
		close(start)
		wg.Wait()
		ok := 0
		for _, err := range errs {
			switch {
			case err == nil:
				ok++
			case reason(err) != "last_owner" && reason(err) != "not_owner":
				t.Errorf("round %d: the losing removal = %v, want last_owner or not_owner", round, err)
			}
		}
		owners := 0
		for _, id := range []int64{a.ID, b.ID} {
			if stored(t, f, id).Owner {
				owners++
			}
		}
		if ok != 1 || owners != 1 {
			t.Errorf("round %d: %d removals succeeded and %d owners remain, want exactly one of each", round, ok, owners)
		}
	}
}

func TestPolicyBeforeExistence(t *testing.T) {
	t.Parallel()
	w := newAdminWorld(t, options{}, nil)
	up := w.f.sessionPrincipal(t, w.alice, time.Now())
	ops := map[string]func(id int64) (any, error){
		"UpdateUser": func(id int64) (any, error) {
			u, err := w.f.svc.UpdateUser(t.Context(), up, id, account.UserChange{Enabled: new(true)})
			return u, err
		},
		"DeleteUser": func(id int64) (any, error) { return nil, w.f.svc.DeleteUser(t.Context(), up, id) },
	}
	for name, op := range ops {
		w.fs.resetRecord()
		got, existing := op(w.root.ID)
		_, missing := op(9999)
		if !errors.Is(existing, account.ErrPolicyRefused) || existing.Error() != missing.Error() {
			t.Errorf("%s: existing = %v, missing = %v; want one identical ErrPolicyRefused", name, existing, missing)
		}
		if u, isUser := got.(*access.User); isUser && u != nil {
			t.Errorf("%s returned user data %+v with its refusal", name, u)
		}
		if ws := writesOf(w.fs); len(ws) != 0 {
			t.Errorf("%s wrote %v", name, ws)
		}
	}
}

func TestDisableDeletesKeysAndSessions(t *testing.T) {
	t.Parallel()
	w := newAdminWorld(t, options{}, account.RightsPolicy{})
	s1 := w.f.sessionPrincipal(t, w.alice, time.Now())
	s2 := w.f.sessionPrincipal(t, w.alice, time.Now())
	k1 := w.f.mint(t, account.As(s1), w.alice.ID, account.NewKey{Label: uniqueLabel(), Rights: []string{"read"}})
	k2 := w.f.mint(t, account.OutOfBand("socket"), w.alice.ID, account.NewKey{Label: uniqueLabel(), Rights: []string{"read"}})
	if _, err := w.f.svc.UpdateUser(t.Context(), w.pr, w.alice.ID, account.UserChange{Enabled: new(false)}); err != nil {
		t.Fatalf("disable alice = %v", err)
	}
	if n, k := len(sessionsOf(t, w.f.mem, w.alice.ID)), len(keysOf(t, w.f.mem, w.alice.ID)); n != 0 || k != 0 {
		t.Errorf("after the disable alice holds %d sessions and %d keys, want none", n, k)
	}
	dis := eventsOf(w.f.events, account.EventUserDisabled)
	if len(dis) != 1 || len(dis[0].SessionIDs) != 2 || !slices.Contains(dis[0].SessionIDs, s2.SessionID) {
		t.Errorf("EventUserDisabled = %+v, want alice's two sessions", dis)
	}
	revoked := eventsOf(w.f.events, account.EventKeyRevoked)
	ids := []int64{}
	for _, ev := range revoked {
		ids = append(ids, ev.KeyID)
	}
	if !slices.Equal(ids, []int64{k1.key.ID, k2.key.ID}) {
		t.Errorf("EventKeyRevoked for keys %v, want %v", ids, []int64{k1.key.ID, k2.key.ID})
	}
	if _, err := w.f.svc.UpdateUser(t.Context(), w.pr, w.alice.ID, account.UserChange{Enabled: new(true)}); err != nil {
		t.Fatalf("re-enable alice = %v", err)
	}
	if n, k := len(sessionsOf(t, w.f.mem, w.alice.ID)), len(keysOf(t, w.f.mem, w.alice.ID)); n != 0 || k != 0 {
		t.Errorf("re-enabling restored %d sessions and %d keys", n, k)
	}
	if evs := eventsOf(w.f.events, account.EventUserEnabled); len(evs) != 1 || evs[0].UserID != w.alice.ID {
		t.Errorf("EventUserEnabled = %+v, want one for alice", evs)
	}
}

// inviteCase is a change to a user that may end the open invites no key
// issued. run makes it and answers who made it.
type inviteCase struct {
	run       func(t *testing.T, w *adminWorld, target *access.User) (account.EventActor, error)
	rights    []string
	endKeys   bool // Rules.RevokeKeysOnCredentialChange
	withdrawn bool
}

func inviteCases() map[string]inviteCase {
	byRoot := func(change func(ctx context.Context, w *adminWorld, id int64) error) func(t *testing.T, w *adminWorld, target *access.User) (account.EventActor, error) {
		return func(t *testing.T, w *adminWorld, target *access.User) (account.EventActor, error) {
			return actorOf(w.pr), change(t.Context(), w, target.ID)
		}
	}
	byHost := func(change func(t *testing.T, w *adminWorld, host account.Actor, target *access.User) error) func(t *testing.T, w *adminWorld, target *access.User) (account.EventActor, error) {
		return func(t *testing.T, w *adminWorld, target *access.User) (account.EventActor, error) {
			return account.EventActor{OutOfBand: "socket"}, change(t, w, account.OutOfBand("socket"), target)
		}
	}
	setPassword := func(t *testing.T, w *adminWorld, target *access.User) (account.EventActor, error) {
		p := w.f.sessionPrincipal(t, target, time.Now())
		_, err := w.f.svc.SetPassword(t.Context(), localClient, p, access.Secret{}, access.NewSecret(newPassword))
		return actorOf(p), err
	}
	issue := func(in account.TemporaryPasswordOptions) func(t *testing.T, w *adminWorld, host account.Actor, target *access.User) error {
		return func(t *testing.T, w *adminWorld, host account.Actor, target *access.User) error {
			_, err := w.f.svc.SetTemporaryPassword(t.Context(), host, target.ID, in)
			return err
		}
	}
	relink := func(in account.TemporaryPasswordOptions) func(t *testing.T, w *adminWorld, host account.Actor, target *access.User) error {
		return func(t *testing.T, w *adminWorld, host account.Actor, target *access.User) error {
			linkIdentity(t, w.f.mem, target, access.OIDCIdentity{Issuer: "https://idp.example", Subject: "target"})
			_, err := w.f.svc.AdminRelinkOIDC(t.Context(), host, target.ID, in)
			return err
		}
	}
	deleteUser := func(ctx context.Context, w *adminWorld, id int64) error { return w.f.svc.DeleteUser(ctx, w.pr, id) }
	keep := account.TemporaryPasswordOptions{KeepKeys: true}
	return map[string]inviteCase{
		"disable_admin": {rights: adminRights, withdrawn: true, run: byRoot(updateWith(account.UserChange{Enabled: new(false)}))},
		"demote_admin":  {rights: adminRights, withdrawn: true, run: byRoot(updateWith(account.UserChange{Rights: new(userRights)}))},
		"delete_admin":  {rights: adminRights, withdrawn: true, run: byRoot(deleteUser)},
		"rename_admin":  {rights: adminRights, run: byRoot(updateWith(account.UserChange{Username: new("renamed@home")}))},
		"disable_user":  {rights: userRights, run: byRoot(updateWith(account.UserChange{Enabled: new(false)}))},
		"promote_user":  {rights: userRights, run: byRoot(updateWith(account.UserChange{Rights: new(adminRights)}))},
		"delete_user":   {rights: userRights, run: byRoot(deleteUser)},
		"remove_owner": {rights: adminRights, withdrawn: true, run: func(t *testing.T, w *adminWorld, target *access.User) (account.EventActor, error) {
			target.Owner = true
			if err := w.f.mem.UpdateUser(t.Context(), target); err != nil {
				t.Fatalf("UpdateUser: %v", err)
			}
			_, err := w.f.svc.SetOwner(t.Context(), account.As(w.pr), target.ID, false)
			return actorOf(w.pr), err
		}},
		"temporary_password":              {rights: adminRights, withdrawn: true, run: byHost(issue(account.TemporaryPasswordOptions{}))},
		"temporary_password_keeping_keys": {rights: adminRights, run: byHost(issue(keep))},
		"temporary_password_of_a_user":    {rights: userRights, run: byHost(issue(account.TemporaryPasswordOptions{}))},
		"relink":                          {rights: adminRights, withdrawn: true, run: byHost(relink(account.TemporaryPasswordOptions{}))},
		"relink_keeping_keys":             {rights: adminRights, run: byHost(relink(keep))},
		"unlink": {rights: adminRights, withdrawn: true, run: func(t *testing.T, w *adminWorld, target *access.User) (account.EventActor, error) {
			target.PasswordHash = someHash // what the target signs in with once unlinked
			linkIdentity(t, w.f.mem, target, access.OIDCIdentity{Issuer: "https://idp.example", Subject: "target"})
			return actorOf(w.pr), w.f.svc.AdminUnlinkOIDC(t.Context(), account.As(w.pr), target.ID)
		}},
		"reset_second_factor": {rights: adminRights, withdrawn: true, run: byHost(func(t *testing.T, w *adminWorld, host account.Actor, target *access.User) error {
			if err := w.f.mem.SetRecoveryCode(t.Context(), access.RecoveryCode{UserID: target.ID, Hash: someHash}); err != nil {
				t.Fatalf("SetRecoveryCode: %v", err)
			}
			return w.f.svc.ResetSecondFactor(t.Context(), host, target.ID)
		})},
		"password_change_ending_keys":  {rights: adminRights, endKeys: true, withdrawn: true, run: setPassword},
		"password_change_keeping_keys": {rights: adminRights, run: setPassword},
	}
}

// invited is a world with a target of c's rights, one invite the target issued
// where it is an admin (root otherwise), one root issued, and one root's key
// issued.
func (c *inviteCase) invited(t *testing.T) (w *adminWorld, target *access.User, own, other, keyed access.Secret) {
	t.Helper()
	w = newAdminWorld(t, options{rules: func() account.Rules {
		r := keyRules()
		r.RevokeKeysOnCredentialChange = c.endKeys
		return r
	}}, nil)
	target = mustUser(t, w.f.mem, "target", c.rights)
	issuer := w.pr
	if slices.Equal(c.rights, adminRights) {
		issuer = w.f.sessionPrincipal(t, target, time.Now())
	}
	// A mint rotates its session, so root mints from another one than w.pr.
	minter := w.f.sessionPrincipal(t, w.root, time.Now())
	key := w.f.mint(t, account.As(minter), w.root.ID, account.NewKey{Label: uniqueLabel(), Rights: usersKey})
	invite := func(p access.Principal, u account.NewUser) access.Secret {
		t.Helper()
		tok, err := w.f.svc.CreateInvite(t.Context(), p, u, 0)
		if err != nil {
			t.Fatalf("CreateInvite(%s) = %v", u.Username, err)
		}
		return tok.Plaintext
	}
	own = invite(issuer, account.NewUser{Username: "own@home", Rights: userRights})
	other = invite(w.pr, account.NewUser{Username: "other@home", Rights: plainRights})
	keyed = invite(key.p, account.NewUser{Username: "keyed@home", Rights: plainRights})
	return w, target, own, other, keyed
}

// An admin who loses the account, the rights or the owner flag keeps no way
// back in, and neither does whoever held the account before a change gave it
// back: each such change withdraws every open invite no key issued and every unused
// temporary password of somebody who manages nobody, another admin's included
// since neither names its issuer, and logs each withdrawal. A change that takes no admin's authority away, or keeps the
// keys, withdraws none.
func TestInvitesEndWithAnAdminsAuthority(t *testing.T) {
	t.Parallel()
	for name, tc := range inviteCases() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, target, own, other, keyed := tc.invited(t)
			helped := temporaryFor(t, w.f.mem, "helped@home", userRights, false)
			dormant := temporaryFor(t, w.f.mem, "dormant@home", userRights, true)
			manager := temporaryFor(t, w.f.mem, "manager@home", adminRights, false)
			mark := logOf(t, w.f.mem)
			by, err := tc.run(t, w, target)
			if err != nil {
				t.Fatalf("%s = %v", name, err)
			}
			if entries := logSince(t, w.f.mem, mark); len(entries) == 0 || entries[0].Event.Kind == account.EventInviteRevoked {
				t.Errorf("the log after %s = %+v, want the change itself before any invite_revoked", name, entries)
			}
			for whose, token := range map[string]access.Secret{"the target's": own, "another admin's": other} {
				if _, err := w.f.accept(t, token); errors.Is(err, access.ErrTokenInvalid) != tc.withdrawn || (!tc.withdrawn && err != nil) {
					t.Errorf("%s invite after %s = %v, want it withdrawn: %t", whose, name, err, tc.withdrawn)
				}
			}
			for whose, id := range map[string]int64{"a user's": helped, "a user's dormant": dormant, "a manager's": manager} {
				if _, there, err := w.f.mem.TemporaryPasswordByUserID(t.Context(), id); err != nil || there == (tc.withdrawn && id == helped) {
					t.Errorf("%s temporary password after %s: there %t, %v", whose, name, there, err)
				}
			}
			if _, err := w.f.accept(t, keyed); err != nil {
				t.Errorf("another admin's key-issued invite after %s = %v, want it accepted", name, err)
			}
			var withdrawn []string
			for _, ev := range eventsOf(w.f.events, account.EventInviteRevoked) {
				withdrawn = append(withdrawn, strings.Join(ev.Removed, " "))
				if ev.Actor != by {
					t.Errorf("EventInviteRevoked = %+v, want it by %+v", ev, by)
				}
			}
			slices.Sort(withdrawn)
			if want := slices.Sorted(slices.Values([]string{strings.Join(userRights, " "), strings.Join(plainRights, " ")})); tc.withdrawn && !slices.Equal(withdrawn, want) || !tc.withdrawn && withdrawn != nil {
				t.Errorf("EventInviteRevoked for rights %q after %s, want one per invite withdrawn: %t", withdrawn, name, tc.withdrawn)
			}
		})
		if !tc.withdrawn {
			continue
		}
		t.Run(name+"_withdrawal_fails", func(t *testing.T) {
			t.Parallel()
			w, target, own, other, _ := tc.invited(t)
			before, mark := len(w.f.events.all()), logOf(t, w.f.mem)
			w.fs.failCallNth("ConsumeOneTimeToken", 2)
			if _, err := tc.run(t, w, target); !errors.Is(err, access.ErrAuthBackend) {
				t.Errorf("%s whose second withdrawal fails = %v, want ErrAuthBackend", name, err)
			}
			if n := len(w.f.events.all()) - before; n != 0 {
				t.Errorf("%s emitted %d events, want none", name, n)
			}
			if entries := logSince(t, w.f.mem, mark); len(entries) != 0 {
				t.Errorf("the log after the failed %s = %+v, want nothing new", name, entries)
			}
			for whose, token := range map[string]access.Secret{"the target's": own, "another admin's": other} {
				if _, err := w.f.accept(t, token); err != nil {
					t.Errorf("%s invite after the failed %s = %v, want it accepted", whose, name, err)
				}
			}
		})
	}
}

// temporaryFor stores a user with a temporary password and returns their number.
func temporaryFor(t *testing.T, s account.Store, name string, rights []string, dormant bool) int64 {
	t.Helper()
	u := mustUser(t, s, name, rights)
	err := s.Update(t.Context(), func(tx account.Tx) error {
		return tx.SetTemporaryPassword(t.Context(), access.TemporaryPassword{
			UserID: u.ID, Hash: someHash, Dormant: dormant, CreatedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour),
		})
	})
	if err != nil {
		t.Fatalf("SetTemporaryPassword: %v", err)
	}
	return u.ID
}

// updateWith is root's UpdateUser with ch.
func updateWith(ch account.UserChange) func(ctx context.Context, w *adminWorld, id int64) error {
	return func(ctx context.Context, w *adminWorld, id int64) error {
		_, err := w.f.svc.UpdateUser(ctx, w.pr, id, ch)
		return err
	}
}

func TestDisableUserRevokesMintedKeys(t *testing.T) {
	t.Parallel()
	for _, op := range []string{"disable", "delete"} {
		t.Run(op, func(t *testing.T) {
			t.Parallel()
			w := newAdminWorld(t, options{}, nil)
			holder := mustUser(t, w.f.mem, "holder", adminRights)
			op1 := w.f.sessionPrincipal(t, holder, time.Now())
			root := w.f.mint(t, account.As(op1), holder.ID, account.NewKey{Label: uniqueLabel(), Rights: adminRights})
			child := w.f.mint(t, account.As(root.p), holder.ID, account.NewKey{Label: uniqueLabel(), Rights: usersKey})
			invite, err := w.f.svc.CreateInvite(t.Context(), child.p, account.NewUser{Username: "invitee@home", Rights: plainRights}, 0)
			if err != nil {
				t.Fatalf("CreateInvite from the child = %v", err)
			}
			if _, err := w.f.svc.CreateInvite(t.Context(), root.p, account.NewUser{Username: "invitee@home", Rights: plainRights}, 0); err != nil {
				t.Fatalf("CreateInvite from the root = %v", err)
			}
			seedToken(t, w.f.mem, access.PurposeInvite, 0, time.Hour)
			w.fs.resetRecord()
			switch op {
			case "disable":
				_, err = w.f.svc.UpdateUser(t.Context(), w.pr, holder.ID, account.UserChange{Enabled: new(false)})
			default:
				err = w.f.svc.DeleteUser(t.Context(), w.pr, holder.ID)
			}
			if err != nil {
				t.Fatalf("%s the holder = %v", op, err)
			}
			if k := keysOf(t, w.f.mem, holder.ID); len(k) != 0 {
				t.Errorf("after the %s the holder keeps keys %v", op, keyIDs(k))
			}
			live, err := w.f.mem.LiveOneTimeTokens(t.Context(), []access.TokenPurpose{access.PurposeInvite}, time.Now())
			if err != nil {
				t.Fatalf("LiveOneTimeTokens: %v", err)
			}
			if len(live) != 0 {
				t.Errorf("after the %s %d invites live, want none, the session-issued one included", op, len(live))
			}
			if _, err := w.f.accept(t, invite.Plaintext); !errors.Is(err, access.ErrTokenInvalid) {
				t.Errorf("the child's invite after the %s = %v, want access.ErrTokenInvalid", op, err)
			}
			updates := map[int]bool{}
			for _, c := range w.fs.recorded() {
				if c.name == "DeleteOneTimeTokensIssuedBy" || c.name == "DeleteUserAPIKeys" || c.name == "DeleteUser" {
					updates[c.update] = true
				}
			}
			if len(updates) != 1 || updates[0] {
				t.Errorf("the key and token deletions ran in Updates %v, want one", updates)
			}
		})
	}
}

func TestSingleOwnerRefusesAdminOps(t *testing.T) {
	t.Parallel()
	w := newAdminWorld(t, options{}, account.SingleOwnerPolicy{})
	ops := map[string]func() error{
		"CreateUser": func() error {
			_, err := w.f.svc.CreateUser(t.Context(), account.As(w.pr), account.NewUser{Username: "second@home", Rights: plainRights})
			return err
		},
		"UpdateUser": func() error {
			_, err := w.f.svc.UpdateUser(t.Context(), w.pr, w.alice.ID, account.UserChange{Enabled: new(false)})
			return err
		},
		"DeleteUser": func() error { return w.f.svc.DeleteUser(t.Context(), w.pr, w.alice.ID) },
		"CreateInvite": func() error {
			_, err := w.f.svc.CreateInvite(t.Context(), w.pr, account.NewUser{Username: "invitee@home", Rights: plainRights}, 0)
			return err
		},
	}
	for name, op := range ops {
		w.fs.resetRecord()
		if err := op(); !errors.Is(err, account.ErrPolicyRefused) {
			t.Errorf("%s from the owner's session = %v, want ErrPolicyRefused", name, err)
		}
		if ws := writesOf(w.fs); len(ws) != 0 {
			t.Errorf("%s wrote %v", name, ws)
		}
	}
	if u := stored(t, w.f, w.alice.ID); u == nil || !u.Enabled {
		t.Error("alice changed under SingleOwnerPolicy")
	}
	if _, err := w.f.svc.Users(t.Context(), w.pr, account.UserFilter{}); err != nil {
		t.Errorf("Users from the owner = %v, want nil", err)
	}
}

func TestUsersMethods(t *testing.T) {
	t.Parallel()
	rp := newRP(t)
	w := newAdminWorld(t, options{edit: func(c *account.Config) { c.Passkeys = webauthn.Method(func() *webauthn.RelyingParty { return rp }) }}, nil)
	pw := passwordUser(t, w.f.mem, fastHasher(t), "pat", goodPassword)
	addPasskey(t, w.f.mem, pw, "example.com")
	addPasskey(t, w.f.mem, pw, "example.com")
	rows, err := w.f.svc.Users(t.Context(), w.pr, account.UserFilter{})
	if err != nil {
		t.Fatalf("Users = %v", err)
	}
	if !slices.IsSortedFunc(rows, func(a, b account.ListedUser) int { return int(a.User.ID - b.User.ID) }) || len(rows) != 3 {
		t.Fatalf("Users = %d rows, want three by ID", len(rows))
	}
	for _, r := range rows {
		switch r.User.ID {
		case pw.ID:
			if r.PasskeyCount != 2 || r.User.PasswordHash.IsZero() {
				t.Errorf("pat lists %d passkeys and password %t, want 2 and a password", r.PasskeyCount, !r.User.PasswordHash.IsZero())
			}
		case w.alice.ID:
			if r.PasskeyCount != 0 || !r.User.PasswordHash.IsZero() || r.KeyLineage != nil {
				t.Errorf("alice lists %+v, want no method and no lineage", r)
			}
		}
	}
}

// TestUserAdminRereadsTheSession: every user-management write decides a
// session's authority from the session and user the store holds inside its
// Update. ann's request authenticated before root disabled her, or before
// she ended that session from another one, and its write runs after: it
// answers ErrSessionGone and writes nothing. A
// demotion that kept her session is decided on the stored rights, and a
// sign-in no longer recent once the write runs is ErrRecentAuthRequired.
func TestUserAdminRereadsTheSession(t *testing.T) {
	t.Parallel()
	writes := map[string]func(t *testing.T, w *adminWorld, p access.Principal, invite string) error{
		"CreateInvite": func(t *testing.T, w *adminWorld, p access.Principal, _ string) error {
			_, err := w.f.svc.CreateInvite(t.Context(), p, account.NewUser{Username: "late@home", Rights: adminRights}, 0)
			return err
		},
		"RevokeInvite": func(t *testing.T, w *adminWorld, p access.Principal, invite string) error {
			return w.f.svc.RevokeInvite(t.Context(), p, invite)
		},
		"CreateUser": func(t *testing.T, w *adminWorld, p access.Principal, _ string) error {
			_, err := w.f.svc.CreateUser(t.Context(), account.As(p), account.NewUser{Username: "late@home", Rights: adminRights})
			return err
		},
		"UpdateUser": func(t *testing.T, w *adminWorld, p access.Principal, _ string) error {
			_, err := w.f.svc.UpdateUser(t.Context(), p, w.alice.ID, account.UserChange{Rights: new(adminRights)})
			return err
		},
		"DeleteUser": func(t *testing.T, w *adminWorld, p access.Principal, _ string) error {
			return w.f.svc.DeleteUser(t.Context(), p, w.alice.ID)
		},
		"AdminUnlinkOIDC": func(t *testing.T, w *adminWorld, p access.Principal, _ string) error {
			return w.f.svc.AdminUnlinkOIDC(t.Context(), account.As(p), w.alice.ID)
		},
	}
	setup := func(t *testing.T, o options) *adminWorld {
		t.Helper()
		w := newAdminWorld(t, o, nil)
		w.alice.PasswordHash = someHash // what alice signs in with once unlinked
		linkIdentity(t, w.f.mem, w.alice, access.OIDCIdentity{Issuer: "https://idp.example", Subject: "alice@home"})
		return w
	}
	invited := func(t *testing.T, w *adminWorld) string {
		t.Helper()
		invite, err := w.f.svc.CreateInvite(t.Context(), w.pr, account.NewUser{Username: "colleague@home", Rights: plainRights}, 0)
		if err != nil {
			t.Fatalf("CreateInvite from root's session = %v", err)
		}
		return invite.ID
	}
	for name, write := range writes {
		t.Run(name+"_no_longer_recent", func(t *testing.T) {
			t.Parallel()
			clock := laterClock()
			w := setup(t, options{edit: func(c *account.Config) { c.Now = clock.now }})
			invite := invited(t, w)
			before := len(w.f.events.all())
			w.fs.onUpdate(func(context.Context, int) { clock.add(15 * time.Minute) })
			if err := write(t, w, w.pr, invite); !errors.Is(err, access.ErrRecentAuthRequired) {
				t.Errorf("%s once root's sign-in is no longer recent = %v, want ErrRecentAuthRequired", name, err)
			}
			if n := len(w.f.events.all()) - before; n != 0 {
				t.Errorf("%s once root's sign-in is no longer recent journalled %d events, want none", name, n)
			}
		})
		for ended, end := range map[string]func(t *testing.T, w *adminWorld, ann *access.User, p access.Principal) error{
			"disabled": func(t *testing.T, w *adminWorld, ann *access.User, _ access.Principal) error {
				_, err := w.f.svc.UpdateUser(t.Context(), w.pr, ann.ID, account.UserChange{Enabled: new(false)})
				return err
			},
			"session_revoked": func(t *testing.T, w *adminWorld, ann *access.User, p access.Principal) error {
				return w.f.svc.RevokeSession(t.Context(), w.f.sessionPrincipal(t, ann, time.Now()), p.SessionID)
			},
		} {
			t.Run(name+"_"+ended, func(t *testing.T) {
				t.Parallel()
				w := setup(t, options{})
				ann := mustUser(t, w.f.mem, "ann@home", adminRights)
				p := w.f.sessionPrincipal(t, ann, time.Now())
				if err := end(t, w, ann, p); err != nil {
					t.Fatalf("end ann's session = %v", err)
				}
				invite := invited(t, w) // last, since a disable withdraws every open invite
				before := len(w.f.events.all())
				if err := write(t, w, p, invite); !errors.Is(err, account.ErrSessionGone) {
					t.Errorf("%s from ann's ended session = %v, want ErrSessionGone", name, err)
				}
				if n := len(w.f.events.all()) - before; n != 0 {
					t.Errorf("%s from ann's ended session journalled %d events, want none", name, n)
				}
			})
		}
	}
	t.Run("demoted_keeping_the_session", func(t *testing.T) {
		t.Parallel()
		w := newAdminWorld(t, options{}, nil)
		ann := mustUser(t, w.f.mem, "ann@home", adminRights)
		p := w.f.sessionPrincipal(t, ann, time.Now())
		demoted := stored(t, w.f, ann.ID)
		demoted.Rights = userRights
		if err := w.f.mem.UpdateUser(t.Context(), demoted); err != nil {
			t.Fatalf("UpdateUser: %v", err)
		}
		_, err := w.f.svc.CreateInvite(t.Context(), p, account.NewUser{Username: "late@home", Rights: adminRights}, 0)
		if pe, ok := errors.AsType[*account.PolicyError](err); !ok || pe.Op != account.OpInvite {
			t.Errorf("CreateInvite from ann's session after her demotion = %v, want the Policy's OpInvite refusal", err)
		}
	})
}
