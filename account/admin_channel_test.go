package account_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
)

// recoveryVerb is one of the admin channel's credential verbs: arrange
// gives u what the verb removes, run calls it as a on userID.
type recoveryVerb struct {
	arrange func(t *testing.T, f *sfFixture, u *access.User)
	run     func(ctx context.Context, f *sfFixture, a account.Actor, userID int64) error
	name    string
}

func recoveryVerbs() []recoveryVerb {
	issue := account.TemporaryPasswordOptions{}
	return []recoveryVerb{
		{name: "SetTemporaryPassword", arrange: func(*testing.T, *sfFixture, *access.User) {}, run: func(ctx context.Context, f *sfFixture, a account.Actor, id int64) error {
			_, err := f.svc.SetTemporaryPassword(ctx, a, id, issue)
			return err
		}},
		{name: "RecoverOwner", arrange: func(*testing.T, *sfFixture, *access.User) {}, run: func(ctx context.Context, f *sfFixture, a account.Actor, id int64) error {
			_, err := f.svc.RecoverOwner(ctx, a, id, account.OwnerRecovery{TemporaryPasswordOptions: issue})
			return err
		}},
		{name: "ResetSecondFactor", arrange: func(t *testing.T, f *sfFixture, u *access.User) { storeTOTP(t, f.mem, u) }, run: func(ctx context.Context, f *sfFixture, a account.Actor, id int64) error {
			return f.svc.ResetSecondFactor(ctx, a, id)
		}},
		{name: "WithdrawTemporaryPassword", arrange: func(t *testing.T, f *sfFixture, u *access.User) {
			now := time.Now()
			if err := f.mem.SetTemporaryPassword(t.Context(), access.TemporaryPassword{UserID: u.ID, Hash: access.NewHash("x"), CreatedAt: now, ExpiresAt: now.Add(time.Hour)}); err != nil {
				t.Fatalf("SetTemporaryPassword: %v", err)
			}
		}, run: func(ctx context.Context, f *sfFixture, a account.Actor, id int64) error {
			return f.svc.WithdrawTemporaryPassword(ctx, a, id)
		}},
		{name: "AdminRelinkOIDC", arrange: func(t *testing.T, f *sfFixture, u *access.User) {
			linkIdentity(t, f.mem, u, access.OIDCIdentity{Issuer: oidcIssuer, Subject: "relinked-" + u.Username})
		}, run: func(ctx context.Context, f *sfFixture, a account.Actor, id int64) error {
			_, err := f.svc.AdminRelinkOIDC(ctx, a, id, issue)
			return err
		}},
	}
}

// TestRecoveryVerbsOutOfBandOnly pins the security standard's rule 6.4 and
// ASVS 5.0 V6.4.6 (an administrator may start a reset but never choose the
// password): each credential verb of the admin channel refuses an admin
// session and a manage_users key out_of_band_only before any store call,
// under every Policy, an allow-all one included, and runs for the
// out-of-band actor.
func TestRecoveryVerbsOutOfBandOnly(t *testing.T) {
	t.Parallel()
	for _, pol := range []struct {
		policy account.Policy
		name   string
	}{
		{name: "role", policy: account.RolePolicy{}},
		{name: "single_owner", policy: account.SingleOwnerPolicy{}},
		{name: "allow_all", policy: allowAll{}},
	} {
		for _, verb := range recoveryVerbs() {
			t.Run(pol.name+"/"+verb.name, func(t *testing.T) {
				t.Parallel()
				fs := newFaultStore()
				f := newSF(t, account.Rules{Scopes: keyRules().Scopes}, pwOptions{options: keyOptions(options{store: fs}, pol.policy)})
				root := passwordUser(t, f.mem, f.hasher, "root", goodPassword)
				root.Role, root.Owner = access.RoleAdmin, true
				if err := f.mem.UpdateUser(t.Context(), root); err != nil {
					t.Fatalf("UpdateUser(root): %v", err)
				}
				alice := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
				verb.arrange(t, f, alice)
				verb.arrange(t, f, root)
				for who, p := range map[string]access.Principal{
					"admin_session": f.sessionPrincipal(t, root, time.Now()),
					"users_key":     f.keyPrincipal(t, root, scopeUsers),
				} {
					fs.resetRecord()
					mark := len(f.events.all())
					err := verb.run(t.Context(), f, account.As(p), alice.ID)
					if !errors.Is(err, account.ErrPolicyRefused) || reason(err) != account.ReasonOutOfBandOnly {
						t.Errorf("%s by an %s = %v, want out_of_band_only", verb.name, who, err)
					}
					if calls := fs.recorded(); len(calls) != 0 {
						t.Errorf("%s by an %s made %d store calls, first %s; want none", verb.name, who, len(calls), calls[0].name)
					}
					if n := len(f.events.all()) - mark; n != 0 {
						t.Errorf("%s by an %s emitted %d events, want none", verb.name, who, n)
					}
				}
				if err := verb.run(t.Context(), f, account.OutOfBand("admin-socket"), root.ID); err != nil {
					t.Errorf("%s by the admin socket = %v, want it to run", verb.name, err)
				}
			})
		}
	}
	// The two library policies answer the same for an app that asks them
	// itself.
	for _, op := range []account.Operation{account.OpSetTemporaryPassword, account.OpResetSecondFactor} {
		for name, pol := range map[string]account.Policy{"role": account.RolePolicy{}, "single_owner": account.SingleOwnerPolicy{}} {
			admin := &access.User{ID: 1, Username: "root", Role: access.RoleAdmin, Enabled: true, Owner: true}
			target := &access.User{ID: 2, Username: "alice", Role: access.RoleUser, Enabled: true}
			d := account.Decision{Op: op, Actor: account.As(access.Principal{User: admin}), Target: target, Users: []access.User{*admin, *target}}
			if err := pol.Authorize(t.Context(), d); reason(err) != account.ReasonOutOfBandOnly {
				t.Errorf("%s policy on %s by an admin = %v, want out_of_band_only", name, op, err)
			}
		}
	}
}

// TestAdminUnlinkKeepsLastMethod pins the security standard's rule 6.4 (an
// admin unlink that would leave an account with no usable method MUST be
// refused) and ASVS 5.0 V6.4.4: AdminUnlinkOIDC answers ErrLastMethod and
// writes nothing for every actor when the link is the account's one way
// in, and unlinks once a password is left. AdminRelinkOIDC still replaces
// that only link, because it leaves a temporary password in its place.
func TestAdminUnlinkKeepsLastMethod(t *testing.T) {
	t.Parallel()
	setup := func(t *testing.T) (*oidcFixture, *access.User, *access.User) {
		t.Helper()
		f := newOIDCFixture(t, newOIDCRig(t, accesstest.IdPOptions{}), pwOptions{options: keyOptions(options{}, nil)})
		root := passwordOwner(t, f.pwFixture, "root")
		alice := passwordUser(t, f.mem, nil, "alice", "")
		linkIdentity(t, f.mem, alice, f.rig.identity())
		return f, root, storedUser(t, f.mem, alice.ID)
	}
	t.Run("refused", func(t *testing.T) {
		t.Parallel()
		f, root, alice := setup(t)
		sess := putSession(t, f.mem, liveSession(t, alice))
		for who, a := range map[string]account.Actor{
			"admin_session": account.As(f.sessionPrincipal(t, root, time.Now())),
			"users_key":     account.As(f.keyPrincipal(t, root, scopeUsers)),
			"admin_socket":  account.OutOfBand("admin-socket"),
		} {
			mark := len(f.events.all())
			if err := f.svc.AdminUnlinkOIDC(t.Context(), a, alice.ID); !errors.Is(err, account.ErrLastMethod) {
				t.Errorf("%s: the unlink of an account's only method = %v, want ErrLastMethod", who, err)
			}
			if n := len(f.events.all()) - mark; n != 0 {
				t.Errorf("%s: the refused unlink emitted %d events, want none", who, n)
			}
		}
		if got := storedUser(t, f.mem, alice.ID).OIDC; got != f.rig.identity() {
			t.Errorf("link = %+v after the refusals, want %+v kept", got, f.rig.identity())
		}
		if got := sessionsOf(t, f.mem, alice.ID); len(got) != 1 || got[0].ID != sess.ID {
			t.Errorf("sessions = %+v after the refusals, want alice's one session kept", got)
		}
	})
	t.Run("password_left", func(t *testing.T) {
		t.Parallel()
		f, root, alice := setup(t)
		hash, err := f.hasher.Hash(t.Context(), goodPassword)
		if err != nil {
			t.Fatalf("Hash: %v", err)
		}
		alice.PasswordHash = hash
		if err := f.mem.UpdateUser(t.Context(), alice); err != nil {
			t.Fatalf("UpdateUser: %v", err)
		}
		if err := f.svc.AdminUnlinkOIDC(t.Context(), account.As(f.sessionPrincipal(t, root, time.Now())), alice.ID); err != nil {
			t.Fatalf("the unlink with a password left = %v, want nil", err)
		}
		requireUnlinked(t, f, alice)
	})
	t.Run("relink_replaces_the_only_method", func(t *testing.T) {
		t.Parallel()
		f, _, alice := setup(t)
		issued, err := f.svc.AdminRelinkOIDC(t.Context(), account.OutOfBand("admin-socket"), alice.ID, account.TemporaryPasswordOptions{})
		if err != nil {
			t.Fatalf("AdminRelinkOIDC of an account whose link is its only method = %v, want nil", err)
		}
		requireUnlinked(t, f, alice)
		if _, found := tempRecord(t, f.mem, alice.ID); !found || issued.Password.IsZero() {
			t.Error("the relink left no temporary password")
		}
	})
}

// TestAdmitsSecurityLog pins the security standard's rule 3.11: an app
// relays an accounts event only to a principal SecurityLog admits, and
// AdmitsSecurityLog is that admission, read with no store call, so a
// relay and the log read never disagree.
func TestAdmitsSecurityLog(t *testing.T) {
	t.Parallel()
	fs := newFaultStore()
	f := newFixture(t, keyOptions(options{store: fs}, nil))
	root := mustOwner(t, f.mem, "root")
	alice := mustUser(t, f.mem, "alice", access.RoleUser)
	stepped := func(t *testing.T) access.Principal {
		t.Helper()
		now := time.Now()
		sess := &access.Session{
			ID: newSessionID(t), UserID: root.ID, AuthMethod: access.MethodPassword,
			CreatedAt: now.Add(-time.Hour), LastActivity: now, AuthTime: now.Add(-time.Hour), StepUpTime: now,
		}
		p, _ := f.principalOf(t, sess)
		return p
	}
	plain := func(t *testing.T) access.Principal {
		t.Helper()
		sess := liveSession(t, root)
		return f.plainPrincipalOf(t, &sess)
	}
	for _, tc := range []struct {
		want error
		make func(t *testing.T) access.Principal
		name string
	}{
		{name: "admin_session", make: func(t *testing.T) access.Principal { return f.sessionPrincipal(t, root, time.Now()) }},
		{name: "code_step_up_only_session", make: stepped},
		{name: "user_session", want: account.ErrPolicyRefused, make: func(t *testing.T) access.Principal { return f.sessionPrincipal(t, alice, time.Now()) }},
		{name: "admin_key_allowed", make: func(t *testing.T) access.Principal { return f.keyPrincipal(t, root, scopeAdmin) }},
		{name: "admin_key_denied", want: account.ErrPolicyRefused, make: func(t *testing.T) access.Principal { return f.keyPrincipal(t, alice, scopeAdmin) }},
		{name: "read_key", want: account.ErrScopeRequired, make: func(t *testing.T) access.Principal { return f.keyPrincipal(t, root, "read") }},
		{name: "bypass", want: account.ErrScopeRequired, make: f.bypassPrincipal},
		{name: "plain_session", want: access.ErrHTTPSRequired, make: plain},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := tc.make(t)
			fs.resetRecord()
			admitted := f.svc.AdmitsSecurityLog(t.Context(), p)
			if calls := fs.recorded(); len(calls) != 0 {
				t.Errorf("AdmitsSecurityLog made %d store calls, first %s; want none", len(calls), calls[0].name)
			}
			switch {
			case tc.want == nil && admitted != nil:
				t.Errorf("AdmitsSecurityLog = %v, want nil", admitted)
			case tc.want != nil && !errors.Is(admitted, tc.want):
				t.Errorf("AdmitsSecurityLog = %v, want %v", admitted, tc.want)
			}
			_, read := f.svc.SecurityLog(t.Context(), p, account.LogFilter{})
			if (admitted == nil) != (read == nil) || (read != nil && read.Error() != admitted.Error()) {
				t.Errorf("SecurityLog = %v where AdmitsSecurityLog = %v, want the same answer", read, admitted)
			}
		})
	}
}
