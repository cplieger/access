package account_test

import (
	"errors"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
)

// TestSyncRightsNeedsAnUnprivilegedBase: OpenID Connect Core 1.0 section 5.1
// makes every claim optional, and under SyncRights an absent or unreadable
// rights claim maps to the base rights, so standard rule 1.12 ("a missing or
// unreadable rights claim MUST refuse the privileged access it would grant")
// needs that base to be unprivileged: Validate, New and CheckRules refuse
// SyncRights with a base rights of admin, as a *RulesError on Provisioning.
func TestSyncRightsNeedsAnUnprivilegedBase(t *testing.T) {
	t.Parallel()
	with := func(rights []string) account.Rules {
		return account.Rules{Provisioning: account.Provisioning{Rights: rights, RightsClaim: "groups", RightsByValue: map[string][]string{"ops": adminRights}, SyncRights: true}}
	}
	onProvisioning := func(err error) bool {
		re, ok := errors.AsType[*account.RulesError](err)
		return ok && re.Field == "Provisioning" && errors.Is(err, account.ErrRulesInvalid)
	}
	admin := with(adminRights)
	if err := admin.Validate(); !onProvisioning(err) {
		t.Errorf("Validate(SyncRights, Role admin) = %v, want a *RulesError on Provisioning", err)
	}
	f := newSF(t, account.Rules{}, pwOptions{})
	if err := f.svc.CheckRules(t.Context(), f.mem, f.next(admin)); !onProvisioning(err) {
		t.Errorf("CheckRules(SyncRights, Role admin) = %v, want a *RulesError on Provisioning", err)
	}
	cfg := ownAuthenticator(t, f.cfg)
	setRules(&cfg, func() account.Rules { return admin })
	if svc, err := account.New(t.Context(), cfg); !onProvisioning(err) {
		if svc != nil {
			_ = svc.Shutdown(t.Context())
		}
		t.Errorf("New(SyncRights, Role admin) = %v, want a *RulesError on Provisioning", err)
	}
	for _, rights := range [][]string{nil, userRights} {
		r := with(rights)
		if err := r.Validate(); err != nil {
			t.Errorf("Validate(SyncRights, Role %q) = %v, want nil", rights, err)
		}
		if err := f.svc.CheckRules(t.Context(), f.mem, f.next(r)); err != nil {
			t.Errorf("CheckRules(SyncRights, Role %q) = %v, want nil", rights, err)
		}
	}
	if err := (account.Rules{Provisioning: account.Provisioning{Rights: adminRights, Enabled: true}}).Validate(); err != nil {
		t.Errorf("Validate(Role admin without SyncRights) = %v, want nil", err)
	}
}

// syncPath is one way a linked account signs in by single sign-on under
// SyncRights: it returns the session the path leaves signed in.
type syncPath func(t *testing.T, raw string) (f *oidcFixture, alice *access.User, phone access.Session, signed func() access.Session)

// TestRoleSyncOnEveryPath: standard rule 1.12 ("With SyncRights, a sign-in whose
// rights claim is missing or unreadable takes the base rights, and a change of rights
// ends the user's other sessions in the same write") on each single sign-on
// path that signs a linked account in: a sign-in, the admin link's recovery
// sign-in and a step-up, the only single sign-on renewal. A claim absent, null,
// of another shape (OpenID Connect Core 1.0 section 5.1) or without the admin
// value demotes a linked admin, whose demotion withdraws the open admin
// invite; the admin value keeps the rights, every session and the invite.
func TestRoleSyncOnEveryPath(t *testing.T) {
	t.Parallel()
	paths := map[string]syncPath{
		"sign_in":    syncSignIn,
		"admin_link": syncAdminLink,
		"step_up":    syncStepUp,
	}
	claims := []struct {
		name string
		raw  string // the groups claim; empty is absent
		want []string
	}{
		{name: "absent", want: userRights},
		{name: "null", raw: `null`, want: userRights},
		{name: "number", raw: `7`, want: userRights},
		{name: "no_admin_value", raw: `["staff"]`, want: userRights},
		{name: "admin_value", raw: `["ops"]`, want: adminRights},
	}
	for pathName, path := range paths {
		for _, tc := range claims {
			t.Run(pathName+"/"+tc.name, func(t *testing.T) {
				t.Parallel()
				f, alice, phone, signed := path(t, tc.raw)
				invite := storeInvite(t, f.mem, adminRights, func(tok *access.OneTimeToken) { tok.IssuedByUser = alice.ID })
				mark, generation := len(f.events.all()), storedUser(t, f.mem, alice.ID).RecoveryGeneration
				sess := signed()
				if got := storedUser(t, f.mem, alice.ID).Rights; !slices.Equal(got, tc.want) {
					t.Errorf("alice's rights = %s, want %s", got, tc.want)
				}
				demoted := !slices.Equal(tc.want, adminRights)
				// Raised, it ends a temporary password's step already open
				// (TestTicketRecoveryGeneration).
				if raised := storedUser(t, f.mem, alice.ID).RecoveryGeneration > generation; demoted && !raised {
					t.Errorf("the change of rights left alice's RecoveryGeneration at %d", generation)
				}
				if usable := inviteUsable(t, f.mem, invite); usable == demoted {
					t.Errorf("the open admin invite is usable: %t, want %t", usable, !demoted)
				}
				want := []string{sess.ID}
				if !demoted {
					want = append(want, phone.ID)
				}
				var stored []string
				for _, s := range sessionsOf(t, f.mem, alice.ID) {
					stored = append(stored, s.ID)
				}
				slices.Sort(stored)
				slices.Sort(want)
				if !slices.Equal(stored, want) {
					t.Errorf("alice's sessions = %v, want %v", stored, want)
				}
				var synced []account.Event
				var kinds []account.EventKind
				for _, ev := range f.events.all()[mark:] {
					kinds = append(kinds, ev.Kind)
					if ev.Kind == account.EventRightsSynced {
						synced = append(synced, ev)
					}
				}
				switch {
				case !demoted && len(synced) != 0:
					t.Errorf("role_synced = %+v, want none for a kept rights", synced)
				case demoted && (len(synced) != 1 || synced[0].UserID != alice.ID || !slices.Equal(synced[0].Removed, onlyUsers) || synced[0].Added != nil || !slices.Equal(synced[0].SessionIDs, []string{phone.ID})):
					t.Errorf("role_synced = %+v, want one for alice to %s naming the phone's session %s", synced, tc.want, phone.ID)
				}
				if pathName == "step_up" && demoted {
					synced, stepped := slices.Index(kinds, account.EventRightsSynced), slices.Index(kinds, account.EventSteppedUp)
					if synced < 0 || stepped < synced {
						t.Errorf("events = %v, want role_synced before stepped_up", kinds)
					}
				}
			})
		}
	}
}

// syncRules maps the groups claim's "ops" to an admin with the base rights
// user, syncing at each sign-in.
func syncRules(r *account.Rules) {
	r.Provisioning = account.Provisioning{Enabled: r.Provisioning.Enabled, Rights: userRights, RightsClaim: "groups", RightsByValue: map[string][]string{"ops": adminRights}, SyncRights: true}
}

// linkedAdmin is alice made an admin linked to id, with a live phone
// session.
func linkedAdmin(t *testing.T, f *oidcFixture, alice *access.User, id access.OIDCIdentity) (*access.User, access.Session) {
	t.Helper()
	alice.Rights = adminRights
	linkIdentity(t, f.mem, alice, id)
	phone := liveSession(t, alice)
	f.principalOf(t, &phone)
	return storedUser(t, f.mem, alice.ID), phone
}

func syncSignIn(t *testing.T, raw string) (*oidcFixture, *access.User, access.Session, func() access.Session) {
	f := newOIDCFixture(t, newOIDCRig(t, accesstest.IdPOptions{Groups: groupsClaim(raw)}), pwOptions{rules: rulesWith(syncRules)})
	mustOwner(t, f.mem, "root@home")
	alice, phone := linkedAdmin(t, f, passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword), f.rig.identity())
	return f, alice, phone, func() access.Session {
		out, err := f.complete(t, localClient, f.signInFlow(t))
		if err != nil || out.Kind != account.OutcomeSignedIn {
			t.Fatalf("OIDCFinish = %+v, %v; want SignedIn", out, err)
		}
		if !slices.Equal(out.SignedIn.User.Rights, storedUser(t, f.mem, alice.ID).Rights) {
			t.Errorf("the sign-in answered role %s, want the stored one", out.SignedIn.User.Rights)
		}
		return out.SignedIn.Session
	}
}

// syncAdminLink recovers alice's lost provider account under SSOOnly: the
// admin channel's relink, then a recovery flow and the admin link's
// sign-in with the temporary password.
func syncAdminLink(t *testing.T, raw string) (*oidcFixture, *access.User, access.Session, func() access.Session) {
	f, alice := recoverFixture(t, "alice-new", accesstest.IdPOptions{Groups: groupsClaim(raw)}, syncRules)
	alice.Rights = adminRights
	if err := f.mem.UpdateUser(t.Context(), alice); err != nil {
		t.Fatalf("UpdateUser(admin): %v", err)
	}
	issued, err := f.svc.AdminRelinkOIDC(t.Context(), socket, alice.ID, account.TemporaryPasswordOptions{})
	if err != nil {
		t.Fatalf("AdminRelinkOIDC = %v", err)
	}
	phone := liveSession(t, alice)
	f.principalOf(t, &phone)
	cb, _ := f.recoverFlow(t)
	out, cookie, err := finishPending(t, f.svc, localClient, cb)
	if err != nil || out.Kind != account.OutcomeNotLinked || cookie == nil {
		t.Fatalf("the recovery's OIDCFinish = %+v, %v, pending cookie %v; want NotLinked with the cookie", out, err, cookie)
	}
	return f, storedUser(t, f.mem, alice.ID), phone, func() access.Session {
		in, err := f.svc.LinkPendingOIDCByAdmin(t.Context(), localClient, httptest.NewRecorder(), pendingRequest(t.Context(), cookie), account.AttemptOf(f.svc, cookie), "alice@home", issued.Password)
		if err != nil {
			t.Fatalf("LinkPendingOIDCByAdmin = %v", err)
		}
		if !slices.Equal(in.User.Rights, storedUser(t, f.mem, alice.ID).Rights) {
			t.Errorf("the admin link answered role %s, want the stored one", in.User.Rights)
		}
		return in.Session
	}
}

// syncStepUp steps alice's own session up through single sign-on; the
// stepped-up session must then authenticate under the synced rights.
func syncStepUp(t *testing.T, raw string) (*oidcFixture, *access.User, access.Session, func() access.Session) {
	f := newOIDCFixture(t, newOIDCRig(t, accesstest.IdPOptions{Groups: groupsClaim(raw)}), pwOptions{rules: rulesWith(syncRules)})
	mustOwner(t, f.mem, "root@home")
	alice, phone := linkedAdmin(t, f, passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword), f.rig.identity())
	own := liveSession(t, alice)
	own.AuthTime = time.Now().Add(-time.Hour)
	p, _ := f.principalOf(t, &own)
	return f, alice, phone, func() access.Session {
		out, err := f.complete(t, localClient, f.sessionFlow(t, startStepUp, p))
		if err != nil || out.Kind != account.OutcomeSteppedUp {
			t.Fatalf("the step-up's OIDCFinish = %+v, %v; want SteppedUp", out, err)
		}
		if got, want := f.principal(t, out.Issued.Token).User.Rights, storedUser(t, f.mem, alice.ID).Rights; !slices.Equal(got, want) {
			t.Errorf("the stepped-up session authenticates as %s, want %s", got, want)
		}
		return out.Issued.Session
	}
}
