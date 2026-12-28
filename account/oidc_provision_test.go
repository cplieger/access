package account_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
)

// opsAdmin maps the groups claim's "ops" to an admin, syncing at each
// sign-in when sync is set.
func opsAdmin(sync bool) func() account.Rules {
	return rulesWith(func(r *account.Rules) {
		r.Provisioning = account.Provisioning{RoleClaim: "groups", AdminValues: []string{"ops"}, SyncRole: sync}
	})
}

// TestRoleSync: SyncRole re-applies the RoleClaim mapping at
// each SSO sign-in, a claim absent or of another shape mapping to the base
// role, and never changes an owner.
func TestRoleSync(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name     string
		raw      string // the groups claim; empty is absent
		start    access.Role
		want     access.Role
		event    account.EventKind // empty: none
		owner    bool
		disabled bool // SyncRole off
	}{
		{name: "promoted", raw: `["staff","ops"]`, start: access.RoleUser, want: access.RoleAdmin, event: account.EventRoleSynced},
		{name: "demoted", raw: `"staff"`, start: access.RoleAdmin, want: access.RoleUser, event: account.EventRoleSynced},
		{name: "unchanged", raw: `"ops"`, start: access.RoleAdmin, want: access.RoleAdmin},
		{name: "absent", start: access.RoleAdmin, want: access.RoleUser, event: account.EventRoleSynced},
		{name: "number", raw: `7`, start: access.RoleUser, want: access.RoleUser},
		{name: "owner@home", raw: `"staff"`, start: access.RoleAdmin, want: access.RoleAdmin, owner: true},
		{name: "sync_off", raw: `"ops"`, start: access.RoleUser, want: access.RoleUser, disabled: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newOIDCFixture(t, newOIDCRig(t, accesstest.IdPOptions{Groups: groupsClaim(tc.raw)}), pwOptions{rules: opsAdmin(!tc.disabled)})
			mustOwner(t, f.mem, "root@home")
			u := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
			u.Role, u.Owner = tc.start, tc.owner
			linkIdentity(t, f.mem, u, f.rig.identity())
			cb := f.signInFlow(t)
			out, err := f.complete(t, localClient, cb)
			if err != nil || out.Kind != account.OutcomeSignedIn {
				t.Fatalf("OIDCFinish = %+v, %v; want SignedIn", out, err)
			}
			if got := storedUser(t, f.mem, u.ID).Role; got != tc.want || out.SignedIn.User.Role != tc.want {
				t.Errorf("role = %s (answered %s), want %s", got, out.SignedIn.User.Role, tc.want)
			}
			var kinds []account.EventKind
			for _, ev := range f.events.all() {
				if ev.Kind == account.EventRoleSynced {
					kinds = append(kinds, ev.Kind)
					if ev.UserID != u.ID || ev.Role != tc.want {
						t.Errorf("%s = %+v, want alice with role %s", ev.Kind, ev, tc.want)
					}
				}
			}
			if want := slices.DeleteFunc([]account.EventKind{tc.event}, func(k account.EventKind) bool { return k == "" }); !slices.Equal(kinds, want) {
				t.Errorf("sync events = %v, want %v", kinds, want)
			}
		})
	}
}

// TestRoleSyncEndsOtherSessions is FileRise GHSA-92g3-h8h2-p4wq's
// regression: no session made under the old role outlives a provider's role
// change. A sync that changes the role ends the user's other sessions in the
// sign-in's Update and names them in role_synced, as UpdateUser's role change
// does (OWASP Session Management Cheat Sheet, "Renew the Session ID After Any
// Privilege Level Change"); one that keeps the role ends none.
func TestRoleSyncEndsOtherSessions(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		raw   string // the groups claim; empty is absent
		start access.Role
		ends  bool
	}{
		{name: "demoted", raw: `"staff"`, start: access.RoleAdmin, ends: true},
		{name: "promoted", raw: `"ops"`, start: access.RoleUser, ends: true},
		{name: "unchanged", raw: `"ops"`, start: access.RoleAdmin},
		{name: "absent", start: access.RoleAdmin, ends: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newOIDCFixture(t, newOIDCRig(t, accesstest.IdPOptions{Groups: groupsClaim(tc.raw)}), pwOptions{rules: opsAdmin(true)})
			mustOwner(t, f.mem, "root@home")
			u := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
			u.Role = tc.start
			linkIdentity(t, f.mem, u, f.rig.identity())
			phone := liveSession(t, u)
			if before, _ := f.principalOf(t, &phone); before.User.Role != tc.start {
				t.Fatalf("the phone's session before the sync has role %s, want %s", before.User.Role, tc.start)
			}
			cb := f.signInFlow(t)
			out, err := f.complete(t, localClient, cb)
			if err != nil || out.Kind != account.OutcomeSignedIn {
				t.Fatalf("OIDCFinish = %+v, %v; want SignedIn", out, err)
			}
			want := []string{out.SignedIn.Session.ID}
			if !tc.ends {
				want = append(want, phone.ID)
			}
			var stored []string
			for _, s := range sessionsOf(t, f.mem, u.ID) {
				stored = append(stored, s.ID)
			}
			slices.Sort(stored)
			slices.Sort(want)
			if !slices.Equal(stored, want) {
				t.Errorf("alice's sessions after the sync = %v, want %v", stored, want)
			}
			if _, err := f.authenticate(t.Context(), out.SignedIn.Token); err != nil {
				t.Errorf("the laptop's new session = %v, want it to authenticate", err)
			}
			var synced []account.Event
			for _, ev := range f.events.all() {
				if ev.Kind == account.EventRoleSynced {
					synced = append(synced, ev)
				}
			}
			switch {
			case !tc.ends && len(synced) != 0:
				t.Errorf("role_synced = %+v, want none for a kept role", synced)
			case tc.ends && (len(synced) != 1 || !slices.Equal(synced[0].SessionIDs, []string{phone.ID})):
				t.Errorf("role_synced = %+v, want one naming the phone's session %s", synced, phone.ID)
			}
		})
	}
}

// TestSyncRoleMissingClaimDemotes: OpenID Connect Core 1.0 sec. 5.1 makes
// every claim optional, so a role claim absent, null or of another shape
// asserts no privilege (standard rule 1.12). Under SyncRole a linked admin
// signing in with one takes the base role, the user's other sessions end in
// the sign-in's Update and role_synced names them, as for a claim without
// an admin value; an admin value keeps the role and every session.
// Provisioning creates the account with the base role on the same claims.
func TestSyncRoleMissingClaimDemotes(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		raw  string // the groups claim; empty is absent
		want access.Role
	}{
		{name: "absent", want: access.RoleUser},
		{name: "null", raw: `null`, want: access.RoleUser},
		{name: "number", raw: `7`, want: access.RoleUser},
		{name: "object", raw: `{"ops":true}`, want: access.RoleUser},
		{name: "no_admin_value", raw: `["staff"]`, want: access.RoleUser},
		{name: "admin_value", raw: `["ops"]`, want: access.RoleAdmin},
	} {
		t.Run("linked_"+tc.name, func(t *testing.T) {
			t.Parallel()
			f := newOIDCFixture(t, newOIDCRig(t, accesstest.IdPOptions{Groups: groupsClaim(tc.raw)}), pwOptions{rules: opsAdmin(true)})
			mustOwner(t, f.mem, "root@home")
			u := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
			u.Role = access.RoleAdmin
			linkIdentity(t, f.mem, u, f.rig.identity())
			phone := liveSession(t, u)
			if before, _ := f.principalOf(t, &phone); before.User.Role != access.RoleAdmin {
				t.Fatalf("the phone's session before the sign-in has role %s, want admin", before.User.Role)
			}
			out, err := f.complete(t, localClient, f.signInFlow(t))
			if err != nil || out.Kind != account.OutcomeSignedIn {
				t.Fatalf("OIDCFinish = %+v, %v; want SignedIn", out, err)
			}
			if got := storedUser(t, f.mem, u.ID).Role; got != tc.want || out.SignedIn.User.Role != tc.want {
				t.Errorf("role = %s (answered %s), want %s", got, out.SignedIn.User.Role, tc.want)
			}
			demoted := tc.want != access.RoleAdmin
			var stored []string
			for _, s := range sessionsOf(t, f.mem, u.ID) {
				stored = append(stored, s.ID)
			}
			want := []string{out.SignedIn.Session.ID}
			if !demoted {
				want = append(want, phone.ID)
			}
			slices.Sort(stored)
			slices.Sort(want)
			if !slices.Equal(stored, want) {
				t.Errorf("alice's sessions after the sign-in = %v, want %v", stored, want)
			}
			var synced []account.Event
			for _, ev := range f.events.all() {
				if ev.UserID == u.ID && ev.Kind != account.EventSignedIn {
					synced = append(synced, ev)
				}
			}
			switch {
			case !demoted && len(synced) != 0:
				t.Errorf("events = %+v, want none but the sign-in for a kept role", synced)
			case demoted && (len(synced) != 1 || synced[0].Kind != account.EventRoleSynced || synced[0].Role != tc.want || !slices.Equal(synced[0].SessionIDs, []string{phone.ID})):
				t.Errorf("events = %+v, want one role_synced to %s naming the phone's session %s", synced, tc.want, phone.ID)
			}
		})
		t.Run("provisioned_"+tc.name, func(t *testing.T) {
			t.Parallel()
			rules := rulesWith(func(r *account.Rules) {
				r.Provisioning = account.Provisioning{Enabled: true, RoleClaim: "groups", AdminValues: []string{"ops"}, SyncRole: true}
			})
			f := newOIDCFixture(t, newOIDCRig(t, accesstest.IdPOptions{Groups: groupsClaim(tc.raw)}), pwOptions{rules: rules})
			mustOwner(t, f.mem, "root@home")
			out, err := f.complete(t, localClient, f.signInFlow(t))
			if err != nil || out.Kind != account.OutcomeSignedIn {
				t.Fatalf("OIDCFinish = %+v, %v; want SignedIn", out, err)
			}
			if got := storedUser(t, f.mem, out.SignedIn.User.ID).Role; got != tc.want {
				t.Errorf("provisioned role = %s, want %s", got, tc.want)
			}
		})
	}
}

// TestUsersRoleFromProvider: the admin list marks a role the
// provider syncs: a linked non-owner under SyncRole.
func TestUsersRoleFromProvider(t *testing.T) {
	t.Parallel()
	for _, sync := range []bool{false, true} {
		t.Run(map[bool]string{false: "sync_off", true: "sync_on"}[sync], func(t *testing.T) {
			t.Parallel()
			f := newOIDCFixture(t, newOIDCRig(t, accesstest.IdPOptions{}), pwOptions{rules: opsAdmin(sync)})
			owner := mustOwner(t, f.mem, "root@home")
			linkIdentity(t, f.mem, owner, access.OIDCIdentity{Issuer: oidcIssuer, Subject: "root@home"})
			linked := passwordUser(t, f.mem, f.hasher, "linked@home", goodPassword)
			linkIdentity(t, f.mem, linked, f.rig.identity())
			passwordUser(t, f.mem, f.hasher, "local", goodPassword)
			listed, err := f.svc.Users(t.Context(), f.sessionPrincipal(t, owner, time.Now()), account.UserFilter{})
			if err != nil {
				t.Fatalf("Users = %v", err)
			}
			want := map[string]bool{"root@home": false, "linked@home": sync, "local": false}
			for _, l := range listed {
				if l.RoleFromProvider != want[l.User.Username] {
					t.Errorf("%s RoleFromProvider = %t, want %t", l.User.Username, l.RoleFromProvider, want[l.User.Username])
				}
			}
		})
	}
}

// takenPending is a fixture under provisioning whose IdP's name is held,
// and the pending cookie of the creation its callback offered.
func takenPending(t *testing.T, rules func() account.Rules) (*oidcFixture, *http.Cookie) {
	t.Helper()
	return takenPendingUnder(t, rules, nil)
}

// takenPendingUnder is takenPending under policy, RolePolicy when nil.
func takenPendingUnder(t *testing.T, rules func() account.Rules, policy account.Policy) (*oidcFixture, *http.Cookie) {
	t.Helper()
	o := pwOptions{rules: rules}
	if policy != nil {
		o.edit = func(c *account.Config) { c.Policy = policy }
	}
	f := newOIDCFixture(t, newOIDCRig(t, accesstest.IdPOptions{Groups: []string{"ops"}}), o)
	mustOwner(t, f.mem, "root@home")
	passwordUser(t, f.mem, f.hasher, accesstest.DefaultIdPEmail, goodPassword)
	cookie := notLinked(t, f.svc, localClient, f.signInFlow(t))
	if v := pendingView(t, f.svc, localClient, cookie); !v.CanCreate {
		t.Fatalf("pending link %+v, want a creation offered", v)
	}
	return f, cookie
}

// TestCreatePendingOIDC: an admitted identity whose name is taken picks a
// free one, and the create runs every gate again under unchanged Rules.
func TestCreatePendingOIDC(t *testing.T) {
	t.Parallel()
	on := rulesWith(func(r *account.Rules) { r.Provisioning.Enabled = true })
	// Gitea CVE-2026-120263: a taken name links nothing, and the pending
	// state stays valid for another pick.
	t.Run("taken_then_free", func(t *testing.T) {
		t.Parallel()
		f, pending := takenPending(t, on)
		if v := pendingView(t, f.svc, localClient, pending); v.SuggestedUsername != secondAddress {
			t.Errorf("pending link %+v, want the hint with +2 before the @", v)
		}
		if _, left, err := createPending(t, f.svc, localClient, pending, accesstest.DefaultIdPEmail); !errors.Is(err, account.ErrUsernameTaken) || left != nil {
			t.Fatalf("CreatePendingOIDC(a taken name) = %v, pending cookie %v; want ErrUsernameTaken with the cookie kept", err, left)
		}
		if _, found, err := f.mem.UserByOIDC(t.Context(), f.rig.identity()); err != nil || found {
			t.Fatalf("UserByOIDC after the refusal = %t, %v; want nothing linked", found, err)
		}
		in, cleared, err := createPending(t, f.svc, localClient, pending, "Picked@home")
		if err != nil {
			t.Fatalf("CreatePendingOIDC(a free name) = %v", err)
		}
		if cleared == nil || cleared.MaxAge >= 0 {
			t.Errorf("pending cookie %v, want cleared by the creation", cleared)
		}
		u := storedUser(t, f.mem, in.User.ID)
		if u.Username != "picked@home" || u.OIDC != f.rig.identity() || u.Role != access.RoleUser || !u.Enabled || u.Owner {
			t.Errorf("created = %+v, want enabled picked, a RoleUser linked to the identity", u)
		}
		if sess := storedSession(t, f.mem, u.ID, in.Session.ID); sess.AuthMethod != access.MethodOIDC {
			t.Errorf("session AuthMethod = %q, want oidc", sess.AuthMethod)
		}
		evs := f.events.all()
		if n := len(evs); n < 2 || evs[n-2].Kind != account.EventUserCreated || evs[n-1].Kind != account.EventSignedIn || evs[n-2].UserID != u.ID {
			t.Errorf("events = %+v, want EventUserCreated then EventSignedIn for picked", evs)
		}
	})
	// A provider without a verified email names an account by its own name.
	// Once that is taken, the person types an address and gets no suggestion.
	t.Run("name_without_an_address_taken", func(t *testing.T) {
		t.Parallel()
		f := newOIDCFixture(t, newOIDCRig(t, accesstest.IdPOptions{EmailVerified: false}), pwOptions{rules: on})
		mustOwner(t, f.mem, "root@home")
		passwordUser(t, f.mem, f.hasher, accesstest.DefaultIdPUsername, goodPassword)
		cookie := notLinked(t, f.svc, localClient, f.signInFlow(t))
		if v := pendingView(t, f.svc, localClient, cookie); !v.CanCreate || v.UsernameHint != accesstest.DefaultIdPUsername || v.SuggestedUsername != "" {
			t.Errorf("pending link %+v, want the offer with the hint and no suggestion", v)
		}
		_, left, err := createPending(t, f.svc, localClient, cookie, "picked")
		if ue, ok := errors.AsType[*account.UsernameError](err); !ok || ue.Reason != account.ReasonNotAnAddress || left != nil {
			t.Fatalf("CreatePendingOIDC(%q) = %v, pending cookie %v; want not_an_address with the cookie kept", "picked", err, left)
		}
		if in, _, err := createPending(t, f.svc, localClient, cookie, "picked@home"); err != nil || in.User.Username != "picked@home" {
			t.Errorf("CreatePendingOIDC(picked@home) = %+v, %v; want the account", in, err)
		}
	})
	// The role is the mapping of the claims the callback carried.
	t.Run("role_mapped", func(t *testing.T) {
		t.Parallel()
		f, pending := takenPending(t, rulesWith(func(r *account.Rules) {
			r.Provisioning = account.Provisioning{Enabled: true, RoleClaim: "groups", AdminValues: []string{"ops"}}
		}))
		in, _, err := createPending(t, f.svc, localClient, pending, "picked@home")
		if err != nil || in.User.Role != access.RoleAdmin {
			t.Errorf("CreatePendingOIDC = %+v, %v; want an admin, the role the groups claim maps to", in.User, err)
		}
	})
	t.Run("provisioning_turned_off", func(t *testing.T) {
		t.Parallel()
		var off atomic.Bool
		f, pending := takenPending(t, func() account.Rules {
			return account.Rules{Provisioning: account.Provisioning{Enabled: !off.Load()}}
		})
		off.Store(true)
		if _, _, err := createPending(t, f.svc, localClient, pending, "picked@home"); !errors.Is(err, account.ErrProvisioningDisabled) {
			t.Errorf("CreatePendingOIDC with provisioning off = %v, want ErrProvisioningDisabled", err)
		}
	})
	t.Run("no_offer", func(t *testing.T) {
		t.Parallel()
		f, _ := takenPending(t, on)
		if _, _, err := createPending(t, f.svc, localClient, pendingOf(t, f.svc, f.rig.identity()), "picked@home"); !errors.Is(err, account.ErrProvisioningDisabled) {
			t.Errorf("CreatePendingOIDC of a pending link with no offer = %v, want ErrProvisioningDisabled", err)
		}
	})
	// A pending state that does not open is not found, as
	// the pending read answers it.
	t.Run("no_pending", func(t *testing.T) {
		t.Parallel()
		f, _ := takenPending(t, on)
		if _, _, err := createPending(t, f.svc, localClient, nil, "picked@home"); !errors.Is(err, account.ErrNotFound) {
			t.Errorf("CreatePendingOIDC with no pending link = %v, want ErrNotFound", err)
		}
	})
	t.Run("identity_linked_since", func(t *testing.T) {
		t.Parallel()
		f, pending := takenPending(t, on)
		linkIdentity(t, f.mem, passwordUser(t, f.mem, f.hasher, "bob@home", goodPassword), f.rig.identity())
		if _, _, err := createPending(t, f.svc, localClient, pending, "picked@home"); !errors.Is(err, account.ErrOIDCIdentityTaken) {
			t.Errorf("CreatePendingOIDC of an identity linked since = %v, want ErrOIDCIdentityTaken", err)
		}
	})
	t.Run("policy_refuses", func(t *testing.T) {
		t.Parallel()
		var refusing atomic.Bool
		f, pending := takenPendingUnder(t, on, togglePolicy{refusing: &refusing})
		refusing.Store(true)
		_, _, err := createPending(t, f.svc, localClient, pending, "picked@home")
		var pe *account.PolicyError
		if !errors.As(err, &pe) || pe.Reason != "custom_refused" {
			t.Errorf("CreatePendingOIDC under a Policy refusing provisioning = %v, want its PolicyError", err)
		}
	})
	t.Run("plain@home", func(t *testing.T) {
		t.Parallel()
		f, pending := takenPending(t, on)
		plain := localClient
		plain.Secure = false
		if _, _, err := createPending(t, f.svc, plain, pending, "picked@home"); !errors.Is(err, access.ErrHTTPSRequired) {
			t.Errorf("CreatePendingOIDC over plain HTTP = %v, want ErrHTTPSRequired", err)
		}
	})
	t.Run("name_invalid", func(t *testing.T) {
		t.Parallel()
		f, pending := takenPending(t, on)
		var ue *account.UsernameError
		if _, _, err := createPending(t, f.svc, localClient, pending, ""); !errors.As(err, &ue) {
			t.Errorf("CreatePendingOIDC with no name = %v, want a UsernameError", err)
		}
	})
}

// togglePolicy is RolePolicy that, while refusing holds, refuses every
// user-adding operation but setup.
type togglePolicy struct{ refusing *atomic.Bool }

func (togglePolicy) SingleUser() bool { return false }

func (p togglePolicy) Authorize(ctx context.Context, d account.Decision) error {
	if p.refusing.Load() && d.Op == account.OpCreateUser && d.Via != account.ViaSetup {
		return &account.PolicyError{Op: d.Op, Reason: "custom_refused"}
	}
	return account.RolePolicy{}.Authorize(ctx, d)
}

// TestAdminUnlinkOIDC: an admin or OutOfBand removes a link from an
// account that keeps its password, ending every session of the user
// (TestAdminUnlinkKeepsLastMethod pins the refusal without one).
func TestAdminUnlinkOIDC(t *testing.T) {
	t.Parallel()
	setup := func(t *testing.T, policy account.Policy) (*oidcFixture, *access.User, *access.User) {
		t.Helper()
		f := newOIDCFixture(t, newOIDCRig(t, accesstest.IdPOptions{}), pwOptions{options: keyOptions(options{}, policy)})
		root := passwordOwner(t, f.pwFixture, "root@home")
		alice := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
		linkIdentity(t, f.mem, alice, f.rig.identity())
		return f, root, alice
	}
	t.Run("ends_every_session", func(t *testing.T) {
		t.Parallel()
		f, root, alice := setup(t, nil)
		sso := liveSession(t, alice)
		sso.AuthMethod = access.MethodOIDC
		a, b := putSession(t, f.mem, sso), putSession(t, f.mem, liveSession(t, alice))
		p := f.sessionPrincipal(t, root, time.Now())
		if err := f.svc.AdminUnlinkOIDC(t.Context(), account.As(p), alice.ID); err != nil {
			t.Fatalf("AdminUnlinkOIDC of a user keeping a password = %v, want nil", err)
		}
		if got := storedUser(t, f.mem, alice.ID).OIDC; !got.IsZero() {
			t.Errorf("link = %+v, want none", got)
		}
		if n := len(sessionsOf(t, f.mem, alice.ID)); n != 0 {
			t.Errorf("alice holds %d sessions, want none", n)
		}
		actor := account.EventActor{SessionID: p.SessionID, UserID: root.ID}
		evs := f.events.all()
		want := []string{a.ID, b.ID}
		slices.Sort(want)
		if len(evs) != 2 || evs[0].Kind != account.EventOIDCUnlinked || evs[0].Actor != actor ||
			evs[1].Kind != account.EventUserSessionsRevoked || !slices.Equal(evs[1].SessionIDs, want) || evs[1].Actor != actor {
			t.Errorf("events = %+v, want oidc_unlinked then user_sessions_revoked %v by root", evs, want)
		}
	})
	t.Run("not_linked", func(t *testing.T) {
		t.Parallel()
		f, root, alice := setup(t, nil)
		linkIdentity(t, f.mem, alice, access.OIDCIdentity{})
		if err := f.svc.AdminUnlinkOIDC(t.Context(), account.As(f.sessionPrincipal(t, root, time.Now())), alice.ID); !errors.Is(err, account.ErrNotFound) {
			t.Errorf("AdminUnlinkOIDC of an unlinked user = %v, want ErrNotFound", err)
		}
		if err := f.svc.AdminUnlinkOIDC(t.Context(), account.OutOfBand("cli"), 999999); !errors.Is(err, account.ErrNotFound) {
			t.Errorf("AdminUnlinkOIDC of a missing user = %v, want ErrNotFound", err)
		}
	})
	t.Run("not_admin", func(t *testing.T) {
		t.Parallel()
		f, _, alice := setup(t, nil)
		bob := passwordUser(t, f.mem, f.hasher, "bob@home", goodPassword)
		if err := f.svc.AdminUnlinkOIDC(t.Context(), account.As(f.sessionPrincipal(t, bob, time.Now())), alice.ID); reason(err) != account.ReasonNotAdmin {
			t.Errorf("a RoleUser's AdminUnlinkOIDC = %v, want not_admin", err)
		}
		if got := storedUser(t, f.mem, alice.ID).OIDC; got.IsZero() {
			t.Error("the refused unlink removed the link")
		}
	})
	// A ManageUsersScope key unlinks a regular user, never an
	// admin (admin_target).
	t.Run("key", func(t *testing.T) {
		t.Parallel()
		f, root, alice := setup(t, nil)
		key := f.keyPrincipal(t, root, scopeUsers)
		admin := mustUser(t, f.mem, "admin", access.RoleAdmin)
		linkIdentity(t, f.mem, admin, access.OIDCIdentity{Issuer: oidcIssuer, Subject: "admin"})
		if err := f.svc.AdminUnlinkOIDC(t.Context(), account.As(key), admin.ID); reason(err) != account.ReasonAdminTarget {
			t.Errorf("a key's unlink of an admin = %v, want admin_target", err)
		}
		if err := f.svc.AdminUnlinkOIDC(t.Context(), account.As(key), alice.ID); err != nil {
			t.Errorf("a key's unlink of a regular user = %v, want nil", err)
		}
	})
	// A principal that is no owner never acts on an owner.
	t.Run("owner_target", func(t *testing.T) {
		t.Parallel()
		f, root, _ := setup(t, nil)
		linkIdentity(t, f.mem, root, access.OIDCIdentity{Issuer: oidcIssuer, Subject: "root@home"})
		admin := mustUser(t, f.mem, "admin", access.RoleAdmin)
		if err := f.svc.AdminUnlinkOIDC(t.Context(), account.As(f.sessionPrincipal(t, admin, time.Now())), root.ID); reason(err) != account.ReasonOwnerTarget {
			t.Errorf("an admin's unlink of an owner = %v, want owner_target", err)
		}
		if err := f.svc.AdminUnlinkOIDC(t.Context(), account.OutOfBand("cli"), root.ID); err != nil {
			t.Errorf("an out-of-band unlink of an owner = %v, want nil", err)
		}
	})
	// SingleOwnerPolicy's OpUnlinkOIDC arm is
	// OutOfBand only, for the owner.
	t.Run("single_owner", func(t *testing.T) {
		t.Parallel()
		f := newOIDCFixture(t, newOIDCRig(t, accesstest.IdPOptions{}), pwOptions{edit: func(c *account.Config) { c.Policy = account.SingleOwnerPolicy{} }})
		owner := passwordOwner(t, f.pwFixture, "owner@home")
		linkIdentity(t, f.mem, owner, f.rig.identity())
		if err := f.svc.AdminUnlinkOIDC(t.Context(), account.As(f.sessionPrincipal(t, owner, time.Now())), owner.ID); reason(err) != account.ReasonOutOfBandOnly {
			t.Errorf("the owner's own AdminUnlinkOIDC = %v, want out_of_band_only", err)
		}
		if err := f.svc.AdminUnlinkOIDC(t.Context(), account.OutOfBand("cli"), owner.ID); err != nil {
			t.Errorf("an out-of-band unlink of the owner = %v, want nil", err)
		}
	})
	// An API-key principal cannot link or unlink its own user.
	t.Run("key_own_link", func(t *testing.T) {
		t.Parallel()
		f, root, _ := setup(t, nil)
		linkIdentity(t, f.mem, root, access.OIDCIdentity{Issuer: oidcIssuer, Subject: "root@home"})
		key := f.keyPrincipal(t, root, scopeUsers)
		if err := f.svc.UnlinkOIDC(t.Context(), key); !errors.Is(err, account.ErrSessionRequired) {
			t.Errorf("UnlinkOIDC by a key = %v, want ErrSessionRequired", err)
		}
		pending := pendingOf(t, f.svc, access.OIDCIdentity{Issuer: oidcIssuer, Subject: "other@home"})
		if _, _, err := f.svc.LinkPendingOIDC(t.Context(), localClient, key, httptest.NewRecorder(), pendingRequest(t.Context(), pending), account.AttemptOf(f.svc, pending)); !errors.Is(err, account.ErrSessionRequired) {
			t.Errorf("LinkPendingOIDC by a key = %v, want ErrSessionRequired", err)
		}
	})
}

// TestSessionCapsByMethod: Rules.SessionCaps gets the method
// the session is created with, once, and a step-up never calls it.
func TestSessionCapsByMethod(t *testing.T) {
	t.Parallel()
	var (
		mu    sync.Mutex
		calls []access.Method
	)
	rules := rulesWith(func(r *account.Rules) {
		r.SessionCaps = func(_ context.Context, _ account.Client, m access.Method) (time.Duration, time.Duration) {
			mu.Lock()
			defer mu.Unlock()
			calls = append(calls, m)
			if m == access.MethodOIDC {
				return 30 * time.Minute, 0
			}
			return 0, 0
		}
	})
	taken := func() []access.Method {
		mu.Lock()
		defer mu.Unlock()
		out := slices.Clone(calls)
		calls = nil
		return out
	}
	f := newOIDCFixture(t, newOIDCRig(t, accesstest.IdPOptions{}), pwOptions{rules: rules})
	alice := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
	linkIdentity(t, f.mem, alice, f.rig.identity())
	in, err := completed(f.svc.PasswordLogin(t.Context(), localClient, account.Credentials{Username: "alice@home", Password: access.NewSecret(goodPassword)}))
	if err != nil {
		t.Fatalf("PasswordLogin = %v", err)
	}
	if got := taken(); !slices.Equal(got, []access.Method{access.MethodPassword}) {
		t.Errorf("SessionCaps calls at a password sign-in = %v, want [password]", got)
	}
	cb := f.signInFlow(t)
	out, err := f.complete(t, localClient, cb)
	if err != nil {
		t.Fatalf("OIDCFinish = %v", err)
	}
	if got := taken(); !slices.Equal(got, []access.Method{access.MethodOIDC}) {
		t.Errorf("SessionCaps calls at an OIDC sign-in = %v, want [oidc]", got)
	}
	if sess := storedSession(t, f.mem, alice.ID, out.SignedIn.Session.ID); sess.IdleCap != 30*time.Minute {
		t.Errorf("the OIDC session's IdleCap = %v, want the 30m its method was given", sess.IdleCap)
	}
	pr, err := f.authenticate(t.Context(), in.Token)
	if err != nil {
		t.Fatalf("Authenticate: %v", err)
	}
	stepped, err := f.svc.StepUpPassword(t.Context(), localClient, pr, access.NewSecret(goodPassword))
	if err != nil {
		t.Fatalf("StepUpPassword = %v", err)
	}
	if pr, err = f.authenticate(t.Context(), stepped.Token); err != nil {
		t.Fatalf("Authenticate after the step-up: %v", err)
	}
	if _, err := f.complete(t, localClient, f.sessionFlow(t, startStepUp, pr)); err != nil {
		t.Fatalf("OIDC step-up = %v", err)
	}
	if got := taken(); len(got) != 0 {
		t.Errorf("SessionCaps calls at two step-ups = %v, want none", got)
	}
	if sess := storedSession(t, f.mem, alice.ID, in.Session.ID); sess.IdleCap != access.DefaultIdleTimeout {
		t.Errorf("the password session's IdleCap after an OIDC step-up = %v, want the idle timeout it was created under", sess.IdleCap)
	}
}
