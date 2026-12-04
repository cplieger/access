package account_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/oidc"
)

// heldWrite runs run on a context the first Update of which fs holds until
// during has run, as a write waiting on its store while a reload is
// published, and answers what run returned.
func heldWrite(t *testing.T, fs *faultStore, run func(ctx context.Context) error, during func()) error {
	t.Helper()
	type mark struct{}
	entered, release := holdUpdate(fs, mark{}, 1)
	var once sync.Once
	free := func() { once.Do(func() { close(release) }) }
	t.Cleanup(free)
	done := make(chan error, 1)
	go func() { done <- run(context.WithValue(t.Context(), mark{}, true)) }()
	select {
	case <-entered:
	case err := <-done:
		t.Fatalf("the write answered %v before its Update", err)
	case <-time.After(30 * time.Second):
		t.Fatal("the write never reached its Update")
	}
	during()
	free()
	return <-done
}

// notAdmittedStored are the oidc_not_admitted entries s holds.
func notAdmittedStored(t *testing.T, s account.Store) []account.Event {
	t.Helper()
	var out []account.Event
	for _, e := range logOf(t, s) {
		if e.Event.Kind == account.EventOIDCNotAdmitted {
			out = append(out, e.Event)
		}
	}
	return out
}

// noAdminInvites is RolePolicy refusing an invite's account of RoleAdmin.
type noAdminInvites struct{}

func (noAdminInvites) SingleUser() bool { return false }

func (noAdminInvites) Authorize(ctx context.Context, d account.Decision) error {
	if d.Op == account.OpCreateUser && d.Via == account.ViaInvite && d.Role == access.RoleAdmin {
		return &account.PolicyError{Op: d.Op, Reason: "no_admin_invites"}
	}
	return account.RolePolicy{}.Authorize(ctx, d)
}

// commitWorld is an OIDC fixture over a faultStore under live Rules,
// starting at at, whose IdP signs in an identity whose groups claim holds
// groups, with an owner root.
type commitWorld struct {
	*oidcFixture
	fs   *faultStore
	live *liveRules
}

func newCommitWorld(t *testing.T, at account.Rules, o accesstest.IdPOptions, policy account.Policy) *commitWorld {
	t.Helper()
	fs, live := newFaultStore(), newLiveRules(at)
	f := newOIDCFixture(t, newOIDCRig(t, o), pwOptions{store: fs, rules: live.get, edit: func(c *account.Config) {
		if policy != nil {
			c.Policy = policy
		}
	}})
	mustOwner(t, f.mem, "root")
	return &commitWorld{oidcFixture: f, fs: fs, live: live}
}

// finishHeld is OIDCFinish of cb from localClient with its write held
// while during runs.
func (w *commitWorld) finishHeld(t *testing.T, cb callback, during func()) (account.OIDCOutcome, error) {
	t.Helper()
	var out account.OIDCOutcome
	err := heldWrite(t, w.fs, func(ctx context.Context) error {
		var err error
		out, _, err = w.svc.OIDCFinish(ctx, localClient, cb.p, httptest.NewRecorder(), cb.r, cb.query)
		return err
	}, during)
	return out, err
}

// TestDecisionsAtCommit: OpenID Connect Core 1.0 §3.1.3.7, a token's claims
// are decided by the relying party's rules, and those rules are the ones in
// force when a write commits: a reload published while a single sign-on
// write waits on its store (provisioning turned off, the role mapping
// downgraded, admission withdrawn, the Policy refusing the invite's role)
// decides that write. Every case's write is held in its Update while the
// reload is published.
func TestDecisionsAtCommit(t *testing.T) {
	t.Parallel()
	staffOpsIdP := accesstest.IdPOptions{Groups: []string{"staff", "ops"}}
	staffIdP := accesstest.IdPOptions{Groups: []string{"staff"}}
	withdraw := func(r *account.Rules) { r.OIDCAdmission.AllowedValues = []string{"contractors"} }
	// createHeld is CreatePendingOIDC, under the name "picked", of the
	// pending cookie w's sign-in set, its write held while during runs,
	// and whether it cleared the cookie.
	createHeld := func(t *testing.T, w *commitWorld, during func()) (account.SignedIn, error, bool) {
		t.Helper()
		cookie := notLinked(t, w.svc, localClient, w.signInFlow(t))
		rec := httptest.NewRecorder()
		var in account.SignedIn
		err := heldWrite(t, w.fs, func(ctx context.Context) error {
			var err error
			in, err = w.svc.CreatePendingOIDC(ctx, localClient, rec, pendingRequest(ctx, cookie), "picked")
			return err
		}, during)
		left := pendingCookieOf(w.svc, rec)
		return in, err, left != nil && left.MaxAge < 0
	}
	// offerWorld is a world under staffOps whose sign-in finds its name
	// taken, so its callback offers the creation.
	offerWorld := func(t *testing.T) *commitWorld {
		t.Helper()
		w := newCommitWorld(t, staffOps(), staffOpsIdP, nil)
		passwordUser(t, w.mem, w.hasher, accesstest.DefaultIdPUsername, goodPassword)
		return w
	}
	t.Run("create_admin_downgraded", func(t *testing.T) {
		t.Parallel()
		w := offerWorld(t)
		in, err, _ := createHeld(t, w, func() { w.live.edit(func(r *account.Rules) { r.Provisioning.AdminValues = []string{"root"} }) })
		if err != nil {
			t.Fatalf("CreatePendingOIDC = %v, want the account", err)
		}
		if u := storedUser(t, w.mem, in.User.ID); u.Role != access.RoleUser {
			t.Errorf("created a %s, want a user under the mapping published during the write", u.Role)
		}
	})
	t.Run("create_provisioning_off", func(t *testing.T) {
		t.Parallel()
		w := offerWorld(t)
		_, err, cleared := createHeld(t, w, func() { w.live.edit(func(r *account.Rules) { r.Provisioning.Enabled = false }) })
		if !errors.Is(err, account.ErrProvisioningDisabled) || cleared {
			t.Errorf("CreatePendingOIDC = %v (cookie cleared %t), want ErrProvisioningDisabled with the cookie kept", err, cleared)
		}
		requireNoAccount(t, w.oidcFixture)
	})
	t.Run("create_admission_withdrawn", func(t *testing.T) {
		t.Parallel()
		w := offerWorld(t)
		_, err, cleared := createHeld(t, w, func() { w.live.edit(withdraw) })
		if !errors.Is(err, account.ErrNotAdmitted) || !cleared {
			t.Errorf("CreatePendingOIDC = %v (cookie cleared %t), want ErrNotAdmitted with the cookie cleared", err, cleared)
		}
		requireNoAccount(t, w.oidcFixture)
		if evs := notAdmittedStored(t, w.mem); len(evs) != 1 || evs[0].UserID != 0 {
			t.Errorf("stored oidc_not_admitted %+v, want one naming no account", evs)
		}
	})
	t.Run("create_provider_switched", func(t *testing.T) {
		t.Parallel()
		fs, rig := newFaultStore(), newOIDCRig(t, accesstest.IdPOptions{})
		var current atomic.Pointer[oidc.Provider]
		current.Store(rig.provider)
		f := newOIDCFixture(t, rig, pwOptions{store: fs, rules: provisioningOn(), edit: func(c *account.Config) {
			c.OIDC = oidc.Method(func() *oidc.Provider { return current.Load() })
		}})
		mustOwner(t, f.mem, "root")
		passwordUser(t, f.mem, f.hasher, accesstest.DefaultIdPUsername, goodPassword)
		w := &commitWorld{oidcFixture: f, fs: fs}
		other := rigAt(t, "https://other-idp.test")
		_, err, cleared := createHeld(t, w, func() { current.Store(other.provider) })
		if !errors.Is(err, account.ErrNotFound) || !cleared {
			t.Errorf("CreatePendingOIDC across a provider switch = %v (cookie cleared %t), want ErrNotFound with the cookie cleared", err, cleared)
		}
		requireNoAccount(t, f)
	})
	t.Run("create_provider_off", func(t *testing.T) {
		t.Parallel()
		fs, rig := newFaultStore(), newOIDCRig(t, accesstest.IdPOptions{})
		var current atomic.Pointer[oidc.Provider]
		current.Store(rig.provider)
		f := newOIDCFixture(t, rig, pwOptions{store: fs, rules: provisioningOn(), edit: func(c *account.Config) {
			c.OIDC = oidc.Method(func() *oidc.Provider { return current.Load() })
		}})
		mustOwner(t, f.mem, "root")
		passwordUser(t, f.mem, f.hasher, accesstest.DefaultIdPUsername, goodPassword)
		_, err, cleared := createHeld(t, &commitWorld{oidcFixture: f, fs: fs}, func() { current.Store(nil) })
		if !errors.Is(err, account.ErrOIDCUnavailable) || cleared {
			t.Errorf("CreatePendingOIDC with single sign-on turned off during the write = %v (cookie cleared %t), want ErrOIDCUnavailable with the cookie kept", err, cleared)
		}
		requireNoAccount(t, f)
	})
	t.Run("create_rules_invalid", func(t *testing.T) {
		t.Parallel()
		w := offerWorld(t)
		_, err, cleared := createHeld(t, w, func() { w.live.edit(func(r *account.Rules) { r.RecentAuth = time.Second }) })
		if !errors.Is(err, account.ErrRulesInvalid) || cleared {
			t.Errorf("CreatePendingOIDC under Rules made invalid during the write = %v (cookie cleared %t), want ErrRulesInvalid with the cookie kept", err, cleared)
		}
		requireNoAccount(t, w.oidcFixture)
	})
	t.Run("pending_invite_role_consumed", func(t *testing.T) {
		t.Parallel()
		w := newCommitWorld(t, account.Rules{}, accesstest.IdPOptions{}, noAdminInvites{})
		passwordUser(t, w.mem, w.hasher, accesstest.DefaultIdPUsername, goodPassword)
		token := storeInvite(t, w.mem, access.RoleUser, nil)
		cookie := notLinked(t, w.svc, localClient, w.rig.inviteFlow(t, w.svc, token))
		err := heldWrite(t, w.fs, func(ctx context.Context) error {
			_, err := w.svc.CreatePendingOIDC(ctx, localClient, httptest.NewRecorder(), pendingRequest(ctx, cookie), "picked")
			return err
		}, func() { restoreInvite(t, w.mem, token, access.RoleAdmin) })
		if pe, ok := errors.AsType[*account.PolicyError](err); !ok || pe.Reason != "no_admin_invites" {
			t.Errorf("CreatePendingOIDC of an invite raised to admin during the write = %v, want the Policy's refusal of that role", err)
		}
		requireNoAccount(t, w.oidcFixture)
		if !inviteUsable(t, w.mem, token) {
			t.Error("the refused acceptance spent the invite")
		}
	})
	t.Run("callback_invite_admission_withdrawn", func(t *testing.T) {
		t.Parallel()
		w := newCommitWorld(t, account.Rules{OIDCAdmission: account.OIDCAdmission{Claim: "groups", AllowedValues: []string{"staff"}}}, staffIdP, nil)
		token := storeInvite(t, w.mem, access.RoleUser, nil)
		_, err := w.finishHeld(t, w.rig.inviteFlow(t, w.svc, token), func() { w.live.edit(withdraw) })
		if !errors.Is(err, account.ErrNotAdmitted) {
			t.Errorf("the invite callback = %v, want ErrNotAdmitted", err)
		}
		requireNoAccount(t, w.oidcFixture)
		if !inviteUsable(t, w.mem, token) {
			t.Error("the refused acceptance spent the invite")
		}
		if evs := notAdmittedStored(t, w.mem); len(evs) != 1 || evs[0].UserID != 0 {
			t.Errorf("stored oidc_not_admitted %+v, want one naming no account", evs)
		}
	})
	t.Run("callback_provisioning_off", func(t *testing.T) {
		t.Parallel()
		w := newCommitWorld(t, staffOps(), staffOpsIdP, nil)
		out, err := w.finishHeld(t, w.signInFlow(t), func() { w.live.edit(func(r *account.Rules) { r.Provisioning.Enabled = false }) })
		if err != nil || out.Kind != account.OutcomeNotLinked {
			t.Errorf("the sign-in callback = %+v, %v; want OutcomeNotLinked once provisioning is off", out, err)
		}
		requireNoAccount(t, w.oidcFixture)
	})
	t.Run("callback_admin_downgraded", func(t *testing.T) {
		t.Parallel()
		w := newCommitWorld(t, staffOps(), staffOpsIdP, nil)
		out, err := w.finishHeld(t, w.signInFlow(t), func() { w.live.edit(func(r *account.Rules) { r.Provisioning.AdminValues = []string{"root"} }) })
		if err != nil || out.Kind != account.OutcomeSignedIn {
			t.Fatalf("the sign-in callback = %+v, %v; want a provisioned sign-in", out, err)
		}
		if u := storedUser(t, w.mem, out.SignedIn.User.ID); u.Role != access.RoleUser {
			t.Errorf("provisioned a %s, want a user under the mapping published during the write", u.Role)
		}
	})
	t.Run("callback_sign_in_admission_withdrawn", func(t *testing.T) {
		t.Parallel()
		w := newCommitWorld(t, staffOps(), staffOpsIdP, nil)
		_, err := w.finishHeld(t, w.signInFlow(t), func() { w.live.edit(withdraw) })
		if !errors.Is(err, account.ErrNotAdmitted) {
			t.Errorf("the sign-in callback = %v, want ErrNotAdmitted", err)
		}
		requireNoAccount(t, w.oidcFixture)
		if evs := notAdmittedStored(t, w.mem); len(evs) != 1 || evs[0].UserID != 0 {
			t.Errorf("stored oidc_not_admitted %+v, want one naming no account", evs)
		}
	})
	t.Run("callback_link_admission_withdrawn", func(t *testing.T) {
		t.Parallel()
		subject := "subject-y"
		w := newCommitWorld(t, account.Rules{OIDCAdmission: account.OIDCAdmission{Claim: "groups", AllowedValues: []string{"staff"}}},
			accesstest.IdPOptions{Subject: &subject, Groups: []string{"staff"}}, nil)
		alice := passwordUser(t, w.mem, w.hasher, "alice", goodPassword)
		p, _ := w.signedInVia(t, alice, access.MethodPassword)
		_, err := w.finishHeld(t, w.sessionFlow(t, startLink, p), func() { w.live.edit(withdraw) })
		if !errors.Is(err, account.ErrNotAdmitted) {
			t.Errorf("the link callback = %v, want ErrNotAdmitted", err)
		}
		requireUnlinked(t, w.oidcFixture, alice)
		if evs := notAdmittedStored(t, w.mem); len(evs) != 1 || evs[0].UserID != alice.ID {
			t.Errorf("stored oidc_not_admitted %+v, want one naming alice", evs)
		}
	})
	t.Run("callback_step_up_admission_withdrawn", func(t *testing.T) {
		t.Parallel()
		w := newCommitWorld(t, account.Rules{OIDCAdmission: account.OIDCAdmission{Claim: "groups", AllowedValues: []string{"staff"}}}, staffIdP, nil)
		alice := passwordUser(t, w.mem, w.hasher, "alice", goodPassword)
		linkIdentity(t, w.mem, alice, w.rig.identity())
		p, _ := w.signedInVia(t, alice, access.MethodPassword)
		before := storedSession(t, w.mem, alice.ID, p.SessionID)
		_, err := w.finishHeld(t, w.sessionFlow(t, startStepUp, p), func() { w.live.edit(withdraw) })
		if !errors.Is(err, account.ErrNotAdmitted) {
			t.Errorf("the step-up callback = %v, want ErrNotAdmitted", err)
		}
		if got := storedSession(t, w.mem, alice.ID, p.SessionID); !got.TokenHash.Equal(before.TokenHash) || got.AuthMethod != before.AuthMethod {
			t.Error("the refused step-up rotated alice's session")
		}
		if evs := notAdmittedStored(t, w.mem); len(evs) != 1 || evs[0].UserID != alice.ID {
			t.Errorf("stored oidc_not_admitted %+v, want one naming alice", evs)
		}
	})
	t.Run("link_pending_admission_withdrawn", func(t *testing.T) {
		t.Parallel()
		subject := "subject-y"
		w := newCommitWorld(t, account.Rules{OIDCAdmission: account.OIDCAdmission{Claim: "groups", AllowedValues: []string{"staff"}}},
			accesstest.IdPOptions{Subject: &subject, Groups: []string{"staff"}}, nil)
		alice := passwordUser(t, w.mem, w.hasher, "alice", goodPassword)
		pf := &pendingFixture{oidcFixture: w.oidcFixture, u: alice, notLinked: notLinked(t, w.svc, localClient, w.signInFlow(t))}
		p, _ := pf.signedInVia(t, alice, access.MethodPassword)
		cookie := pf.linkable(t, p)
		rec := httptest.NewRecorder()
		err := heldWrite(t, w.fs, func(ctx context.Context) error {
			_, _, err := w.svc.LinkPendingOIDC(ctx, p, rec, pendingRequest(ctx, cookie))
			return err
		}, func() { w.live.edit(withdraw) })
		if left := pendingCookieOf(w.svc, rec); !errors.Is(err, account.ErrNotAdmitted) || left == nil || left.MaxAge >= 0 {
			t.Errorf("LinkPendingOIDC = %v, pending cookie %v; want ErrNotAdmitted with the cookie cleared", err, left)
		}
		requireUnlinked(t, w.oidcFixture, alice)
		if evs := notAdmittedStored(t, w.mem); len(evs) != 1 || evs[0].UserID != alice.ID {
			t.Errorf("stored oidc_not_admitted %+v, want one naming alice", evs)
		}
	})
	// adminLinkWorld is adminLinkFixture over a faultStore under rules,
	// with alice's temporary password.
	adminLinkWorld := func(t *testing.T, rules func() account.Rules, edit func(*account.Config)) (*oidcFixture, *faultStore, *access.User, access.Secret) {
		t.Helper()
		fs := newFaultStore()
		f, _, alice := adminLinkFixture(t, pwOptions{store: fs, rules: rules, edit: edit}, nil)
		return f, fs, alice, issueFor(t, f, socket, alice, account.TemporaryPasswordOptions{}).Password
	}
	// adminLinkHeld is LinkPendingOIDCByAdmin of cookie for alice, its
	// write held while during runs, and whether it cleared the cookie.
	adminLinkHeld := func(t *testing.T, f *oidcFixture, fs *faultStore, cookie *http.Cookie, secret access.Secret, during func()) (error, bool) {
		t.Helper()
		rec := httptest.NewRecorder()
		err := heldWrite(t, fs, func(ctx context.Context) error {
			_, err := f.svc.LinkPendingOIDCByAdmin(ctx, localClient, rec, pendingRequest(ctx, cookie), "alice", secret)
			return err
		}, during)
		left := pendingCookieOf(f.svc, rec)
		return err, left != nil && left.MaxAge < 0
	}
	t.Run("admin_link_admission_withdrawn", func(t *testing.T) {
		t.Parallel()
		live := newLiveRules(keyRules())
		live.edit(func(r *account.Rules) {
			r.OIDCAdmission = account.OIDCAdmission{Claim: "groups", AllowedValues: []string{"staff"}}
		})
		f, fs, alice, secret := adminLinkWorld(t, live.get, nil)
		cookie := account.PendingCookie(t, f.svc, account.PendingState{
			Identity: access.OIDCIdentity{Issuer: oidcIssuer, Subject: "alice-sub"}, Fresh: true,
			Claims: map[string][]string{"groups": {"staff"}}, Confirm: forAdminLink("alice"),
		})
		err, cleared := adminLinkHeld(t, f, fs, cookie, secret, func() { live.edit(withdraw) })
		if !errors.Is(err, account.ErrNotAdmitted) || !cleared {
			t.Errorf("LinkPendingOIDCByAdmin = %v (cookie cleared %t), want ErrNotAdmitted with the cookie cleared", err, cleared)
		}
		requireUnlinked(t, f, alice)
		if evs := notAdmittedStored(t, f.mem); len(evs) != 1 || evs[0].UserID != 0 {
			t.Errorf("stored oidc_not_admitted %+v, want one naming no account", evs)
		}
	})
	t.Run("admin_link_freshness_at_commit", func(t *testing.T) {
		t.Parallel()
		clock := newTestClock(time.Now())
		rules := func() account.Rules { r := keyRules(); r.RecentAuth = 2 * time.Minute; return r }
		f, fs, alice, secret := adminLinkWorld(t, rules, func(c *account.Config) { c.Now = clock.now })
		cookie := adminLinkCookie(t, f.svc, access.OIDCIdentity{Issuer: oidcIssuer, Subject: "alice-sub"}, "alice")
		err, _ := adminLinkHeld(t, f, fs, cookie, secret, func() { clock.add(3 * time.Minute) })
		if !errors.Is(err, account.ErrConfirmRequired) {
			t.Errorf("an admin link whose proof aged past RecentAuth while it waited = %v, want ErrConfirmRequired", err)
		}
		requireUnlinked(t, f, alice)
	})
}
