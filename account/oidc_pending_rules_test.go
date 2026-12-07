package account_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/internal/printcheck"
	"github.com/cplieger/access/oidc"
)

// liveRules is the Rules a test changes while a sign-in is pending.
type liveRules struct{ p atomic.Pointer[account.Rules] }

func newLiveRules(r account.Rules) *liveRules {
	l := &liveRules{}
	l.set(r)
	return l
}

func (l *liveRules) get() account.Rules { return *l.p.Load() }

func (l *liveRules) set(r account.Rules) { l.p.Store(&r) }

// edit changes the live Rules by fn.
func (l *liveRules) edit(fn func(*account.Rules)) {
	r := l.get()
	fn(&r)
	l.set(r)
}

// staffOps admits a groups claim holding "staff" and maps "ops" to an
// admin under provisioning.
func staffOps() account.Rules {
	return account.Rules{
		OIDCAdmission: account.OIDCAdmission{Claim: "groups", AllowedValues: []string{"staff"}},
		Provisioning:  account.Provisioning{Enabled: true, RoleClaim: "groups", AdminValues: []string{"ops"}},
	}
}

// offerUnder is a fixture under live, starting at the Rules at, whose
// IdP for o signs in an identity whose name an account holds, and the
// pending cookie of the creation its callback offered.
func offerUnder(t *testing.T, o accesstest.IdPOptions, at account.Rules) (*oidcFixture, *liveRules, *http.Cookie) {
	t.Helper()
	live := newLiveRules(at)
	f := newOIDCFixture(t, newOIDCRig(t, o), pwOptions{rules: live.get})
	mustOwner(t, f.mem, "root")
	passwordUser(t, f.mem, f.hasher, accesstest.DefaultIdPUsername, goodPassword)
	cookie := notLinked(t, f.svc, localClient, f.signInFlow(t))
	if v := pendingView(t, f.svc, localClient, cookie); !v.CanCreate {
		t.Fatalf("pending link %+v, want a creation offered", v)
	}
	return f, live, cookie
}

// requireNoAccount fails when f's rig identity is linked to an account.
func requireNoAccount(t *testing.T, f *oidcFixture) {
	t.Helper()
	if _, found, err := f.mem.UserByOIDC(t.Context(), f.rig.identity()); err != nil || found {
		t.Errorf("UserByOIDC = %t, %v; want no account for the identity", found, err)
	}
}

// notAdmittedEvents are f's EventOIDCNotAdmitted entries.
func notAdmittedEvents(f *oidcFixture) []account.Event {
	return slices.DeleteFunc(f.events.all(), func(ev account.Event) bool { return ev.Kind != account.EventOIDCNotAdmitted })
}

// manyGroups is a groups claim whose JSON is far past the pending cookie's
// 4096 octets, holding extra as well.
func manyGroups(extra ...string) []string {
	groups := make([]string, 0, 300+len(extra))
	for i := range 300 {
		groups = append(groups, fmt.Sprintf("directory-group-%03d-of-the-org", i))
	}
	return append(groups, extra...)
}

// TestCreatePendingCurrentRules: OpenID Connect Core 1.0 §5.1 and
// OpenID Connect Core 1.0 §3.1.3.7, claims are the provider's assertions in
// a verified ID token, so a pending creation decides on the claims the
// callback verified under the Rules as they stand at the commit: admission,
// the role mapping and provisioning itself, never a role sealed at the
// callback.
func TestCreatePendingCurrentRules(t *testing.T) {
	t.Parallel()
	staff := accesstest.IdPOptions{Groups: []string{"staff", "ops"}}
	created := func(t *testing.T, f *oidcFixture, cookie *http.Cookie, want access.Role) {
		t.Helper()
		in, cleared, err := createPending(t, f.svc, localClient, cookie, "picked")
		if err != nil {
			t.Fatalf("CreatePendingOIDC = %v, want the account", err)
		}
		if u := storedUser(t, f.mem, in.User.ID); u.Role != want || in.User.Role != want || u.OIDC != f.rig.identity() {
			t.Errorf("created %+v (answered role %s), want a %s linked to the identity", u, in.User.Role, want)
		}
		if cleared == nil || cleared.MaxAge >= 0 {
			t.Errorf("pending cookie %v, want cleared by the creation", cleared)
		}
	}
	refused := func(t *testing.T, f *oidcFixture, cookie *http.Cookie, want error) {
		t.Helper()
		_, left, err := createPending(t, f.svc, localClient, cookie, "picked")
		if !errors.Is(err, want) {
			t.Fatalf("CreatePendingOIDC = %v, want %v", err, want)
		}
		// A denial ends the attempt, so its cookie goes; every other
		// refusal keeps it.
		if cleared := left != nil && left.MaxAge < 0; cleared != errors.Is(want, account.ErrNotAdmitted) || left != nil && !cleared {
			t.Errorf("a refused creation left the pending cookie %v, want it cleared exactly on a denial", left)
		}
		requireNoAccount(t, f)
	}
	t.Run("provisioning_turned_off", func(t *testing.T) {
		t.Parallel()
		f, live, cookie := offerUnder(t, staff, staffOps())
		live.edit(func(r *account.Rules) { r.Provisioning.Enabled = false })
		refused(t, f, cookie, account.ErrProvisioningDisabled)
	})
	t.Run("admin_value_dropped", func(t *testing.T) {
		t.Parallel()
		f, live, cookie := offerUnder(t, staff, staffOps())
		live.edit(func(r *account.Rules) { r.Provisioning.AdminValues = []string{"root"} })
		created(t, f, cookie, access.RoleUser)
	})
	t.Run("admin_value_added", func(t *testing.T) {
		t.Parallel()
		at := staffOps()
		at.Provisioning.AdminValues = []string{"root"}
		f, live, cookie := offerUnder(t, staff, at)
		live.edit(func(r *account.Rules) { r.Provisioning.AdminValues = []string{"ops"} })
		created(t, f, cookie, access.RoleAdmin)
	})
	t.Run("base_role_changed", func(t *testing.T) {
		t.Parallel()
		f, live, cookie := offerUnder(t, accesstest.IdPOptions{Groups: []string{"staff"}}, staffOps())
		live.edit(func(r *account.Rules) { r.Provisioning.Role = access.RoleAdmin })
		created(t, f, cookie, access.RoleAdmin)
	})
	t.Run("rules_unchanged", func(t *testing.T) {
		t.Parallel()
		f, _, cookie := offerUnder(t, staff, staffOps())
		created(t, f, cookie, access.RoleAdmin)
	})
	t.Run("allowed_value_dropped", func(t *testing.T) {
		t.Parallel()
		f, live, cookie := offerUnder(t, staff, staffOps())
		live.edit(func(r *account.Rules) { r.OIDCAdmission.AllowedValues = []string{"contractors"} })
		refused(t, f, cookie, account.ErrNotAdmitted)
		if evs := notAdmittedEvents(f); len(evs) != 1 || evs[0].UserID != 0 {
			t.Errorf("not-admitted events %+v, want one naming no account", evs)
		}
	})
	t.Run("admission_claim_switched", func(t *testing.T) {
		t.Parallel()
		f, live, cookie := offerUnder(t, staff, staffOps())
		live.edit(func(r *account.Rules) { r.OIDCAdmission.Claim = "roles" })
		refused(t, f, cookie, account.ErrConfirmRequired)
		if evs := notAdmittedEvents(f); len(evs) != 0 {
			t.Errorf("not-admitted events %+v, want none: the carried claims decided nothing", evs)
		}
	})
	t.Run("admission_added", func(t *testing.T) {
		t.Parallel()
		f, live, cookie := offerUnder(t, staff, account.Rules{Provisioning: account.Provisioning{Enabled: true}})
		live.set(staffOps())
		refused(t, f, cookie, account.ErrConfirmRequired)
	})
	t.Run("role_claim_switched", func(t *testing.T) {
		t.Parallel()
		f, live, cookie := offerUnder(t, staff, staffOps())
		live.edit(func(r *account.Rules) { r.Provisioning.RoleClaim = "roles" })
		refused(t, f, cookie, account.ErrConfirmRequired)
	})
	// A named claim the token lacked is carried as absent, so the Rules
	// that named it still decide.
	t.Run("absent_claim_carried", func(t *testing.T) {
		t.Parallel()
		at := account.Rules{Provisioning: account.Provisioning{Enabled: true, RoleClaim: "roles", AdminValues: []string{"ops"}}}
		f, _, cookie := offerUnder(t, staff, at)
		created(t, f, cookie, access.RoleUser)
	})
	// Claims too large for the cookie keep the values the callback's
	// Rules list, which decide those Rules alone.
	t.Run("oversized_unchanged", func(t *testing.T) {
		t.Parallel()
		at := staffOps()
		at.OIDCAdmission.AllowedValues = []string{"staff", "crew"}
		f, live, cookie := offerUnder(t, accesstest.IdPOptions{Groups: manyGroups("staff", "ops")}, at)
		live.edit(func(r *account.Rules) {
			r.OIDCAdmission.AllowedValues = []string{"crew", "staff", "staff"}
			r.Provisioning.Role = access.RoleUser
		})
		created(t, f, cookie, access.RoleAdmin)
	})
	// A rule whose print is unchanged still decides on narrowed claims.
	t.Run("oversized_admission_changed_role_kept", func(t *testing.T) {
		t.Parallel()
		f, live, cookie := offerUnder(t, accesstest.IdPOptions{Groups: manyGroups("staff", "ops")}, staffOps())
		live.edit(func(r *account.Rules) { r.OIDCAdmission = account.OIDCAdmission{} })
		created(t, f, cookie, access.RoleAdmin)
	})
	t.Run("oversized_rules_changed", func(t *testing.T) {
		t.Parallel()
		f, live, cookie := offerUnder(t, accesstest.IdPOptions{Groups: manyGroups("staff", "ops")}, staffOps())
		live.edit(func(r *account.Rules) { r.Provisioning.AdminValues = []string{"ops", "directory-group-001-of-the-org"} })
		refused(t, f, cookie, account.ErrConfirmRequired)
	})
	// A claim the token lacked maps to the base role under any rule.
	t.Run("oversized_absent_role_claim", func(t *testing.T) {
		t.Parallel()
		at := staffOps()
		at.Provisioning.RoleClaim = "roles"
		f, live, cookie := offerUnder(t, accesstest.IdPOptions{Groups: manyGroups("staff")}, at)
		live.edit(func(r *account.Rules) { r.Provisioning.AdminValues = []string{"root"} })
		created(t, f, cookie, access.RoleUser)
	})
	// A rule moved onto another carried claim keeps that claim's values
	// for the other rule only, so they cannot decide it.
	t.Run("oversized_admission_moved", func(t *testing.T) {
		t.Parallel()
		o := accesstest.IdPOptions{Groups: manyGroups("staff"), Claims: map[string]any{"roles": []string{"staff", "admin"}}}
		at := staffOps()
		at.Provisioning.RoleClaim, at.Provisioning.AdminValues = "roles", []string{"admin"}
		f, live, cookie := offerUnder(t, o, at)
		live.edit(func(r *account.Rules) { r.OIDCAdmission.Claim = "roles" })
		refused(t, f, cookie, account.ErrConfirmRequired)
	})
	t.Run("oversized_not_admitted", func(t *testing.T) {
		t.Parallel()
		f, live, cookie := offerUnder(t, accesstest.IdPOptions{Groups: manyGroups("staff")}, staffOps())
		live.edit(func(r *account.Rules) {
			r.OIDCAdmission.AllowedValues = []string{"staff", "directory-group-001-of-the-org"}
		})
		refused(t, f, cookie, account.ErrConfirmRequired)
	})
	// An invite's account takes the invite's role as stored at the
	// commit, and its admission is the Rules' as they stand.
	t.Run("invite_role_at_commit", func(t *testing.T) {
		t.Parallel()
		f, _, cookie, token := inviteOfferUnder(t, staffOps())
		restoreInvite(t, f.mem, token, access.RoleUser)
		created(t, f, cookie, access.RoleUser)
	})
	t.Run("invite_withdrawn", func(t *testing.T) {
		t.Parallel()
		f, _, cookie, token := inviteOfferUnder(t, staffOps())
		if _, found, err := f.mem.ConsumeOneTimeToken(t.Context(), access.NewHash(access.HexSHA256(token.Reveal())), time.Now()); err != nil || !found {
			t.Fatalf("withdraw the invite: %t, %v", found, err)
		}
		refused(t, f, cookie, access.ErrTokenInvalid)
	})
	t.Run("invite_policy_at_commit", func(t *testing.T) {
		t.Parallel()
		var refusing atomic.Bool
		f, _, cookie, token := inviteOfferUnderPolicy(t, staffOps(), togglePolicy{refusing: &refusing})
		refusing.Store(true)
		_, left, err := createPending(t, f.svc, localClient, cookie, "picked")
		var pe *account.PolicyError
		if !errors.As(err, &pe) || pe.Reason != "custom_refused" || left != nil {
			t.Errorf("CreatePendingOIDC under a Policy now refusing invites = %v, pending cookie %v; want its PolicyError with the cookie kept", err, left)
		}
		requireNoAccount(t, f)
		if !inviteUsable(t, f.mem, token) {
			t.Error("the invite was spent by a refused creation")
		}
	})
	t.Run("invite_not_admitted", func(t *testing.T) {
		t.Parallel()
		f, live, cookie, token := inviteOfferUnder(t, staffOps())
		live.edit(func(r *account.Rules) { r.OIDCAdmission.AllowedValues = []string{"contractors"} })
		refused(t, f, cookie, account.ErrNotAdmitted)
		if !inviteUsable(t, f.mem, token) {
			t.Error("the invite was spent by a refused creation")
		}
	})
	// The cookie seals the verified values of the claims the Rules name,
	// a named claim the token lacked as null, and no role.
	t.Run("sealed_members", func(t *testing.T) {
		t.Parallel()
		o := staff
		o.Claims = map[string]any{"department": "finance"}
		at := staffOps()
		at.Provisioning.RoleClaim = "roles"
		f, _, cookie := offerUnder(t, o, at)
		members := account.PendingMembers(t, f.svc, cookie)
		for name := range members {
			if !slices.Contains([]string{"claims", "iss", "sub", "hint", "email", "suggested", "auth_time", "offer", "binding", "session", "exp"}, name) {
				t.Errorf("the pending cookie seals %q: %s", name, members[name])
			}
		}
		var claims map[string][]string
		if err := json.Unmarshal(members["claims"], &claims); err != nil {
			t.Fatalf("claims member %s: %v", members["claims"], err)
		}
		if len(claims) != 2 || !slices.Equal(claims["groups"], []string{"staff", "ops"}) {
			t.Errorf("sealed claims %s, want groups as the token sent them and roles", members["claims"])
		}
		if roles, carried := claims["roles"]; !carried || roles != nil {
			t.Errorf("sealed claims %s, want roles carried as absent (null)", members["claims"])
		}
	})
	t.Run("oversized_members", func(t *testing.T) {
		t.Parallel()
		f, _, cookie := offerUnder(t, accesstest.IdPOptions{Groups: manyGroups("staff", "ops")}, staffOps())
		members := account.PendingMembers(t, f.svc, cookie)
		var claims map[string][]string
		if err := json.Unmarshal(members["claims"], &claims); err != nil || !slices.Equal(claims["groups"], []string{"staff", "ops"}) {
			t.Errorf("sealed claims %s (%v), want only staff and ops", members["claims"], err)
		}
		if _, ok := members["narrowed"]; !ok {
			t.Errorf("an oversized link's members %v, want it marked narrowed", members)
		}
		if n := f.logs.CountMsg("does not fit its cookie"); n != 0 {
			t.Errorf("%d WARNs for a link that fit once narrowed, want none", n)
		}
	})
}

// inviteOfferUnder is a fixture under live, starting at at, whose IdP
// answers an admin invite's acceptance for an identity whose name an
// account holds, the pending cookie that callback set and the invite.
func inviteOfferUnder(t *testing.T, at account.Rules) (*oidcFixture, *liveRules, *http.Cookie, access.Secret) {
	t.Helper()
	return inviteOfferUnderPolicy(t, at, nil)
}

// inviteOfferUnderPolicy is inviteOfferUnder under policy, RolePolicy when
// nil.
func inviteOfferUnderPolicy(t *testing.T, at account.Rules, policy account.Policy) (*oidcFixture, *liveRules, *http.Cookie, access.Secret) {
	t.Helper()
	live := newLiveRules(at)
	o := pwOptions{rules: live.get}
	if policy != nil {
		o.edit = func(c *account.Config) { c.Policy = policy }
	}
	f := newOIDCFixture(t, newOIDCRig(t, accesstest.IdPOptions{Groups: []string{"staff", "ops"}}), o)
	mustOwner(t, f.mem, "root")
	passwordUser(t, f.mem, f.hasher, accesstest.DefaultIdPUsername, goodPassword)
	token := storeInvite(t, f.mem, access.RoleAdmin, nil)
	cookie := notLinked(t, f.svc, localClient, f.rig.inviteFlow(t, f.svc, token))
	return f, live, cookie, token
}

// restoreInvite stores token's invite again with role, as an admin's edit
// of the stored invite would leave it.
func restoreInvite(t *testing.T, s *accesstest.MemStore, token access.Secret, role access.Role) {
	t.Helper()
	hash := access.NewHash(access.HexSHA256(token.Reveal()))
	err := s.Update(t.Context(), func(tx account.Tx) error {
		tok, found, err := tx.ConsumeOneTimeToken(t.Context(), hash, time.Now())
		if err != nil || !found {
			return fmt.Errorf("invite read: %t, %w", found, err)
		}
		tok.Role = role
		return tx.CreateOneTimeToken(t.Context(), tok)
	})
	if err != nil {
		t.Fatalf("restore the invite: %v", err)
	}
}

// rigAt is newOIDCRig for an IdP presenting issuer.
func rigAt(t testing.TB, issuer string) *oidcRig {
	t.Helper()
	idp := accesstest.NewIdP(t, accesstest.IdPOptions{URL: issuer})
	p, err := oidc.NewProvider(t.Context(), oidc.Config{
		IssuerURL: idp.Issuer(), ClientID: idp.ClientID(), ClientSecret: access.NewSecret(idp.ClientSecret()),
		RedirectURL: oidcCallback, HTTPClient: idp.Client(), Name: "Authelia",
	})
	if err != nil {
		t.Fatalf("oidc.NewProvider: %v", err)
	}
	return &oidcRig{idp: idp, provider: p, subject: accesstest.DefaultIdPSubject}
}

// TestPendingLinkRechecks: OpenID Connect Core 1.0 §3.1.3.7 and §5.7, an
// identity is its issuer's assertion, admitted by the Rules as they stand:
// both links refuse carried claims those Rules no longer admit or cannot
// decide, and every pending operation reads a link of another issuer than
// the configured provider's as absent, clearing it.
func TestPendingLinkRechecks(t *testing.T) {
	t.Parallel()
	staff := account.Rules{OIDCAdmission: account.OIDCAdmission{Claim: "groups", AllowedValues: []string{"staff"}}}
	linkUnder := func(t *testing.T) (*pendingFixture, *liveRules) {
		t.Helper()
		live := newLiveRules(staff)
		subject := "subject-y"
		f := newOIDCFixture(t, newOIDCRig(t, accesstest.IdPOptions{Subject: &subject, Groups: []string{"staff"}}), pwOptions{rules: live.get})
		u := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
		return &pendingFixture{oidcFixture: f, u: u}, live
	}
	// linkRefused links f's pending cookie, confirmed for the link before
	// shift changes the Rules, and requires want with nothing linked.
	linkRefused := func(t *testing.T, f *pendingFixture, shift func(), want error) {
		t.Helper()
		pr, _ := f.signedInVia(t, f.u, access.MethodPassword)
		cookie := f.linkable(t, pr)
		shift()
		_, _, left, err := f.linkPending(t, pr, cookie)
		if !errors.Is(err, want) {
			t.Fatalf("LinkPendingOIDC = %v, want %v", err, want)
		}
		if cleared := left != nil && left.MaxAge < 0; cleared != errors.Is(want, account.ErrNotAdmitted) || left != nil && !cleared {
			t.Errorf("a refused link left the pending cookie %v, want it cleared exactly on a denial", left)
		}
		requireUnlinked(t, f.oidcFixture, f.u)
	}
	t.Run("link_admitted", func(t *testing.T) {
		t.Parallel()
		f, _ := linkUnder(t)
		pr, _ := f.signedInVia(t, f.u, access.MethodPassword)
		if _, _, _, err := f.linkPending(t, pr, f.linkable(t, pr)); err != nil {
			t.Fatalf("LinkPendingOIDC under unchanged Rules = %v", err)
		}
	})
	t.Run("link_not_admitted", func(t *testing.T) {
		t.Parallel()
		f, live := linkUnder(t)
		linkRefused(t, f, func() { live.edit(func(r *account.Rules) { r.OIDCAdmission.AllowedValues = []string{"contractors"} }) }, account.ErrNotAdmitted)
		if evs := notAdmittedEvents(f.oidcFixture); len(evs) != 1 || evs[0].UserID != f.u.ID || evs[0].Actor.UserID != f.u.ID {
			t.Errorf("not-admitted events %+v, want one for alice by alice", evs)
		}
	})
	t.Run("link_confirm_required", func(t *testing.T) {
		t.Parallel()
		f, live := linkUnder(t)
		linkRefused(t, f, func() { live.edit(func(r *account.Rules) { r.OIDCAdmission.Claim = "roles" }) }, account.ErrConfirmRequired)
	})
	// A link maps no role, so a role claim the link did not carry decides
	// nothing for it.
	t.Run("link_role_claim_irrelevant", func(t *testing.T) {
		t.Parallel()
		f, live := linkUnder(t)
		live.edit(func(r *account.Rules) {
			r.Provisioning = account.Provisioning{RoleClaim: "roles", AdminValues: []string{"admin"}}
		})
		pr, _ := f.signedInVia(t, f.u, access.MethodPassword)
		if _, _, _, err := f.linkPending(t, pr, f.linkable(t, pr)); err != nil {
			t.Fatalf("LinkPendingOIDC with a role claim the link did not carry = %v, want linked", err)
		}
	})
	adminUnder := func(t *testing.T) (*oidcFixture, *liveRules, *access.User, access.Secret, *http.Cookie) {
		t.Helper()
		live := newLiveRules(staff)
		f, _, alice := adminLinkFixture(t, pwOptions{rules: live.get}, nil)
		issued := issueFor(t, f, socket, alice, account.TemporaryPasswordOptions{})
		cookie := account.PendingCookie(t, f.svc, account.PendingState{
			Identity: access.OIDCIdentity{Issuer: oidcIssuer, Subject: "alice-sub"},
			Claims:   map[string][]string{"groups": {"staff"}}, Fresh: true,
		})
		return f, live, alice, issued.Password, cookie
	}
	adminRefused := func(t *testing.T, f *oidcFixture, alice *access.User, secret access.Secret, cookie *http.Cookie, want error) {
		t.Helper()
		if err := f.adminLink(t, localClient, cookie, "alice", secret.Reveal()); !errors.Is(err, want) {
			t.Fatalf("LinkPendingOIDCByAdmin = %v, want %v", err, want)
		}
		requireUnlinked(t, f, alice)
		if _, held, err := f.mem.TemporaryPasswordByUserID(t.Context(), alice.ID); err != nil || !held {
			t.Errorf("temporary password held = %t, %v; want it kept", held, err)
		}
	}
	t.Run("admin_link_admitted", func(t *testing.T) {
		t.Parallel()
		f, _, _, secret, cookie := adminUnder(t)
		if err := f.adminLink(t, localClient, cookie, "alice", secret.Reveal()); err != nil {
			t.Fatalf("LinkPendingOIDCByAdmin under unchanged Rules = %v", err)
		}
	})
	t.Run("admin_link_not_admitted", func(t *testing.T) {
		t.Parallel()
		f, live, alice, secret, cookie := adminUnder(t)
		live.edit(func(r *account.Rules) { r.OIDCAdmission.AllowedValues = []string{"contractors"} })
		adminRefused(t, f, alice, secret, cookie, account.ErrNotAdmitted)
		if evs := notAdmittedEvents(f); len(evs) != 1 || evs[0].UserID != 0 {
			t.Errorf("not-admitted events %+v, want one naming no account", evs)
		}
	})
	t.Run("admin_link_confirm_required", func(t *testing.T) {
		t.Parallel()
		f, live, alice, secret, cookie := adminUnder(t)
		live.edit(func(r *account.Rules) { r.OIDCAdmission.Claim = "roles" })
		adminRefused(t, f, alice, secret, cookie, account.ErrConfirmRequired)
	})
	// cleared requires rec to clear the pending cookie.
	cleared := func(t *testing.T, s *account.Service, rec *httptest.ResponseRecorder) {
		t.Helper()
		if c := pendingCookieOf(s, rec); c == nil || c.MaxAge >= 0 {
			t.Errorf("pending cookie %v, want a link of another issuer cleared", c)
		}
	}
	t.Run("other_issuer", func(t *testing.T) {
		t.Parallel()
		live := newLiveRules(account.Rules{Provisioning: account.Provisioning{Enabled: true}})
		f := newOIDCFixture(t, newOIDCRig(t, accesstest.IdPOptions{}), pwOptions{rules: live.get})
		mustOwner(t, f.mem, "root")
		alice := passwordUser(t, f.mem, f.hasher, accesstest.DefaultIdPUsername, goodPassword)
		cookie := notLinked(t, f.svc, localClient, f.signInFlow(t))
		*f.rig = *rigAt(t, "https://sso.example.org")
		if _, err := f.svc.PendingOIDC(localClient, pendingRequest(t.Context(), cookie)); !errors.Is(err, account.ErrNotFound) {
			t.Errorf("PendingOIDC of another issuer's link = %v, want ErrNotFound", err)
		}
		rec := httptest.NewRecorder()
		if _, err := f.svc.CreatePendingOIDC(t.Context(), localClient, rec, pendingRequest(t.Context(), cookie), "picked"); !errors.Is(err, account.ErrNotFound) {
			t.Errorf("CreatePendingOIDC of another issuer's link = %v, want ErrNotFound", err)
		}
		cleared(t, f.svc, rec)
		pr, _ := f.signedInVia(t, alice, access.MethodPassword)
		rec = httptest.NewRecorder()
		if _, _, err := f.svc.LinkPendingOIDC(t.Context(), pr, rec, pendingRequest(t.Context(), cookie)); !errors.Is(err, account.ErrNotFound) {
			t.Errorf("LinkPendingOIDC of another issuer's link = %v, want ErrNotFound", err)
		}
		cleared(t, f.svc, rec)
		requireUnlinked(t, f, alice)
		if _, found, err := f.mem.UserByUsername(t.Context(), "picked"); err != nil || found {
			t.Errorf("UserByUsername(picked) = %t, %v; want nothing created", found, err)
		}
	})
	t.Run("other_issuer_admin_link", func(t *testing.T) {
		t.Parallel()
		f, _, alice := adminLinkFixture(t, pwOptions{}, nil)
		issued := issueFor(t, f, socket, alice, account.TemporaryPasswordOptions{})
		cookie := notLinked(t, f.svc, localClient, f.signInFlow(t))
		*f.rig = *rigAt(t, "https://sso.example.org")
		rec := httptest.NewRecorder()
		if _, err := f.svc.LinkPendingOIDCByAdmin(t.Context(), localClient, rec, pendingRequest(t.Context(), cookie), "alice", issued.Password); !errors.Is(err, account.ErrNotFound) {
			t.Fatalf("LinkPendingOIDCByAdmin of another issuer's link = %v, want ErrNotFound", err)
		}
		cleared(t, f.svc, rec)
		requireUnlinked(t, f, alice)
		if _, held, err := f.mem.TemporaryPasswordByUserID(t.Context(), alice.ID); err != nil || !held {
			t.Errorf("temporary password held = %t, %v; want it kept", held, err)
		}
	})
}

// TestPendingClaimsNeverLogged: OWASP Logging Cheat Sheet, "Data to
// exclude": the claims the pending cookie carries are a person's directory
// memberships, so no log record, error text, event or stored security-log
// entry of the pending paths holds one of their values, and the cookie
// holds none in any form printcheck.Leak names. Each link runs on a
// confirmed cookie, so it reaches the carried claims and refuses on them.
func TestPendingClaimsNeverLogged(t *testing.T) {
	t.Parallel()
	const secretGroup = "zq-confidential-group-4c1e"
	at := staffOps()
	live := newLiveRules(at)
	subject := "subject-z"
	f := newOIDCFixture(t, newOIDCRig(t, accesstest.IdPOptions{Subject: &subject, Groups: []string{"staff", secretGroup}}), pwOptions{rules: live.get})
	mustOwner(t, f.mem, "root")
	alice := passwordUser(t, f.mem, f.hasher, accesstest.DefaultIdPUsername, goodPassword)
	var errs []error
	refused := func(what string, err, want error) {
		t.Helper()
		if !errors.Is(err, want) {
			t.Errorf("%s = %v, want %v", what, err, want)
		}
		errs = append(errs, err)
	}
	signedOut := notLinked(t, f.svc, localClient, f.signInFlow(t))
	_, err := f.svc.PendingOIDC(localClient, pendingRequest(t.Context(), signedOut))
	if err != nil {
		t.Fatalf("PendingOIDC = %v", err)
	}
	pr, _ := f.signedInVia(t, alice, access.MethodPassword)
	cookies := map[string]*http.Cookie{
		"created": signedOut,
		"linked":  f.confirmedAs(t, notLinked(t, f.svc, presenting(localClient, pr), f.signInFlow(t)), pr),
		"admin":   f.confirmed(t, signedOut),
	}
	for _, tc := range []struct {
		change func(*account.Rules)
		name   string
		want   error
	}{
		{name: "values_no_longer_admitted", change: func(r *account.Rules) { r.OIDCAdmission.AllowedValues = []string{"contractors"} }, want: account.ErrNotAdmitted},
		{name: "admission_claim_not_carried", change: func(r *account.Rules) { r.OIDCAdmission.Claim = "roles" }, want: account.ErrConfirmRequired},
	} {
		live.set(at)
		live.edit(tc.change)
		_, _, err := createPending(t, f.svc, localClient, cookies["created"], "picked")
		refused(tc.name+": CreatePendingOIDC", err, tc.want)
		_, _, _, err = (&pendingFixture{oidcFixture: f, u: alice}).linkPending(t, pr, cookies["linked"])
		refused(tc.name+": LinkPendingOIDC", err, tc.want)
		_, err = f.svc.LinkPendingOIDCByAdmin(t.Context(), localClient, httptest.NewRecorder(), pendingRequest(t.Context(), cookies["admin"]), "alice", access.NewSecret("not-a-temporary-password"))
		refused(tc.name+": LinkPendingOIDCByAdmin", err, tc.want)
	}
	live.set(at)
	live.edit(func(r *account.Rules) { r.Provisioning.RoleClaim = "roles" })
	_, _, err = createPending(t, f.svc, localClient, cookies["created"], "picked")
	refused("role claim not carried: CreatePendingOIDC", err, account.ErrConfirmRequired)
	live.set(at)
	requireUnlinked(t, f, alice)
	wide := newOIDCFixture(t, newOIDCRig(t, accesstest.IdPOptions{Groups: manyGroups(secretGroup, "staff")}), pwOptions{rules: live.get})
	notLinked(t, wide.svc, localClient, wide.signInFlow(t))
	if len(notAdmittedEvents(f)) != 3 {
		t.Errorf("oidc_not_admitted events %d, want one per refused submit", len(notAdmittedEvents(f)))
	}
	var scan secretScan
	scan.add("a carried claim value", secretGroup)
	scan.sinks(t, printcheck.Records(t, f.logs, wide.logs), slices.Concat(f.events.all(), wide.events.all()), slices.Concat(logOf(t, f.mem), logOf(t, wide.mem)))
	for _, err := range errs {
		scan.refused(t, "a pending submit", err)
	}
	for name, c := range cookies {
		scan.Read("the "+name+" pending cookie", c.Value)
	}
	scan.Check(t)
}

// TestPendingViewOffersWhatCreateDoes: the pending view's CanCreate holds
// what CreatePendingOIDC would do under the Rules as they stand, so a
// screen never offers a creation the submit refuses with
// ErrProvisioningDisabled; an invite's offer needs no provisioning.
func TestPendingViewOffersWhatCreateDoes(t *testing.T) {
	t.Parallel()
	t.Run("provisioning_turned_off", func(t *testing.T) {
		t.Parallel()
		f, live, cookie := offerUnder(t, accesstest.IdPOptions{}, account.Rules{Provisioning: account.Provisioning{Enabled: true}})
		live.set(account.Rules{})
		if v := pendingView(t, f.svc, localClient, cookie); v.CanCreate {
			t.Errorf("pending link %+v with provisioning off, want no creation offered", v)
		}
		if _, _, err := createPending(t, f.svc, localClient, cookie, "carol"); !errors.Is(err, account.ErrProvisioningDisabled) {
			t.Errorf("CreatePendingOIDC = %v, want ErrProvisioningDisabled, as the view said", err)
		}
		live.set(account.Rules{Provisioning: account.Provisioning{Enabled: true}})
		if v := pendingView(t, f.svc, localClient, cookie); !v.CanCreate {
			t.Errorf("pending link %+v with provisioning back on, want the offer", v)
		}
	})
	t.Run("invite_without_provisioning", func(t *testing.T) {
		t.Parallel()
		f := newOIDCFixture(t, newOIDCRig(t, accesstest.IdPOptions{}), pwOptions{})
		mustOwner(t, f.mem, "root")
		passwordUser(t, f.mem, f.hasher, accesstest.DefaultIdPUsername, goodPassword)
		cookie := notLinked(t, f.svc, localClient, f.rig.inviteFlow(t, f.svc, storeInvite(t, f.mem, access.RoleUser, nil)))
		if v := pendingView(t, f.svc, localClient, cookie); !v.CanCreate {
			t.Errorf("pending link %+v of an invite, want the creation offered", v)
		}
	})
}
