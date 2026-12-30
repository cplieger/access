package account_test

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/internal/wiring"
	"github.com/cplieger/access/ratelimit"
)

// oidcFixture is a pkFixture whose OIDC() is rig's Provider.
type oidcFixture struct {
	*pkFixture
	rig *oidcRig
}

func newOIDCFixture(t testing.TB, rig *oidcRig, o pwOptions) *oidcFixture {
	t.Helper()
	edit := o.edit
	o.edit = func(c *account.Config) {
		rig.withOIDC(c)
		if edit != nil {
			edit(c)
		}
	}
	return &oidcFixture{pkFixture: newPK(t, o), rig: rig}
}

// complete is OIDCFinish of cb on f's Service from c.
func (f *oidcFixture) complete(t testing.TB, c account.Client, cb callback) (account.OIDCOutcome, error) {
	t.Helper()
	return complete(t, f.svc, c, cb)
}

// signInFlow is a sign-in f's Service began that f's rig answered.
func (f *oidcFixture) signInFlow(t testing.TB) callback {
	t.Helper()
	return f.rig.signInFlow(t, f.svc)
}

// confirmed is cookie's proof renewed by a creation's confirm through f's
// rig.
func (f *oidcFixture) confirmed(t testing.TB, cookie *http.Cookie) *http.Cookie {
	t.Helper()
	return f.rig.confirmed(t, f.svc, cookie)
}

// confirmedAs is confirmed from a browser holding p's session.
func (f *oidcFixture) confirmedAs(t testing.TB, cookie *http.Cookie, p access.Principal) *http.Cookie {
	t.Helper()
	return f.rig.confirmedAs(t, f.svc, cookie, p)
}

// sessionFlow is a link or step-up f's Service began from p's session that
// f's rig answered.
func (f *oidcFixture) sessionFlow(t testing.TB, start sessionStart, p access.Principal) callback {
	t.Helper()
	return f.rig.sessionFlow(t, f.svc, start, p)
}

// liveSession is a full password session of u, signed in and active now.
func liveSession(t testing.TB, u *access.User) access.Session {
	t.Helper()
	now := time.Now()
	return access.Session{
		ID: newSessionID(t), UserID: u.ID, AuthMethod: access.MethodPassword,
		CreatedAt: now, LastActivity: now, AuthTime: now,
	}
}

// provisioningOn is Rules with every OIDC identity admitted.
func provisioningOn() func() account.Rules {
	return rulesWith(func(r *account.Rules) { r.Provisioning = account.Provisioning{Enabled: true, Rights: userRights} })
}

func TestOIDCSignIn(t *testing.T) {
	t.Parallel()
	t.Run("linked@home", func(t *testing.T) {
		t.Parallel()
		start := time.Now()
		f := newOIDCFixture(t, newOIDCRig(t, accesstest.IdPOptions{}), pwOptions{})
		u := passwordUser(t, f.mem, nil, "alice@home", "")
		linkIdentity(t, f.mem, u, f.rig.identity())
		cb := f.signInFlow(t)
		out, err := f.complete(t, localClient, cb)
		if err != nil {
			t.Fatalf("OIDCFinish = %v", err)
		}
		if out.Kind != account.OutcomeSignedIn || out.SignedIn.User == nil || out.SignedIn.User.ID != u.ID {
			t.Fatalf("outcome = %+v, want alice signed in", out)
		}
		if out.Redirect != "/home" {
			t.Errorf("Redirect = %q, want the sealed /home", out.Redirect)
		}
		sess := storedSession(t, f.mem, u.ID, out.SignedIn.Session.ID)
		if sess.AuthMethod != access.MethodOIDC {
			t.Errorf("stored session = %+v, want a full OIDC session", sess)
		}
		authTimeIn(t, "stored", sess.AuthTime, start, time.Now(), 0)
		if pr, err := f.authenticate(t.Context(), out.SignedIn.Token); err != nil || pr.User.ID != u.ID {
			t.Errorf("Authenticate(the issued token) = %v, %v; want alice", pr.User, err)
		}
		evs := f.events.all()
		if len(evs) != 1 || evs[0].Kind != account.EventSignedIn || evs[0].Method != access.MethodOIDC || evs[0].UserID != u.ID {
			t.Errorf("events = %+v, want one OIDC EventSignedIn for alice", evs)
		}
	})
	t.Run("disabled", func(t *testing.T) {
		t.Parallel()
		f := newOIDCFixture(t, newOIDCRig(t, accesstest.IdPOptions{}), pwOptions{rules: provisioningOn()})
		u := passwordUser(t, f.mem, nil, "alice@home", "")
		u.Enabled = false
		linkIdentity(t, f.mem, u, f.rig.identity())
		cb := f.signInFlow(t)
		if _, err := f.complete(t, localClient, cb); !errors.Is(err, account.ErrInvalidCredentials) {
			t.Fatalf("OIDCFinish for a disabled user = %v, want ErrInvalidCredentials", err)
		}
		if n := len(sessionsOf(t, f.mem, u.ID)); n != 0 {
			t.Errorf("sessions of the disabled user = %d, want 0", n)
		}
		if n := userCount(t, f.fixture); n != 1 {
			t.Errorf("users = %d, want only alice: provisioning must not run for a linked identity", n)
		}
		if evs := f.events.all(); len(evs) != 0 {
			t.Errorf("events = %+v, want none", evs)
		}
	})
	for name, pw := range map[string]string{"name_held_with_password": goodPassword, "name_held_passwordless": ""} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newOIDCFixture(t, newOIDCRig(t, accesstest.IdPOptions{}), pwOptions{rules: provisioningOn()})
			h := f.hasher
			if pw == "" {
				h = nil
			}
			held := passwordUser(t, f.mem, h, accesstest.DefaultIdPEmail, pw)
			cookie := notLinked(t, f.svc, localClient, f.signInFlow(t))
			if v := pendingView(t, f.svc, localClient, cookie); v.Issuer != oidcIssuer || v.UsernameHint != accesstest.DefaultIdPEmail {
				t.Errorf("pending link %+v, want the IdP identity's", v)
			}
			if got := storedUser(t, f.mem, held.ID); !got.OIDC.IsZero() {
				t.Errorf("the account holding the name was linked to %+v", got.OIDC)
			}
			if n := userCount(t, f.fixture); n != 1 {
				t.Errorf("users = %d, want 1", n)
			}
		})
	}
}

func TestOIDCProvisioning(t *testing.T) {
	t.Parallel()
	staff := account.OIDCAdmission{Claim: "groups", AllowedValues: []string{"staff"}}
	byClaim := account.Provisioning{Enabled: true, Rights: userRights, RightsClaim: "groups", RightsByValue: map[string][]string{"ops": adminRights}}
	for _, tc := range []struct {
		groups   any
		name     string
		wantRole []string // empty: NotLinked
		adm      account.OIDCAdmission
		prov     account.Provisioning
	}{
		{name: "off", groups: "staff"},
		{name: "admitted_with_role", adm: staff, prov: account.Provisioning{Enabled: true, Rights: adminRights}, groups: []string{"ops", "staff"}, wantRole: adminRights},
		{name: "admitted_default_role", adm: staff, prov: account.Provisioning{Enabled: true, Rights: userRights}, groups: "staff", wantRole: userRights},
		{name: "any_identity", prov: account.Provisioning{Enabled: true, Rights: userRights}, wantRole: userRights},
		// A RightsClaim value in RightsByValue adds its rights, by exact string.
		{name: "role_claim_admin", prov: byClaim, groups: []string{"staff", "ops"}, wantRole: adminRights},
		{name: "role_claim_other", prov: byClaim, groups: []string{"Ops"}, wantRole: userRights},
		// An absent or unreadable role claim never makes an admin.
		{name: "role_claim_absent", prov: byClaim, wantRole: userRights},
		{name: "role_claim_number", prov: byClaim, groups: 7, wantRole: userRights},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newOIDCFixture(t, newOIDCRig(t, accesstest.IdPOptions{Groups: tc.groups}), pwOptions{
				rules: rulesWith(func(r *account.Rules) { r.Provisioning, r.OIDCAdmission = tc.prov, tc.adm }),
			})
			mustUser(t, f.mem, "owner@home", adminRights)
			cb := f.signInFlow(t)
			out, err := f.complete(t, localClient, cb)
			if err != nil {
				t.Fatalf("OIDCFinish = %v", err)
			}
			u, found, err := f.mem.UserByOIDC(t.Context(), f.rig.identity())
			if err != nil {
				t.Fatalf("UserByOIDC: %v", err)
			}
			if tc.wantRole == nil {
				if out.Kind != account.OutcomeNotLinked || found {
					t.Errorf("outcome %+v, user linked %v; want NotLinked and no user", out, found)
				}
				if n := userCount(t, f.fixture); n != 1 {
					t.Errorf("users = %d, want only the owner", n)
				}
				if evs := f.events.all(); len(evs) != 0 {
					t.Errorf("events = %+v, want none", evs)
				}
				return
			}
			if !found || out.Kind != account.OutcomeSignedIn || out.SignedIn.User == nil || out.SignedIn.User.ID != u.ID {
				t.Fatalf("outcome %+v, user linked %v; want the provisioned user signed in", out, found)
			}
			if u.Username != accesstest.DefaultIdPEmail || !slices.Equal(u.Rights, tc.wantRole) || !u.Enabled || len(u.WebAuthnHandle) == 0 {
				t.Errorf("provisioned user = %+v, want enabled %s %s with a WebAuthn handle", u, accesstest.DefaultIdPEmail, tc.wantRole)
			}
			if sess := storedSession(t, f.mem, u.ID, out.SignedIn.Session.ID); sess.AuthMethod != access.MethodOIDC {
				t.Errorf("session AuthMethod = %q, want oidc", sess.AuthMethod)
			}
			evs := f.events.all()
			if len(evs) != 2 || evs[0].Kind != account.EventUserCreated || evs[0].UserID != u.ID || evs[0].Actor != (account.EventActor{}) || evs[1].Kind != account.EventSignedIn {
				t.Errorf("events = %+v, want EventUserCreated with no actor, then EventSignedIn", evs)
			}
		})
	}
	t.Run("empty_store", func(t *testing.T) {
		t.Parallel()
		f := newOIDCFixture(t, newOIDCRig(t, accesstest.IdPOptions{}), pwOptions{rules: provisioningOn()})
		cb := f.signInFlow(t)
		out, err := f.complete(t, localClient, cb)
		if err != nil || out.Kind != account.OutcomeNotLinked {
			t.Fatalf("OIDCFinish on an empty store = %+v, %v; want NotLinked", out, err)
		}
		if n := userCount(t, f.fixture); n != 0 {
			t.Fatalf("users = %d, want 0", n)
		}
		in := account.SetupPassword{Username: "owner@home", Password: access.NewSecret(goodPassword)}
		if _, err := f.svc.SetupWithPassword(t.Context(), localClient, in); !errors.Is(err, account.ErrSetupTokenRequired) {
			t.Fatalf("setup with no token = %v, want ErrSetupTokenRequired: the token rule still holds", err)
		}
		tok, err := f.svc.IssueSetupToken(t.Context(), account.OutOfBand("cli"), 0)
		if err != nil {
			t.Fatalf("IssueSetupToken: %v", err)
		}
		in.Token = tok
		if _, err := f.svc.SetupWithPassword(t.Context(), localClient, in); err != nil {
			t.Errorf("setup after the refused provisioning = %v", err)
		}
	})
	t.Run("restored_store", func(t *testing.T) {
		t.Parallel()
		f := newOIDCFixture(t, newOIDCRig(t, accesstest.IdPOptions{}), pwOptions{rules: provisioningOn()})
		storeUser(t, f.mem, access.User{Username: "bob@home", CreatedAt: time.Now()}) // a backup's, and off
		out, err := f.complete(t, localClient, f.signInFlow(t))
		if err != nil || out.Kind != account.OutcomeNotLinked || userCount(t, f.fixture) != 1 {
			t.Fatalf("OIDCFinish on a restored store = %+v, %v; want NotLinked and nobody made", out, err)
		}
		if _, err := f.svc.IssueSetupToken(t.Context(), account.OutOfBand("cli"), 0); err != nil {
			t.Errorf("IssueSetupToken after it = %v, want setup still open", err)
		}
	})
	t.Run("hot_reload", func(t *testing.T) {
		t.Parallel()
		var on atomic.Bool
		f := newOIDCFixture(t, newOIDCRig(t, accesstest.IdPOptions{}), pwOptions{rules: func() account.Rules {
			return account.Rules{Provisioning: account.Provisioning{Enabled: on.Load(), Rights: userRights}}
		}})
		mustUser(t, f.mem, "owner@home", adminRights)
		cb := f.signInFlow(t)
		if out, err := f.complete(t, localClient, cb); err != nil || out.Kind != account.OutcomeNotLinked {
			t.Fatalf("callback with provisioning off = %+v, %v; want NotLinked", out, err)
		}
		on.Store(true)
		cb = f.signInFlow(t)
		if out, err := f.complete(t, localClient, cb); err != nil || out.Kind != account.OutcomeSignedIn {
			t.Errorf("next callback with provisioning on = %+v, %v; want SignedIn", out, err)
		}
	})
	t.Run("policy_sees_provisioning", func(t *testing.T) {
		t.Parallel()
		pol := &recordingPolicy{inner: account.RightsPolicy{}}
		f := newOIDCFixture(t, newOIDCRig(t, accesstest.IdPOptions{}), pwOptions{
			rules: provisioningOn(),
			edit:  func(c *account.Config) { c.Policy = pol },
		})
		owner := mustUser(t, f.mem, "owner@home", adminRights)
		cb := f.signInFlow(t)
		if out, err := f.complete(t, localClient, cb); err != nil || out.Kind != account.OutcomeSignedIn {
			t.Fatalf("OIDCFinish = %+v, %v; want SignedIn", out, err)
		}
		ds := pol.taken()
		if len(ds) != 1 {
			t.Fatalf("decisions = %+v, want one", ds)
		}
		d := ds[0]
		_, isPrincipal := d.Actor.Principal()
		_, isOutOfBand := d.Actor.OutOfBandChannel()
		if d.Op != account.OpCreateUser || d.Via != account.ViaProvisioning || slices.Contains(d.Rights, access.RightUsers) || isPrincipal || isOutOfBand {
			t.Errorf("decision = %+v, want OpCreateUser ViaProvisioning RoleUser from the zero Actor", d)
		}
		if len(d.Users) != 1 || d.Users[0].ID != owner.ID {
			t.Errorf("Decision.Users = %+v, want the owner read inside the Update", d.Users)
		}
	})
	t.Run("rules_refuse_claim_without_values", func(t *testing.T) {
		t.Parallel()
		r := account.Rules{Provisioning: account.Provisioning{Enabled: true, Rights: userRights}, OIDCAdmission: account.OIDCAdmission{Claim: "groups"}}
		if err := r.Validate(); !errors.Is(err, account.ErrRulesInvalid) {
			t.Errorf("Validate = %v, want ErrRulesInvalid", err)
		}
	})
}

func TestOIDCNotLinkedOneShape(t *testing.T) {
	t.Parallel()
	outcome := func(t *testing.T, o accesstest.IdPOptions, rules func() account.Rules, holder string) (account.OIDCOutcome, account.PendingLinkView) {
		t.Helper()
		f := newOIDCFixture(t, newOIDCRig(t, o), pwOptions{rules: rules})
		mustUser(t, f.mem, "owner@home", adminRights)
		switch holder {
		case "password":
			passwordUser(t, f.mem, f.hasher, accesstest.DefaultIdPEmail, goodPassword)
		case "passwordless":
			passwordUser(t, f.mem, nil, accesstest.DefaultIdPEmail, "")
		}
		out, cookie, err := finishPending(t, f.svc, localClient, f.signInFlow(t))
		if err != nil || cookie == nil {
			t.Fatalf("OIDCFinish = %v, pending cookie %v", err, cookie)
		}
		// Every attempt has its own random name, which tells nothing of
		// the account; the rest of the view is compared.
		v := pendingView(t, f.svc, localClient, cookie)
		if len(v.Attempt) != 22 {
			t.Fatalf("pending link attempt %q, want 128 bits as unpadded base64url", v.Attempt)
		}
		v.Attempt = ""
		return out, v
	}
	off := rulesWith(func(*account.Rules) {})
	want, wantView := outcome(t, accesstest.IdPOptions{}, off, "")
	if !reflect.DeepEqual(want, account.OIDCOutcome{Kind: account.OutcomeNotLinked, Redirect: "/home"}) {
		t.Fatalf("NotLinked outcome = %+v, want its kind and Redirect /home only", want)
	}
	if v := (account.PendingLinkView{Issuer: oidcIssuer, UsernameHint: accesstest.DefaultIdPEmail}); wantView != v {
		t.Fatalf("pending link %+v, want %+v", wantView, v)
	}
	// With provisioning off, a hint matching a user and one
	// matching nobody give the same answer.
	for _, holder := range []string{"password", "passwordless"} {
		t.Run("off_name_held_"+holder, func(t *testing.T) {
			t.Parallel()
			if got, view := outcome(t, accesstest.IdPOptions{}, off, holder); !reflect.DeepEqual(got, want) || view != wantView {
				t.Errorf("outcome = %+v, %+v; want the same as with the name free, %+v, %+v", got, view, want, wantView)
			}
		})
	}
	// An admitted identity whose name is taken gets the create
	// offer, the hint plus a numeric suffix, whatever the holder signs in with.
	for _, holder := range []string{"password", "passwordless"} {
		t.Run("provisioning_name_held_"+holder, func(t *testing.T) {
			t.Parallel()
			got, view := outcome(t, accesstest.IdPOptions{}, provisioningOn(), holder)
			offer := wantView
			offer.CanCreate, offer.SuggestedUsername = true, secondAddress
			if !reflect.DeepEqual(got, want) || view != offer {
				t.Errorf("outcome = %+v, %+v; want %+v, %+v", got, view, want, offer)
			}
		})
	}
	t.Run("email_unverified", func(t *testing.T) {
		t.Parallel()
		_, view := outcome(t, accesstest.IdPOptions{EmailVerified: false}, off, "")
		if view.UsernameHint != accesstest.DefaultIdPUsername {
			t.Errorf("pending link %+v, want the hint and no unverified email", view)
		}
	})
}

// pendingFixture is an oidcFixture over an IdP for subject-y, with alice
// holding a password.
type pendingFixture struct {
	*oidcFixture
	u *access.User
}

func newPendingFixture(t *testing.T, o pwOptions) *pendingFixture {
	t.Helper()
	f := newOIDCFixture(t, rigFor(t, "subject-y"), o)
	u := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
	return &pendingFixture{oidcFixture: f, u: u}
}

// linkable is f's identity's pending cookie, set in a browser holding p's
// session, confirmed there through f's rig.
func (f *pendingFixture) linkable(t *testing.T, p access.Principal) *http.Cookie {
	t.Helper()
	return f.confirmedAs(t, account.PendingCookie(t, f.svc, account.PendingState{Identity: f.rig.identity(), Session: p.SessionTokenHash()}), p)
}

// linkPending is LinkPendingOIDC of cookie for p on f, and the cookie it
// left on its recorder: cleared, or nil when it set none.
func (f *pendingFixture) linkPending(t *testing.T, p access.Principal, cookie *http.Cookie) (account.Issued, account.Me, *http.Cookie, error) {
	t.Helper()
	rec := httptest.NewRecorder()
	is, me, err := f.svc.LinkPendingOIDC(t.Context(), localClient, p, rec, pendingRequest(t.Context(), cookie), account.AttemptOf(f.svc, cookie))
	return is, me, pendingCookieOf(f.svc, rec), err
}

func TestOIDCPendingLink(t *testing.T) {
	t.Parallel()
	identityX := access.OIDCIdentity{Issuer: oidcIssuer, Subject: "subject-x"}
	t.Run("links", func(t *testing.T) {
		t.Parallel()
		f := newPendingFixture(t, pwOptions{})
		pr, old := f.signedInVia(t, f.u, access.MethodPassword)
		is, view, cleared, err := f.linkPending(t, pr, f.linkable(t, pr))
		if err != nil {
			t.Fatalf("LinkPendingOIDC = %v", err)
		}
		if cleared == nil || cleared.MaxAge >= 0 {
			t.Errorf("pending cookie %v, want cleared by the link", cleared)
		}
		if got := storedUser(t, f.mem, f.u.ID).OIDC; got != f.rig.identity() {
			t.Errorf("stored link = %+v, want %+v", got, f.rig.identity())
		}
		if is.Session.ID != pr.SessionID || !storedSession(t, f.mem, f.u.ID, pr.SessionID).TokenHash.Equal(access.SessionHash(is.Token.Reveal())) {
			t.Error("the session was not rotated into Issued")
		}
		if _, err := f.authenticate(t.Context(), old); err == nil {
			t.Error("the pre-link token still authenticates")
		}
		if got := kindsOf(f.events); !slices.Equal(got, []account.EventKind{account.EventOIDCLinked}) {
			t.Errorf("events = %v, want only EventOIDCLinked", got)
		}
		me, err := f.svc.Me(t.Context(), localClient, f.principal(t, is.Token))
		if err != nil || me.CanLinkOIDC || !me.Methods.OIDCLinked {
			t.Errorf("Me after the link = %+v, %v; want OIDCLinked and CanLinkOIDC false", me, err)
		}
		after, err := f.svc.Me(t.Context(), localClient, pr)
		if err != nil || !reflect.DeepEqual(*view.User, *after.User) || !reflect.DeepEqual(view.Methods, after.Methods) || view.CanLinkOIDC != after.CanLinkOIDC || view.Current != after.Current {
			t.Errorf("LinkPendingOIDC's view = %+v, want Me after the link %+v (%v)", view, after, err)
		}
	})
	for _, tc := range []struct {
		arrange func(t *testing.T, f *pendingFixture) (access.Principal, *http.Cookie)
		want    error
		name    string
		kept    access.OIDCIdentity // the link alice still holds
	}{
		{name: "stale_session", want: access.ErrRecentAuthRequired, arrange: func(t *testing.T, f *pendingFixture) (access.Principal, *http.Cookie) {
			pr := f.sessionPrincipal(t, f.u, time.Now().Add(-time.Hour))
			return pr, f.linkable(t, pr)
		}},
		{name: "identity_taken", want: account.ErrOIDCIdentityTaken, arrange: func(t *testing.T, f *pendingFixture) (access.Principal, *http.Cookie) {
			linkIdentity(t, f.mem, passwordUser(t, f.mem, nil, "bob@home", ""), f.rig.identity())
			pr, _ := f.signedInVia(t, f.u, access.MethodPassword)
			return pr, f.linkable(t, pr)
		}},
		{name: "already_linked", want: account.ErrAlreadyLinked, kept: identityX, arrange: func(t *testing.T, f *pendingFixture) (access.Principal, *http.Cookie) {
			linkIdentity(t, f.mem, f.u, identityX)
			pr, _ := f.signedInVia(t, f.u, access.MethodPassword)
			return pr, f.linkable(t, pr)
		}},
		{name: "no_cookie", want: account.ErrNotFound, arrange: func(t *testing.T, f *pendingFixture) (access.Principal, *http.Cookie) {
			pr, _ := f.signedInVia(t, f.u, access.MethodPassword)
			return pr, nil
		}},
		{name: "no_subject", want: account.ErrNotFound, arrange: func(t *testing.T, f *pendingFixture) (access.Principal, *http.Cookie) {
			pr, _ := f.signedInVia(t, f.u, access.MethodPassword)
			return pr, pendingOf(t, f.svc, access.OIDCIdentity{Issuer: oidcIssuer})
		}},
		{name: "another_services_cookie", want: account.ErrNotFound, arrange: func(t *testing.T, f *pendingFixture) (access.Principal, *http.Cookie) {
			pr, _ := f.signedInVia(t, f.u, access.MethodPassword)
			other := newOIDCFixture(t, f.rig, pwOptions{})
			return pr, pendingOf(t, other.svc, f.rig.identity())
		}},
		{name: "disabled_user", want: account.ErrSessionGone, arrange: func(t *testing.T, f *pendingFixture) (access.Principal, *http.Cookie) {
			pr, _ := f.signedInVia(t, f.u, access.MethodPassword)
			u := storedUser(t, f.mem, f.u.ID)
			u.Enabled = false
			if err := f.mem.UpdateUser(t.Context(), u); err != nil {
				t.Fatalf("UpdateUser: %v", err)
			}
			return pr, f.linkable(t, pr)
		}},
		{name: "session_ended", want: account.ErrSessionGone, arrange: func(t *testing.T, f *pendingFixture) (access.Principal, *http.Cookie) {
			pr, _ := f.signedInVia(t, f.u, access.MethodPassword)
			if err := f.mem.DeleteSession(t.Context(), access.SessionRef{ID: pr.SessionID, UserID: f.u.ID}); err != nil {
				t.Fatalf("DeleteSession: %v", err)
			}
			return pr, f.linkable(t, pr)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newPendingFixture(t, pwOptions{})
			pr, cookie := tc.arrange(t, f)
			_, _, left, err := f.linkPending(t, pr, cookie)
			if !errors.Is(err, tc.want) {
				t.Fatalf("LinkPendingOIDC = %v, want %v", err, tc.want)
			}
			if left != nil {
				t.Errorf("a refused link set the pending cookie %v, want it kept", left)
			}
			if got := storedUser(t, f.mem, f.u.ID).OIDC; got != tc.kept {
				t.Errorf("alice's link = %+v, want %+v", got, tc.kept)
			}
			if got := kindsOf(f.events); len(got) != 0 {
				t.Errorf("events = %v, want none", got)
			}
			if tc.name != "already_linked" {
				return
			}
			me, err := f.svc.Me(t.Context(), localClient, pr)
			if err != nil || me.CanLinkOIDC {
				t.Errorf("Me of a linked user = %+v, %v; want CanLinkOIDC false", me, err)
			}
		})
	}
}

// linkFixture is an oidcFixture over an IdP for subject-y, with alice
// holding a password.
func linkFixture(t *testing.T, o pwOptions) (*oidcFixture, *access.User) {
	t.Helper()
	f := newOIDCFixture(t, newOIDCRig(t, accesstest.IdPOptions{Subject: new("subject-y")}), o)
	return f, passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
}

// reshapeSession stores sess, edited by edit, in place of its stored
// record under the same ID and token, and returns it as stored.
func reshapeSession(t testing.TB, s account.Store, sess access.Session, edit func(*access.Session)) access.Session {
	t.Helper()
	if err := accesstest.Direct(s).DeleteSession(t.Context(), access.SessionRef{ID: sess.ID, UserID: sess.UserID}); err != nil {
		t.Fatalf("DeleteSession: %v", err)
	}
	edit(&sess)
	if err := accesstest.Direct(s).CreateSession(t.Context(), &sess); err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	return sess
}

func TestOIDCLinkIntent(t *testing.T) {
	t.Parallel()
	t.Run("links", func(t *testing.T) {
		t.Parallel()
		f, u := linkFixture(t, pwOptions{})
		sess := liveSession(t, u)
		p, _ := f.principalOf(t, &sess)
		user, stored, log := storedUser(t, f.mem, u.ID), storedSession(t, f.mem, u.ID, sess.ID), logOf(t, f.mem)
		cb := f.sessionFlow(t, startLink, p)
		out, cookie, err := finishPending(t, f.svc, presenting(localClient, p), cb)
		if err != nil || out.Kind != account.OutcomeLink || out.Redirect != "/settings" || !out.Issued.Token.IsZero() || cookie == nil {
			t.Fatalf("OIDCFinish = %+v, %v, pending cookie %v; want Link back to /settings with the cookie", out, err, cookie)
		}
		if got := storedUser(t, f.mem, u.ID); !reflect.DeepEqual(got, user) {
			t.Errorf("the callback changed alice to %+v, from %+v", got, user)
		}
		if got := sessionsOf(t, f.mem, u.ID); len(got) != 1 || !reflect.DeepEqual(got[0], stored) {
			t.Errorf("the callback changed alice's sessions to %+v, from %+v", got, stored)
		}
		if got := logOf(t, f.mem); len(f.events.all()) != 0 || !reflect.DeepEqual(got, log) {
			t.Errorf("the callback logged %+v and told %+v, want nothing", got[len(log):], f.events.all())
		}
		if n, err := f.mem.UserCount(t.Context()); err != nil || n != 1 {
			t.Errorf("users = %d, %v; want alice alone", n, err)
		}
		if v := pendingView(t, f.svc, presenting(localClient, p), cookie); !v.Fresh || v.CanCreate || v.Issuer != oidcIssuer {
			t.Errorf("PendingOIDC = %+v, want an identity ready to link", v)
		}
		is, _, err := f.svc.LinkPendingOIDC(t.Context(), presenting(localClient, p), p, httptest.NewRecorder(), pendingRequest(t.Context(), cookie), account.AttemptOf(f.svc, cookie))
		if err != nil {
			t.Fatalf("LinkPendingOIDC = %v", err)
		}
		if is.Session.ID != sess.ID {
			t.Errorf("issued session %s, want sess rotated", is.Session.ID)
		}
		if got := storedSession(t, f.mem, u.ID, sess.ID); !got.TokenHash.Equal(access.SessionHash(is.Token.Reveal())) || got.TokenHash.Equal(sess.TokenHash) {
			t.Error("the stored session does not hold the issued token")
		}
		if got := storedUser(t, f.mem, u.ID).OIDC; got != f.rig.identity() {
			t.Errorf("stored link = %+v, want %+v", got, f.rig.identity())
		}
		evs := f.events.all()
		if len(evs) != 1 || evs[0].Kind != account.EventOIDCLinked || evs[0].Actor != (account.EventActor{SessionID: sess.ID, UserID: u.ID}) {
			t.Errorf("events = %+v, want EventOIDCLinked by alice's session", evs)
		}
	})
	t.Run("recent_auth_rule", func(t *testing.T) {
		t.Parallel()
		f, u := linkFixture(t, pwOptions{rules: rulesWith(func(r *account.Rules) { r.RecentAuth = 30 * time.Minute })})
		sess := liveSession(t, u)
		sess.AuthTime = time.Now().Add(-20 * time.Minute)
		p, _ := f.principalOf(t, &sess)
		if _, err := linkOver(t, f.svc, localClient, f.sessionFlow(t, startLink, p)); err != nil {
			t.Errorf("a link of a session signed in 20m ago under RecentAuth 30m = %v, want linked", err)
		}
	})
	identityX := access.OIDCIdentity{Issuer: oidcIssuer, Subject: "subject-x"}
	for _, tc := range []struct {
		session   func(s *access.Session)                                                 // edits the stored session after the begin
		after     func(t *testing.T, f *oidcFixture, u *access.User, sess access.Session) // runs between the IdP's answer and OIDCFinish
		principal func(t *testing.T, f *oidcFixture, p *access.Principal)                 // edits the principal the link begins from
		pol       account.Policy
		want      error
		name      string
		kept      access.OIDCIdentity
		admin     bool
	}{
		{name: "revoked_mid_flight", want: account.ErrSessionGone, after: func(t *testing.T, f *oidcFixture, u *access.User, sess access.Session) {
			if err := f.mem.DeleteSession(t.Context(), access.SessionRef{ID: sess.ID, UserID: u.ID}); err != nil {
				t.Fatalf("DeleteSession: %v", err)
			}
		}},
		{name: "idle_expired_unswept", want: account.ErrSessionGone, session: func(s *access.Session) {
			s.LastActivity = time.Now().Add(-access.DefaultIdleTimeout - time.Minute)
		}},
		{name: "past_own_idle_cap", want: account.ErrSessionGone, session: func(s *access.Session) {
			s.IdleCap, s.LastActivity = 5*time.Minute, time.Now().Add(-10*time.Minute)
		}},
		{name: "disabled_user", want: account.ErrSessionGone, after: func(t *testing.T, f *oidcFixture, u *access.User, _ access.Session) {
			stored := storedUser(t, f.mem, u.ID)
			stored.Enabled = false
			if err := f.mem.UpdateUser(t.Context(), stored); err != nil {
				t.Fatalf("UpdateUser: %v", err)
			}
		}},
		{name: "another_users_session", want: account.ErrSessionGone, principal: func(t *testing.T, f *oidcFixture, p *access.Principal) {
			p.User = passwordUser(t, f.mem, nil, "bob@home", "")
		}},
		{name: "session_sign_in_stale_at_commit", want: access.ErrRecentAuthRequired, session: func(s *access.Session) {
			s.AuthTime = time.Now().Add(-11 * time.Minute)
		}},
		{name: "session_sign_in_ahead_at_commit", want: access.ErrRecentAuthRequired, session: func(s *access.Session) {
			s.AuthTime = time.Now().Add(time.Minute)
		}},
		{name: "already_linked", want: account.ErrAlreadyLinked, kept: identityX, after: func(t *testing.T, f *oidcFixture, u *access.User, _ access.Session) {
			linkIdentity(t, f.mem, storedUser(t, f.mem, u.ID), identityX)
		}},
		{name: "identity_taken", want: account.ErrOIDCIdentityTaken, after: func(t *testing.T, f *oidcFixture, _ *access.User, _ access.Session) {
			linkIdentity(t, f.mem, passwordUser(t, f.mem, nil, "bob@home", ""), f.rig.identity())
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f, u := linkFixture(t, pwOptions{
				edit: func(c *account.Config) {
					if tc.pol != nil {
						c.Policy = tc.pol
					}
				},
			})
			if tc.admin {
				u.Rights = adminRights
				if err := f.mem.UpdateUser(t.Context(), u); err != nil {
					t.Fatalf("UpdateUser: %v", err)
				}
			}
			sess := liveSession(t, u)
			p, _ := f.principalOf(t, &sess)
			if tc.principal != nil {
				tc.principal(t, f, &p)
			}
			cb := f.sessionFlow(t, startLink, p)
			if tc.session != nil {
				sess = reshapeSession(t, f.mem, sess, tc.session)
			}
			if tc.after != nil {
				tc.after(t, f, u, sess)
			}
			_, err := f.complete(t, localClient, cb)
			if !errors.Is(err, tc.want) {
				t.Fatalf("OIDCFinish = %v, want %v", err, tc.want)
			}
			stored := storedUser(t, f.mem, u.ID)
			if stored.OIDC != tc.kept {
				t.Errorf("alice's link = %+v, want %+v", stored.OIDC, tc.kept)
			}
			if stored.PasswordHash.IsZero() {
				t.Error("a refused link removed the password")
			}
			if got := kindsOf(f.events); len(got) != 0 {
				t.Errorf("events = %v, want none", got)
			}
		})
	}
}

func TestOIDCStepUp(t *testing.T) {
	t.Parallel()
	// setup is alice linked to the IdP's identity, holding a session signed
	// in an hour ago, as stored once Authenticate verified it, and its
	// principal.
	setup := func(t *testing.T) (*oidcFixture, *access.User, access.Session, access.Principal) {
		t.Helper()
		f := newOIDCFixture(t, newOIDCRig(t, accesstest.IdPOptions{}), pwOptions{})
		u := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
		linkIdentity(t, f.mem, u, f.rig.identity())
		s := liveSession(t, u)
		s.AuthTime = time.Now().Add(-time.Hour)
		p, _ := f.principalOf(t, &s)
		return f, u, storedSession(t, f.mem, u.ID, s.ID), p
	}
	t.Run("rotates", func(t *testing.T) {
		t.Parallel()
		f, u, sess, p := setup(t)
		start := time.Now()
		cb := f.sessionFlow(t, startStepUp, p)
		out, err := f.complete(t, localClient, cb)
		if err != nil {
			t.Fatalf("OIDCFinish = %v", err)
		}
		if out.Kind != account.OutcomeSteppedUp || out.Redirect != "/settings" || out.Issued.Session.ID != sess.ID {
			t.Fatalf("outcome = %+v, want SteppedUp on sess with Redirect /settings", out)
		}
		got := storedSession(t, f.mem, u.ID, sess.ID)
		if !got.TokenHash.Equal(access.SessionHash(out.Issued.Token.Reveal())) || got.AuthMethod != access.MethodOIDC {
			t.Errorf("stored session = %+v, want the issued token and AuthMethod oidc", got)
		}
		authTimeIn(t, "stepped-up", got.AuthTime, start, time.Now(), 0)
		evs := f.events.all()
		if len(evs) != 1 || evs[0].Kind != account.EventSteppedUp || evs[0].Method != access.MethodOIDC || !slices.Equal(evs[0].SessionIDs, []string{sess.ID}) {
			t.Errorf("events = %+v, want one OIDC EventSteppedUp for sess", evs)
		}
	})
	for _, tc := range []struct {
		session func(*access.Session) // edits the stored session after the begin
		after   func(t *testing.T, f *oidcFixture, u *access.User, sess access.Session)
		want    error
		name    string
	}{
		{name: "idle_expired_not_revived", want: account.ErrSessionGone, session: func(s *access.Session) {
			s.LastActivity = time.Now().Add(-access.DefaultIdleTimeout - time.Minute)
		}},
		{name: "past_own_idle_cap", want: account.ErrSessionGone, session: func(s *access.Session) {
			s.IdleCap, s.LastActivity = 5*time.Minute, time.Now().Add(-10*time.Minute)
		}},
		{name: "revoked_mid_flight", want: account.ErrSessionGone, after: func(t *testing.T, f *oidcFixture, u *access.User, sess access.Session) {
			if err := f.mem.DeleteSession(t.Context(), access.SessionRef{ID: sess.ID, UserID: u.ID}); err != nil {
				t.Fatalf("DeleteSession: %v", err)
			}
		}},
		{name: "other_identity", want: account.ErrInvalidCredentials, after: func(t *testing.T, f *oidcFixture, u *access.User, _ access.Session) {
			linkIdentity(t, f.mem, storedUser(t, f.mem, u.ID), access.OIDCIdentity{Issuer: oidcIssuer, Subject: "subject-x"})
		}},
		{name: "unlinked_user", want: account.ErrInvalidCredentials, after: func(t *testing.T, f *oidcFixture, u *access.User, _ access.Session) {
			linkIdentity(t, f.mem, storedUser(t, f.mem, u.ID), access.OIDCIdentity{})
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f, u, sess, p := setup(t)
			cb := f.sessionFlow(t, startStepUp, p)
			if tc.session != nil {
				sess = reshapeSession(t, f.mem, sess, tc.session)
			}
			if tc.after != nil {
				tc.after(t, f, u, sess)
			}
			if _, err := f.complete(t, localClient, cb); !errors.Is(err, tc.want) {
				t.Fatalf("OIDCFinish = %v, want %v", err, tc.want)
			}
			for _, got := range sessionsOf(t, f.mem, u.ID) {
				if !got.TokenHash.Equal(sess.TokenHash) || got.AuthMethod != access.MethodPassword || !got.LastActivity.Equal(sess.LastActivity) {
					t.Errorf("session after a refused step-up = %+v, want it unchanged", got)
				}
			}
			if evs := f.events.all(); len(evs) != 0 {
				t.Errorf("events = %+v, want none", evs)
			}
		})
	}
	// OpenID Connect Core 1.0 §2: a verified ID token always carries sub, so
	// only a zero identity handed to the completion itself meets an
	// unlinked user with nothing to compare.
	t.Run("zero_identity_unlinked_user", func(t *testing.T) {
		t.Parallel()
		f, u, _, p := setup(t)
		linkIdentity(t, f.mem, storedUser(t, f.mem, u.ID), access.OIDCIdentity{})
		flow := wiring.OIDCFlow{Intent: wiring.OIDCStepUp, SessionID: p.SessionID, UserID: u.ID, BeganAt: time.Now(), Redirect: "/settings"}
		if _, err := account.CompleteOIDC(t.Context(), f.svc, localClient, p, flow, wiring.OIDCClaims{}); !errors.Is(err, account.ErrInvalidCredentials) {
			t.Fatalf("a step-up proving the zero identity for an unlinked user = %v, want ErrInvalidCredentials", err)
		}
		if evs := f.events.all(); len(evs) != 0 {
			t.Errorf("events = %+v, want none", evs)
		}
	})
}

func TestOIDCDeviceCookie(t *testing.T) {
	t.Parallel()
	// One failure fills a device's bucket, so a cookie whose device ID is
	// kept is refused at once and a fresh device is admitted.
	oneFailure := func(c *ratelimit.Config) { c.Device = ratelimit.Rate{Limit: 1, Window: time.Hour} }
	setup := func(t *testing.T) (*oidcFixture, *access.User, access.Secret) {
		t.Helper()
		f := newOIDCFixture(t, newOIDCRig(t, accesstest.IdPOptions{}), pwOptions{limiter: oneFailure})
		u := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
		linkIdentity(t, f.mem, u, f.rig.identity())
		spent := f.deviceCookie(t, localClient, "alice@home", goodPassword)
		c := localClient
		c.Device = spent
		if _, err := f.login(t.Context(), c, "alice@home", wrongPassword); !errors.Is(err, account.ErrInvalidCredentials) {
			t.Fatalf("wrong password on the device = %v", err)
		}
		return f, u, spent
	}
	// keeps reports whether cookie names the spent device: a password
	// attempt carrying it is refused by that device's bucket.
	keeps := func(t *testing.T, f *oidcFixture, cookie access.Secret) bool {
		t.Helper()
		if cookie.IsZero() {
			t.Fatal("no device cookie was returned")
		}
		c := localClient
		c.Device = cookie
		_, err := f.login(t.Context(), c, "alice@home", goodPassword)
		return errors.Is(err, ratelimit.ErrRefused)
	}
	for name, outcomeCookie := range map[string]func(t *testing.T, f *oidcFixture, u *access.User, c account.Client) access.Secret{
		"sign_in": func(t *testing.T, f *oidcFixture, _ *access.User, c account.Client) access.Secret {
			cb := f.signInFlow(t)
			out, err := f.complete(t, c, cb)
			if err != nil || out.Kind != account.OutcomeSignedIn {
				t.Fatalf("OIDC sign-in = %+v, %v", out, err)
			}
			return out.SignedIn.DeviceCookie
		},
		"step_up": func(t *testing.T, f *oidcFixture, u *access.User, c account.Client) access.Secret {
			p, _ := f.signedInVia(t, u, access.MethodPassword)
			out, err := f.complete(t, c, f.sessionFlow(t, startStepUp, p))
			if err != nil || out.Kind != account.OutcomeSteppedUp {
				t.Fatalf("OIDC step-up = %+v, %v", out, err)
			}
			return out.Issued.DeviceCookie
		},
	} {
		t.Run(name+"_keeps_device", func(t *testing.T) {
			t.Parallel()
			f, u, spent := setup(t)
			c := localClient
			c.Device = spent
			if !keeps(t, f, outcomeCookie(t, f, u, c)) {
				t.Error("the device cookie names a new device, want the presented one kept")
			}
		})
		t.Run(name+"_new_device", func(t *testing.T) {
			t.Parallel()
			f, u, _ := setup(t)
			if keeps(t, f, outcomeCookie(t, f, u, localClient)) {
				t.Error("with no device presented, the cookie names the spent device")
			}
		})
	}
}

func TestUnlinkLastUsable(t *testing.T) {
	t.Parallel()
	sealer := access.NewEphemeralSealer()
	setup := func(t *testing.T, o pwOptions, password bool) (*oidcFixture, *access.User) {
		t.Helper()
		f := newOIDCFixture(t, newOIDCRig(t, accesstest.IdPOptions{}), o)
		h := f.hasher
		if !password {
			h = nil
		}
		u := passwordUser(t, f.mem, h, "alice@home", goodPassword)
		linkIdentity(t, f.mem, u, f.rig.identity())
		return f, u
	}
	unlink := func(t *testing.T, f *oidcFixture, u *access.User) error {
		t.Helper()
		pr, _ := f.signedInVia(t, u, access.MethodPassword)
		return f.svc.UnlinkOIDC(t.Context(), pr)
	}
	t.Run("foreign_passkey_then_matching", func(t *testing.T) {
		t.Parallel()
		f, u := setup(t, pwOptions{}, false)
		addPasskey(t, f.mem, u, foreignRP)
		if err := unlink(t, f, u); !errors.Is(err, account.ErrLastMethod) {
			t.Fatalf("unlink with only a foreign passkey left = %v, want ErrLastMethod", err)
		}
		if got := storedUser(t, f.mem, u.ID).OIDC; got != f.rig.identity() || len(f.events.all()) != 0 {
			t.Fatalf("after the refusal: link %+v, events %+v; want the link kept and no event", got, f.events.all())
		}
		addPasskey(t, f.mem, u, rpID)
		pr, _ := f.signedInVia(t, u, access.MethodPassword)
		if err := f.svc.UnlinkOIDC(t.Context(), pr); err != nil {
			t.Fatalf("unlink with a matching passkey = %v", err)
		}
		if got := storedUser(t, f.mem, u.ID).OIDC; !got.IsZero() {
			t.Errorf("link after the unlink = %+v, want none", got)
		}
		evs := f.events.all()
		if len(evs) != 1 || evs[0].Kind != account.EventOIDCUnlinked || evs[0].UserID != u.ID || evs[0].Actor.SessionID != pr.SessionID {
			t.Errorf("events = %+v, want one EventOIDCUnlinked by the session", evs)
		}
	})
	for _, tc := range []struct {
		arrange  func(t *testing.T, f *oidcFixture, u *access.User)
		rules    func(*account.Rules)
		want     error
		name     string
		password bool
		noOIDC   bool
	}{
		{name: "password_held", password: true},
		{name: "password_not_usable", password: true, want: account.ErrLastMethod, rules: func(r *account.Rules) { r.MethodUsable = usableExcept(access.MethodPassword) }},
		{name: "password_locked_in_both", password: true, want: account.ErrLastMethod, arrange: func(t *testing.T, f *oidcFixture, u *access.User) {
			lockPassword(t, f.mem, f.svc, u, false)
			lockPassword(t, f.mem, f.svc, u, true)
		}},
		{name: "password_locked_untrusted", password: true, arrange: func(t *testing.T, f *oidcFixture, u *access.User) {
			lockPassword(t, f.mem, f.svc, u, false)
		}},
		{name: "password_and_totp", password: true, arrange: func(t *testing.T, f *oidcFixture, u *access.User) {
			sealTOTP(t, f.mem, sealer, u)
		}},
		// Sign-in asks for a code of the app on record, and none matches.
		{name: "password_and_unopenable_totp", password: true, want: account.ErrLastMethod, arrange: func(t *testing.T, f *oidcFixture, u *access.User) {
			sealTOTP(t, f.mem, access.NewEphemeralSealer(), u)
		}},
		{name: "password_and_totp_locked_in_both", password: true, want: account.ErrLastMethod, arrange: func(t *testing.T, f *oidcFixture, u *access.User) {
			sealTOTP(t, f.mem, sealer, u)
			for _, trusted := range []bool{false, true} {
				storeFailure(t, f.mem, f.svc, account.FailureCount{Method: access.MethodTOTP, Trusted: trusted, Count: account.FailureCap, Locked: true, LockedAt: time.Now()}, "alice@home")
			}
		}},
		{name: "no_provider", password: true, noOIDC: true},
		{name: "not_linked", password: true, want: account.ErrNotFound, arrange: func(t *testing.T, f *oidcFixture, u *access.User) {
			linkIdentity(t, f.mem, storedUser(t, f.mem, u.ID), access.OIDCIdentity{})
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			o := pwOptions{}
			if tc.rules != nil {
				o.rules = rulesWith(tc.rules)
			}
			o.edit = func(c *account.Config) {
				c.TOTP = account.TOTPConfig{Sealer: sealer, Issuer: testIssuer}
				if tc.noOIDC {
					c.OIDC = account.OIDCMethod{}
				}
			}
			f, u := setup(t, o, tc.password)
			if tc.arrange != nil {
				tc.arrange(t, f, u)
			}
			before := storedUser(t, f.mem, u.ID).OIDC
			err := unlink(t, f, u)
			if !errors.Is(err, tc.want) {
				t.Fatalf("UnlinkOIDC = %v, want %v", err, tc.want)
			}
			after := storedUser(t, f.mem, u.ID).OIDC
			if tc.want != nil && (after != before || len(f.events.all()) != 0) {
				t.Errorf("a refused unlink: link %+v (was %+v), events %+v; want nothing written", after, before, f.events.all())
			}
			if tc.want == nil && !after.IsZero() {
				t.Errorf("link after the unlink = %+v, want none", after)
			}
		})
	}
	t.Run("by_an_admin_beside_an_unopenable_totp", func(t *testing.T) {
		t.Parallel()
		f, u := setup(t, pwOptions{edit: func(c *account.Config) { c.TOTP = account.TOTPConfig{Sealer: sealer, Issuer: testIssuer} }}, true)
		sealTOTP(t, f.mem, access.NewEphemeralSealer(), u)
		root := f.sessionPrincipal(t, mustOwner(t, f.mem, "root@home"), time.Now())
		if err := f.svc.AdminUnlinkOIDC(t.Context(), account.As(root), u.ID); !errors.Is(err, account.ErrLastMethod) {
			t.Errorf("AdminUnlinkOIDC of the last way in = %v, want ErrLastMethod", err)
		}
	})
	t.Run("stale_session", func(t *testing.T) {
		t.Parallel()
		f, u := setup(t, pwOptions{}, true)
		pr := f.sessionPrincipal(t, u, time.Now().Add(-time.Hour))
		if err := f.svc.UnlinkOIDC(t.Context(), pr); !errors.Is(err, access.ErrRecentAuthRequired) {
			t.Errorf("UnlinkOIDC from a stale session = %v, want ErrRecentAuthRequired", err)
		}
	})
}

// TestOIDCCompleteUnknownIntent: the flow cookie carries only the intents
// the provider began, so an unknown one reaches the completion only when
// handed to it, which refuses it.
func TestOIDCCompleteUnknownIntent(t *testing.T) {
	t.Parallel()
	rig := newOIDCRig(t, accesstest.IdPOptions{})
	f := newOIDCFixture(t, rig, pwOptions{})
	unknown := wiring.OIDCFlow{Intent: "elsewhere", Redirect: "/home", BeganAt: time.Now()}
	if _, err := account.CompleteOIDC(t.Context(), f.svc, localClient, access.Principal{}, unknown, wiring.OIDCClaims{Identity: rig.identity()}); !errors.Is(err, access.ErrOIDCFlowInvalid) {
		t.Errorf("the completion of an unknown intent = %v, want access.ErrOIDCFlowInvalid", err)
	}
}
