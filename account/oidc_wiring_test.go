package account_test

import (
	"errors"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/oidc"
)

// TestOIDCUnavailable: with Rules.OIDC zero, and with it wired to a
// provider that is off now, every single sign-on operation answers
// ErrOIDCUnavailable without a panic, and no view offers single sign-on.
func TestOIDCUnavailable(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		edit func(*account.Config)
		name string
	}{
		{name: "unwired", edit: func(c *account.Config) { unwireOIDC(c) }},
		{name: "off_now", edit: func(c *account.Config) { setOIDC(c, func() *oidc.Provider { return nil }) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			p := newPW(t, pwOptions{rules: provisioningOn(), edit: tc.edit})
			alice := passwordUser(t, p.mem, p.hasher, "alice@home", goodPassword)
			pr := p.sessionPrincipal(t, alice, time.Now())
			unavailable := func(t *testing.T, op string, call func() error) {
				t.Helper()
				_, err := noPanic(func() (*httptest.ResponseRecorder, error) { return nil, call() })
				if !errors.Is(err, account.ErrOIDCUnavailable) {
					t.Errorf("%s = %v, want ErrOIDCUnavailable", op, err)
				}
			}
			for name, call := range anonymousCalls() {
				unavailable(t, name, func() error { _, err := call(t, p.fixture, localClient); return err })
			}
			for name, call := range sessionCalls() {
				unavailable(t, name, func() error { _, err := call(t, p.fixture, localClient, pr); return err })
			}
			ctx := t.Context()
			pending := anonymousPending(t, p.fixture)
			for _, op := range []struct {
				call func() error
				name string
			}{
				{name: "LinkPendingOIDC", call: func() error {
					_, _, err := p.svc.LinkPendingOIDC(ctx, localClient, pr, httptest.NewRecorder(), pendingRequest(ctx, pending), account.AttemptOf(p.svc, pending))
					return err
				}},
				{name: "SSOReadiness", call: func() error {
					rd, err := p.svc.SSOReadiness(ctx, socket, account.SSOForLinked)
					if err != nil {
						return err
					}
					return rd.Refusal
				}},
				{name: "ApplySSO", call: func() error { return p.svc.ApplySSO(ctx, socket, account.SSOForLinked) }},
				{name: "MigrateSSO", call: func() error { return p.svc.MigrateSSO(ctx, account.SSOForLinked) }},
			} {
				unavailable(t, op.name, op.call)
			}
			me, err := p.svc.Me(ctx, localClient, pr)
			if err != nil {
				t.Fatalf("Me = %v", err)
			}
			if me.Methods.OIDCAvailable || me.CanLinkOIDC {
				t.Errorf("Me offers single sign-on (OIDCAvailable %t, CanLinkOIDC %t), want neither", me.Methods.OIDCAvailable, me.CanLinkOIDC)
			}
			st, err := p.svc.State(ctx, localClient)
			if err != nil {
				t.Fatalf("State = %v", err)
			}
			if st.OIDCProvider != "" {
				t.Errorf("State names the provider %q, want none", st.OIDCProvider)
			}
			if got := storedUser(t, p.mem, alice.ID).OIDC; !got.IsZero() {
				t.Errorf("alice's link = %+v, want none", got)
			}
			if n, err := p.mem.UserCount(ctx); err != nil || n != 1 {
				t.Errorf("users = %d, %v; want alice alone", n, err)
			}
		})
	}
}

// TestOIDCResolvedOncePerOperation: every operation reads Rules.OIDC once,
// so none mixes two providers, whatever guards and views it runs; a write
// that decides on the Rules at its commit reads it once more there, and
// commits only on the provider it began on.
func TestOIDCResolvedOncePerOperation(t *testing.T) {
	t.Parallel()
	rig := newOIDCRig(t, accesstest.IdPOptions{})
	var calls atomic.Int64
	p := newPW(t, pwOptions{rules: provisioningOn(), edit: func(c *account.Config) {
		setOIDC(c, func() *oidc.Provider { calls.Add(1); return rig.provider })
	}})
	alice := passwordUser(t, p.mem, p.hasher, "alice@home", goodPassword)
	pr := p.sessionPrincipal(t, alice, time.Now())
	ctx := t.Context()
	signedIn := func(token access.Secret) error {
		next, err := p.authenticate(ctx, token)
		if err == nil {
			pr = next
		}
		return err
	}
	var flow callback
	begun := func(start func(rec *httptest.ResponseRecorder) (string, error)) error {
		rec := httptest.NewRecorder()
		authURL, err := start(rec)
		if err == nil {
			flow = rig.follow(t, rec, authURL)
		}
		return err
	}
	finished := func(want account.OIDCOutcomeKind) (account.OIDCOutcome, error) {
		out, _, err := p.svc.OIDCFinish(ctx, startClient, pr, httptest.NewRecorder(), flow.r, flow.query)
		if err == nil && out.Kind != want {
			t.Errorf("OIDCFinish = %+v, want kind %d", out, want)
		}
		return out, err
	}
	// The pending cookies are sealed before the count: sealing one resolves
	// the provider for its binding. The link's is sealed under a session of
	// its own, which no rotation below touches.
	readCookie := pendingOf(t, p.svc, access.OIDCIdentity{Issuer: oidcIssuer, Subject: "read-subject"})
	linker := p.sessionPrincipal(t, alice, time.Now())
	linkPending := linkCookie(t, p.svc, access.OIDCIdentity{Issuer: oidcIssuer, Subject: "second-subject"}, linker)
	ownLink := linkCookie(t, p.svc, rig.identity(), pr)
	createPendingCookie := account.PendingCookie(t, p.svc, account.PendingState{Identity: access.OIDCIdentity{Issuer: oidcIssuer, Subject: "third-subject"}, Offer: true})
	// atCommit are the steps whose Update reads the Rules and the provider
	// again.
	atCommit := []string{"sign_in_finish", "step_up_finish", "link_own", "link_pending", "create_pending", "apply_sso", "migrate_sso"}
	// mints are the steps that make a session, which read the rules once more
	// for the policy in force then.
	mints := []string{"password_sign_in", "sign_in_finish", "step_up_finish", "link_own", "link_pending", "create_pending"}
	for _, step := range []struct {
		run  func() error
		name string
	}{
		{name: "password_sign_in", run: func() error { _, err := p.step1(ctx, localClient, "alice@home", goodPassword); return err }},
		{name: "me", run: func() error { _, err := p.svc.Me(ctx, localClient, pr); return err }},
		{name: "state", run: func() error { _, err := p.svc.State(ctx, localClient); return err }},
		{name: "link_begin", run: func() error {
			return begun(func(rec *httptest.ResponseRecorder) (string, error) {
				return p.svc.OIDCStartLink(startClient, pr, rec, startRequest(t), "/settings")
			})
		}},
		{name: "link_finish", run: func() error { _, err := finished(account.OutcomeLink); return err }},
		{name: "link_own", run: func() error {
			issued, _, err := p.svc.LinkPendingOIDC(ctx, localClient, pr, httptest.NewRecorder(), pendingRequest(ctx, ownLink), account.AttemptOf(p.svc, ownLink))
			if err != nil {
				return err
			}
			return signedIn(issued.Token)
		}},
		{name: "sign_in_begin", run: func() error {
			return begun(func(rec *httptest.ResponseRecorder) (string, error) {
				return p.svc.OIDCStart(startClient, rec, startRequest(t), "/home")
			})
		}},
		{name: "sign_in_finish", run: func() error { _, err := finished(account.OutcomeSignedIn); return err }},
		{name: "step_up_begin", run: func() error {
			return begun(func(rec *httptest.ResponseRecorder) (string, error) {
				return p.svc.OIDCStartStepUp(startClient, pr, rec, startRequest(t), "/settings")
			})
		}},
		{name: "step_up_finish", run: func() error {
			out, err := finished(account.OutcomeSteppedUp)
			if err != nil {
				return err
			}
			return signedIn(out.Issued.Token)
		}},
		{name: "invite_begin", run: func() error {
			_, _, err := inviteBegin(t, p.svc, startClient, storeInvite(t, p.mem, userRights, nil))
			return err
		}},
		{name: "unlink", run: func() error { return p.svc.UnlinkOIDC(ctx, pr) }},
		{name: "pending_read", run: func() error {
			_, err := p.svc.PendingOIDC(localClient, pendingRequest(ctx, readCookie))
			return err
		}},
		{name: "link_pending", run: func() error {
			issued, _, err := p.svc.LinkPendingOIDC(ctx, localClient, linker, httptest.NewRecorder(), pendingRequest(ctx, linkPending), account.AttemptOf(p.svc, linkPending))
			if err != nil {
				return err
			}
			return signedIn(issued.Token)
		}},
		{name: "create_pending", run: func() error {
			_, err := p.svc.CreatePendingOIDC(ctx, localClient, httptest.NewRecorder(), pendingRequest(ctx, createPendingCookie), account.AttemptOf(p.svc, createPendingCookie), "newcomer@home")
			return err
		}},
		{name: "sso_readiness", run: func() error { _, err := p.svc.SSOReadiness(ctx, socket, account.SSOForLinked); return err }},
		{name: "apply_sso", run: func() error { return p.svc.ApplySSO(ctx, socket, account.SSOAlongside) }},
		{name: "migrate_sso", run: func() error { return p.svc.MigrateSSO(ctx, account.SSOAlongside) }},
	} {
		calls.Store(0)
		if err := step.run(); err != nil {
			t.Fatalf("%s = %v", step.name, err)
		}
		want := int64(1)
		if slices.Contains(atCommit, step.name) {
			want++
		}
		if slices.Contains(mints, step.name) {
			want++
		}
		if got := calls.Load(); got != want {
			t.Errorf("%s resolved Rules.OIDC %d times, want %d", step.name, got, want)
		}
	}
}

// TestOIDCBinding_OIDCCore3_1_2_1: a flow is bound by the values its
// authentication request named, not by the provider's pointer. A callback
// finishes on the provider Rules.OIDC resolves to then: one rebuilt with the
// same issuer, client ID, redirect URI and flow sealer, under a rotated client
// secret, finishes it; one with another issuer (RFC 9207 §2.4), client ID or
// redirect URI (RFC 6749 §4.1.3) answers access.ErrOIDCFlowInvalid.
func TestOIDCBinding_OIDCCore3_1_2_1(t *testing.T) {
	t.Parallel()
	const otherIssuer = "https://idp.other.example.com"
	idp := accesstest.NewIdP(t, accesstest.IdPOptions{URL: oidcIssuer})
	other := accesstest.NewIdP(t, accesstest.IdPOptions{URL: otherIssuer})
	sealer := access.NewEphemeralSealer()
	build := func(t *testing.T, at *accesstest.IdP, edit func(*oidc.Config)) *oidc.Provider {
		t.Helper()
		cfg := oidc.Config{
			IssuerURL: at.Issuer(), ClientID: at.ClientID(), ClientSecret: access.NewSecret(at.ClientSecret()),
			RedirectURL: oidcCallback, HTTPClient: at.Client(), FlowSealer: sealer, Name: "Authelia",
		}
		if edit != nil {
			edit(&cfg)
		}
		p, err := oidc.NewProvider(t.Context(), cfg)
		if err != nil {
			t.Fatalf("oidc.NewProvider: %v", err)
		}
		return p
	}
	rotatedOut := func(c *oidc.Config) { c.ClientSecret = access.NewSecret("a-secret-the-idp-no-longer-accepts") }
	for _, tc := range []struct {
		at   *accesstest.IdP
		edit func(*oidc.Config)
		name string
		ok   bool
	}{
		{name: "rebuilt_with_a_rotated_secret", at: idp, ok: true},
		{name: "another_issuer", at: other},
		{name: "another_client_id", at: idp, edit: func(c *oidc.Config) { c.ClientID = "another-client" }},
		{name: "another_redirect_uri", at: idp, edit: func(c *oidc.Config) { c.RedirectURL = "https://" + rpID + "/elsewhere/callback" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var current atomic.Pointer[oidc.Provider]
			current.Store(build(t, idp, rotatedOut))
			p := newPW(t, pwOptions{edit: func(c *account.Config) { setOIDC(c, current.Load) }})
			alice := passwordUser(t, p.mem, p.hasher, "alice@home", goodPassword)
			linkIdentity(t, p.mem, alice, access.OIDCIdentity{Issuer: oidcIssuer, Subject: accesstest.DefaultIdPSubject})
			rec := httptest.NewRecorder()
			authURL, err := p.svc.OIDCStart(startClient, rec, startRequest(t), "/home")
			if err != nil {
				t.Fatalf("OIDCStart: %v", err)
			}
			cb := (&oidcRig{idp: idp}).follow(t, rec, authURL)
			current.Store(build(t, tc.at, tc.edit))
			out, err := complete(t, p.svc, startClient, cb)
			switch {
			case tc.ok && (err != nil || out.Kind != account.OutcomeSignedIn):
				t.Errorf("OIDCFinish under %s = %+v, %v; want alice signed in", tc.name, out, err)
			case !tc.ok && !errors.Is(err, access.ErrOIDCFlowInvalid):
				t.Errorf("OIDCFinish under %s = %+v, %v; want access.ErrOIDCFlowInvalid", tc.name, out, err)
			}
		})
	}
}

// TestProvisionName_OIDCCore5_1: a provisioned account is named by the
// preferred_username claim when present, else by the email claim only when
// email_verified is true (OpenID Connect Core 1.0 §5.1), through the
// username rule (RFC 8265 §3.3). A claim the rule refuses gives no name,
// never a fallback to the email, so the sign-in answers not linked with
// provisioning offered and no suggestion.
func TestProvisionName_OIDCCore5_1(t *testing.T) {
	t.Parallel()
	absent := func(claims ...string) map[string]any {
		m := map[string]any{}
		for _, c := range claims {
			m[c] = nil
		}
		return m
	}
	for _, tc := range []struct {
		opts accesstest.IdPOptions
		name string
		want string // empty: no name
	}{
		{name: "email_before_preferred_username", opts: accesstest.IdPOptions{PreferredUsername: new("Alice"), Claims: map[string]any{"email": "Alice@Example.com"}}, want: "alice@example.com"},
		{name: "preferred_username_beside_an_unverified_email", opts: accesstest.IdPOptions{PreferredUsername: new("Alice"), EmailVerified: false}, want: "alice"},
		{name: "verified_email", opts: accesstest.IdPOptions{Claims: map[string]any{"preferred_username": nil, "email": "Bob@Example.com"}}, want: "bob@example.com"},
		{name: "preferred_username_without_email", opts: accesstest.IdPOptions{PreferredUsername: new("carol@home"), Claims: absent("email")}, want: "carol@home"},
		{name: "empty_preferred_username_falls_to_the_email", opts: accesstest.IdPOptions{PreferredUsername: new(""), Claims: map[string]any{"email": "dana@example.com"}}, want: "dana@example.com"},
		{name: "neither", opts: accesstest.IdPOptions{Claims: absent("preferred_username", "email")}},
		{name: "unverified_email", opts: accesstest.IdPOptions{EmailVerified: false, Claims: map[string]any{"preferred_username": nil, "email": "erin@example.com"}}},
		{name: "refused_preferred_username", opts: accesstest.IdPOptions{PreferredUsername: new("a b"), EmailVerified: false}},
		{name: "refused_email", opts: accesstest.IdPOptions{PreferredUsername: new("frank"), Claims: map[string]any{"email": "a b@example.com"}}},
		{name: "email_that_is_no_address", opts: accesstest.IdPOptions{PreferredUsername: new("frank"), Claims: map[string]any{"email": "frank"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newOIDCFixture(t, newOIDCRig(t, tc.opts), pwOptions{rules: provisioningOn()})
			mustOwner(t, f.mem, "root@home")
			out, cookie, err := finishPending(t, f.svc, localClient, f.signInFlow(t))
			if err != nil {
				t.Fatalf("OIDCFinish = %v", err)
			}
			if tc.want != "" {
				if out.Kind != account.OutcomeSignedIn || out.SignedIn.User.Username != tc.want {
					t.Errorf("OIDCFinish = %+v, want an account named %q signed in", out, tc.want)
				}
				return
			}
			if out.Kind != account.OutcomeNotLinked || cookie == nil {
				t.Fatalf("OIDCFinish = %+v, pending cookie %v; want not linked", out, cookie)
			}
			if v := pendingView(t, f.svc, localClient, cookie); !v.CanCreate || v.SuggestedUsername != "" {
				t.Errorf("pending link %+v, want provisioning offered, no suggested name", v)
			}
			if n, err := f.mem.UserCount(t.Context()); err != nil || n != 1 {
				t.Errorf("users after a sign-in with no name = %d, %v; want the owner alone", n, err)
			}
		})
	}
}

// TestOIDCRefusedWhileClaimUnset: the standard's rules 12.1 and 12.5 under
// rule 1.4: while a second factor is required and no multi-factor claim is
// set, wired single sign-on fails closed. Every single sign-on operation,
// a callback begun before the claim was cleared included, answers
// ErrOIDCMultiFactorUnset, which matches ErrOIDCUnavailable and names the
// setting; no view offers single sign-on, SSOReadiness reports the
// condition, and an owner still signs in locally.
func TestOIDCRefusedWhileClaimUnset(t *testing.T) {
	t.Parallel()
	rig := newOIDCRig(t, accesstest.IdPOptions{})
	held := account.Rules{RequireSecondFactor: true, Provisioning: account.Provisioning{Enabled: true, Rights: userRights}}
	claim := account.OIDCAdmission{Claim: "amr", AllowedValues: []string{"mfa"}}
	set := held
	set.OIDCMultiFactor = claim
	f := newSF(t, set, pwOptions{edit: rig.withOIDC})
	sealTOTP(t, f.mem, f.sealer, passwordOwner(t, f.pwFixture, "root@home"))
	alice := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
	linkIdentity(t, f.mem, alice, rig.identity())
	pr := f.sessionPrincipal(t, alice, time.Now())
	begun := rig.signInFlow(t, f.svc)
	f.set(held)
	unset := func(t *testing.T, op string, err error) {
		t.Helper()
		if !errors.Is(err, account.ErrOIDCMultiFactorUnset) || !errors.Is(err, account.ErrOIDCUnavailable) || !strings.Contains(err.Error(), "Rules.OIDCMultiFactor") {
			t.Errorf("%s = %v, want ErrOIDCMultiFactorUnset naming Rules.OIDCMultiFactor", op, err)
		}
	}
	for name, call := range anonymousCalls() {
		_, err := call(t, f.fixture, localClient)
		unset(t, name, err)
	}
	for name, call := range sessionCalls() {
		_, err := call(t, f.fixture, localClient, pr)
		unset(t, name, err)
	}
	ctx := t.Context()
	_, err := complete(t, f.svc, localClient, begun)
	unset(t, "OIDCFinish of a flow begun with the claim set", err)
	pending := anonymousPending(t, f.fixture)
	_, _, err = f.svc.LinkPendingOIDC(ctx, localClient, pr, httptest.NewRecorder(), pendingRequest(ctx, pending), account.AttemptOf(f.svc, pending))
	unset(t, "LinkPendingOIDC", err)
	rd, err := f.svc.SSOReadiness(ctx, socket, account.SSOForLinked)
	if err != nil {
		t.Fatalf("SSOReadiness = %v", err)
	}
	unset(t, "SSOReadiness's Refusal", rd.Refusal)
	unset(t, "ApplySSO", f.svc.ApplySSO(ctx, socket, account.SSOForLinked))
	if mode, stored, err := f.svc.SSO(ctx); err != nil || stored {
		t.Errorf("SSO = %v, %t, %v; want the mode never set", mode, stored, err)
	}
	me, err := f.svc.Me(ctx, localClient, pr)
	if err != nil {
		t.Fatalf("Me = %v", err)
	}
	if me.Methods.OIDCAvailable || me.CanLinkOIDC {
		t.Errorf("Me offers single sign-on (OIDCAvailable %t, CanLinkOIDC %t), want neither", me.Methods.OIDCAvailable, me.CanLinkOIDC)
	}
	st, err := f.svc.State(ctx, localClient)
	if err != nil {
		t.Fatalf("State = %v", err)
	}
	if st.OIDCProvider != "" {
		t.Errorf("State names the provider %q, want none", st.OIDCProvider)
	}
	if out, err := f.step1(ctx, localClient, "root@home", goodPassword); err != nil || out.Pending == nil {
		t.Errorf("the owner's password sign-in = %+v, %v; want its TOTP step", out, err)
	}
	f.set(set)
	if _, err := f.svc.OIDCStart(localClient, httptest.NewRecorder(), startRequest(t), "/home"); err != nil {
		t.Errorf("OIDCStart once the claim is set = %v, want nil", err)
	}
}
