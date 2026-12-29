package account_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
)

// mfaRules requires a second factor, with claim holding one of values as
// the provider's evidence of a multi-factor sign-in.
func mfaRules(claim string, values ...string) func() account.Rules {
	return rulesWith(func(r *account.Rules) {
		r.RequireSecondFactor, r.HTTPSOrigin = true, testHTTPSOrigin
		r.OIDCMultiFactor = account.OIDCAdmission{Claim: claim, AllowedValues: values}
	})
}

// claimIdP is an IdP whose tokens carry claim written as raw JSON, none
// when raw is empty.
func claimIdP(claim, raw string) accesstest.IdPOptions {
	if raw == "" {
		return accesstest.IdPOptions{}
	}
	return accesstest.IdPOptions{Claims: map[string]any{claim: json.RawMessage(raw)}}
}

// rigWith is a rig for o whose IdP signs in subject.
func rigWith(t testing.TB, subject string, o accesstest.IdPOptions) *oidcRig {
	t.Helper()
	o.Subject = &subject
	return newOIDCRig(t, o)
}

// refusedAssurance fails t unless err is the refusal of a token without
// multi-factor evidence.
func refusedAssurance(t *testing.T, what string, err error) {
	t.Helper()
	if !errors.Is(err, account.ErrOIDCAssurance) || !errors.Is(err, account.ErrSecondFactorRequired) {
		t.Errorf("%s = %v, want ErrOIDCAssurance, matching ErrSecondFactorRequired", what, err)
	}
}

// pendingWith is the fresh pending cookie s sets for id carrying claims,
// from a browser holding presented's session (zero: none), offering a
// creation.
func pendingWith(t testing.TB, s *account.Service, id access.OIDCIdentity, claims map[string][]string, presented access.Principal) *http.Cookie {
	t.Helper()
	return account.PendingCookie(t, s, account.PendingState{Identity: id, Fresh: true, Offer: true, Claims: claims, Session: presented.SessionTokenHash()})
}

// TestOIDCMultiFactorEvidence: OpenID Connect Core 1.0 section 2 makes amr
// a JSON array of strings and acr a string, and RFC 8176 section 2 registers
// "mfa"; under the standard's rule 1.4 a single sign-on counts as
// multi-factor only on that evidence, read by the provider's own values,
// and every sign-in, step-up, link, invite and pending link without it is
// refused while a second factor is required (NIST SP 800-63B-4 AAL2).
func TestOIDCMultiFactorEvidence(t *testing.T) {
	t.Parallel()
	required := mfaRules("amr", "mfa", "hwk")
	// signIn is alice's sign-in under rules through an IdP of o.
	signIn := func(t *testing.T, rules func() account.Rules, o accesstest.IdPOptions) (*oidcFixture, *access.User, account.OIDCOutcome, error) {
		t.Helper()
		f := newOIDCFixture(t, newOIDCRig(t, o), pwOptions{rules: rules})
		alice := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
		linkIdentity(t, f.mem, alice, f.rig.identity())
		out, err := f.complete(t, localClient, f.signInFlow(t))
		return f, alice, out, err
	}
	for name, raw := range map[string]string{
		"password_only": `["pwd"]`, "absent": "", "string": `"mfa"`, "other_values": `["pwd","otp"]`, "empty_array": `[]`, "null": `null`,
	} {
		t.Run("sign_in_refused_"+name, func(t *testing.T) {
			t.Parallel()
			f, alice, out, err := signIn(t, required, claimIdP("amr", raw))
			refusedAssurance(t, "a sign-in with amr "+raw, err)
			if out.SignedIn.User != nil {
				t.Errorf("signed in %+v, want no one", out.SignedIn.User)
			}
			if n := len(sessionsOf(t, f.mem, alice.ID)); n != 0 {
				t.Errorf("alice holds %d sessions, want 0", n)
			}
		})
	}
	for name, raw := range map[string]string{"mfa": `["pwd","mfa"]`, "hardware_key": `["hwk"]`} {
		t.Run("sign_in_"+name, func(t *testing.T) {
			t.Parallel()
			o := claimIdP("amr", raw)
			o.AuthTimeOffset = -2 * time.Minute
			lo := time.Now()
			_, alice, out, err := signIn(t, required, o)
			if err != nil || out.Kind != account.OutcomeSignedIn || out.SignedIn.User.ID != alice.ID {
				t.Fatalf("a sign-in with amr %s = %+v, %v; want alice signed in", raw, out, err)
			}
			authTimeIn(t, "the session's", out.SignedIn.Session.AuthTime, lo, time.Now(), -2*time.Minute)
		})
	}
	for name, tc := range map[string]struct {
		raw  string
		want error
	}{
		"acr":         {raw: `"gold"`},
		"acr_array":   {raw: `["gold"]`, want: account.ErrOIDCAssurance},
		"acr_other":   {raw: `"silver"`, want: account.ErrOIDCAssurance},
		"acr_absent":  {want: account.ErrOIDCAssurance},
		"acr_as_case": {raw: `"Gold"`, want: account.ErrOIDCAssurance},
	} {
		t.Run("sign_in_"+name, func(t *testing.T) {
			t.Parallel()
			_, _, out, err := signIn(t, mfaRules("acr", "gold"), claimIdP("acr", tc.raw))
			if tc.want == nil && (err != nil || out.Kind != account.OutcomeSignedIn) {
				t.Errorf("a sign-in with acr %s = %+v, %v; want signed in", tc.raw, out, err)
			}
			if tc.want != nil {
				refusedAssurance(t, "a sign-in with acr "+tc.raw, err)
			}
		})
	}
	t.Run("rule_off", func(t *testing.T) {
		t.Parallel()
		off := rulesWith(func(r *account.Rules) {
			r.OIDCMultiFactor = account.OIDCAdmission{Claim: "amr", AllowedValues: []string{"mfa"}}
		})
		if _, _, out, err := signIn(t, off, claimIdP("amr", `["pwd"]`)); err != nil || out.Kind != account.OutcomeSignedIn {
			t.Errorf("a password-only sign-in with no second factor required = %+v, %v; want signed in", out, err)
		}
	})
	// The step-up is refused without the evidence, its session kept as it
	// was; with it, the step-up is a full sign-in.
	for name, raw := range map[string]string{"step_up_refused": `["pwd"]`, "step_up": `["pwd","mfa"]`} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newOIDCFixture(t, newOIDCRig(t, claimIdP("amr", raw)), pwOptions{rules: required})
			alice := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
			linkIdentity(t, f.mem, alice, f.rig.identity())
			sess := liveSession(t, alice)
			sess.AuthTime = time.Now().Add(-time.Hour)
			p, _ := f.principalOf(t, &sess)
			out, err := f.complete(t, localClient, f.sessionFlow(t, startStepUp, p))
			got := storedSession(t, f.mem, alice.ID, sess.ID)
			if name == "step_up" {
				if err != nil || out.Kind != account.OutcomeSteppedUp || time.Since(got.AuthTime) > time.Minute || got.StepUpTime.IsZero() {
					t.Errorf("a step-up with amr %s = %+v, %v, session %+v; want stepped up, both times now", raw, out, err, got)
				}
				return
			}
			refusedAssurance(t, "a step-up with amr "+raw, err)
			if !got.TokenHash.Equal(sess.TokenHash) || !got.AuthTime.Equal(sess.AuthTime) || !got.StepUpTime.IsZero() {
				t.Errorf("the refused step-up left the session %+v, want it as it was", got)
			}
		})
	}
	for name, raw := range map[string]string{"link_refused": `["pwd"]`, "link": `["mfa"]`} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newOIDCFixture(t, rigWith(t, "subject-y", claimIdP("amr", raw)), pwOptions{rules: required})
			alice := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
			sess := liveSession(t, alice)
			p, _ := f.principalOf(t, &sess)
			cb := f.sessionFlow(t, startLink, p)
			if name == "link" {
				_, _, err := linkOver(t, f.svc, localClient, cb)
				linked := storedUser(t, f.mem, alice.ID).OIDC
				if err != nil || linked != f.rig.identity() {
					t.Errorf("a link with amr %s = %v, link %+v; want linked", raw, err, linked)
				}
				return
			}
			_, err := f.complete(t, localClient, cb)
			linked := storedUser(t, f.mem, alice.ID).OIDC
			refusedAssurance(t, "a link with amr "+raw, err)
			if !linked.IsZero() {
				t.Errorf("alice linked to %+v", linked)
			}
			if got := storedSession(t, f.mem, alice.ID, sess.ID); !got.TokenHash.Equal(sess.TokenHash) {
				t.Error("the refused link rotated alice's session")
			}
		})
	}
	for name, raw := range map[string]string{"invite_refused": `["pwd"]`, "invite": `["mfa"]`} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newOIDCFixture(t, newOIDCRig(t, claimIdP("amr", raw)), pwOptions{rules: required})
			mustOwner(t, f.mem, "owner@home")
			token := storeInvite(t, f.mem, userRights, nil)
			out, err := f.complete(t, localClient, f.rig.inviteFlow(t, f.svc, token))
			if name == "invite" {
				if err != nil || out.Kind != account.OutcomeSignedIn {
					t.Errorf("an invite with amr %s = %+v, %v; want signed in", raw, out, err)
				}
				return
			}
			refusedAssurance(t, "an invite with amr "+raw, err)
			if !inviteUsable(t, f.mem, token) || userCount(t, f.fixture) != 1 {
				t.Error("the refused invite was consumed or created a user")
			}
		})
	}
	// A pending link decides on the evidence its token carried, under the
	// Rules of its commit; one carrying no value of the claim cannot
	// decide them, and asks a new provider sign-in.
	pendingCases := map[string]struct {
		claims map[string][]string
		want   error
	}{
		"without_evidence": {claims: map[string][]string{"amr": nil}, want: account.ErrOIDCAssurance},
		"password_only":    {claims: map[string][]string{"amr": {"pwd"}}, want: account.ErrOIDCAssurance},
		"not_carried":      {want: account.ErrConfirmRequired},
		"with_evidence":    {claims: map[string][]string{"amr": {"pwd", "mfa"}}},
	}
	for name, tc := range pendingCases {
		t.Run("pending_create_"+name, func(t *testing.T) {
			t.Parallel()
			f := newOIDCFixture(t, newOIDCRig(t, accesstest.IdPOptions{}), pwOptions{rules: func() account.Rules {
				r := required()
				r.Provisioning.Enabled, r.Provisioning.Rights = true, userRights
				return r
			}})
			mustOwner(t, f.mem, "owner@home")
			cookie := pendingWith(t, f.svc, f.rig.identity(), tc.claims, access.Principal{})
			in, _, err := createPending(t, f.svc, localClient, cookie, "carol@home")
			if tc.want == nil {
				if err != nil || in.User == nil {
					t.Errorf("CreatePendingOIDC carrying %v = %v, want the account", tc.claims, err)
				}
				return
			}
			if !errors.Is(err, tc.want) {
				t.Errorf("CreatePendingOIDC carrying %v = %v, want %v", tc.claims, err, tc.want)
			}
			if n := userCount(t, f.fixture); n != 1 {
				t.Errorf("users = %d, want the owner alone", n)
			}
		})
		t.Run("pending_link_"+name, func(t *testing.T) {
			t.Parallel()
			f := newOIDCFixture(t, newOIDCRig(t, accesstest.IdPOptions{}), pwOptions{rules: required})
			alice := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
			sess := liveSession(t, alice)
			p, _ := f.principalOf(t, &sess)
			cookie := pendingWith(t, f.svc, f.rig.identity(), tc.claims, p)
			_, _, err := f.svc.LinkPendingOIDC(t.Context(), localClient, p, httptest.NewRecorder(), pendingRequest(t.Context(), cookie), account.AttemptOf(f.svc, cookie))
			linked := storedUser(t, f.mem, alice.ID).OIDC
			if tc.want == nil {
				if err != nil || linked != f.rig.identity() {
					t.Errorf("LinkPendingOIDC carrying %v = %v, link %+v; want linked", tc.claims, err, linked)
				}
				return
			}
			if !errors.Is(err, tc.want) || !linked.IsZero() {
				t.Errorf("LinkPendingOIDC carrying %v = %v, link %+v; want %v and no link", tc.claims, err, linked, tc.want)
			}
		})
		t.Run("pending_admin_link_"+name, func(t *testing.T) {
			t.Parallel()
			f, _, alice := adminLinkFixture(t, pwOptions{rules: required}, nil)
			issued := issueFor(t, f, socket, alice, account.TemporaryPasswordOptions{})
			id := access.OIDCIdentity{Issuer: oidcIssuer, Subject: "alice-sub"}
			err := f.adminLink(t, localClient, pendingWith(t, f.svc, id, tc.claims, access.Principal{}), "alice@home", issued.Password.Reveal())
			linked := storedUser(t, f.mem, alice.ID).OIDC
			if tc.want == nil {
				if err != nil || linked != id {
					t.Errorf("LinkPendingOIDCByAdmin carrying %v = %v, link %+v; want linked", tc.claims, err, linked)
				}
				return
			}
			if !errors.Is(err, tc.want) || !linked.IsZero() {
				t.Errorf("LinkPendingOIDCByAdmin carrying %v = %v, link %+v; want %v and no link", tc.claims, err, linked, tc.want)
			}
			if _, found := tempRecord(t, f.mem, alice.ID); !found {
				t.Error("the refused link spent the temporary password")
			}
		})
	}
	// The callback carries the evidence it verified; claims too large for
	// the cookie keep the listed values, and a rule whose values moved
	// cannot decide on them.
	offered := func(r account.Rules) account.Rules {
		r.RequireSecondFactor = true
		r.OIDCMultiFactor = account.OIDCAdmission{Claim: "amr", AllowedValues: []string{"mfa"}}
		return r
	}
	t.Run("pending_from_callback", func(t *testing.T) {
		t.Parallel()
		f, _, cookie := offerUnder(t, claimIdP("amr", `["pwd","mfa"]`), offered(account.Rules{Provisioning: account.Provisioning{Enabled: true, Rights: userRights}}))
		if in, _, err := createPending(t, f.svc, localClient, cookie, "picked@home"); err != nil || in.User == nil {
			t.Errorf("CreatePendingOIDC of a callback with the evidence = %v, want the account", err)
		}
	})
	oversized := accesstest.IdPOptions{Groups: manyGroups("staff", "ops"), Claims: map[string]any{"amr": []string{"pwd", "hwk", "mfa"}}}
	t.Run("pending_oversized", func(t *testing.T) {
		t.Parallel()
		f, _, cookie := offerUnder(t, oversized, offered(staffOps()))
		if in, _, err := createPending(t, f.svc, localClient, cookie, "picked@home"); err != nil || in.User == nil {
			t.Errorf("CreatePendingOIDC of a narrowed link with the evidence = %v, want the account", err)
		}
	})
	t.Run("pending_oversized_values_moved", func(t *testing.T) {
		t.Parallel()
		f, live, cookie := offerUnder(t, oversized, offered(staffOps()))
		live.edit(func(r *account.Rules) { r.OIDCMultiFactor.AllowedValues = []string{"hwk"} })
		if _, _, err := createPending(t, f.svc, localClient, cookie, "picked@home"); !errors.Is(err, account.ErrConfirmRequired) {
			t.Errorf("CreatePendingOIDC of a link narrowed for other values = %v, want ErrConfirmRequired", err)
		}
		requireNoAccount(t, f)
	})
	// The rule turned on while a pending write waits on its store decides
	// that write, in its own Update.
	lateRule := func() *liveRules {
		return newLiveRules(account.Rules{
			HTTPSOrigin: testHTTPSOrigin, Provisioning: account.Provisioning{Enabled: true, Rights: userRights},
			OIDCMultiFactor: account.OIDCAdmission{Claim: "amr", AllowedValues: []string{"mfa"}},
		})
	}
	ruleOn := func(live *liveRules) func() {
		return func() { live.edit(func(r *account.Rules) { r.RequireSecondFactor = true }) }
	}
	withoutEvidence := map[string][]string{"amr": {"pwd"}}
	t.Run("pending_create_rule_on_while_waiting", func(t *testing.T) {
		t.Parallel()
		fs, live := newFaultStore(), lateRule()
		f := newOIDCFixture(t, newOIDCRig(t, accesstest.IdPOptions{}), pwOptions{store: fs, rules: live.get})
		mustOwner(t, f.mem, "owner@home")
		cookie := pendingWith(t, f.svc, f.rig.identity(), withoutEvidence, access.Principal{})
		err := heldWrite(t, fs, func(ctx context.Context) error {
			_, err := f.svc.CreatePendingOIDC(ctx, localClient, httptest.NewRecorder(), pendingRequest(ctx, cookie), account.AttemptOf(f.svc, cookie), "carol@home")
			return err
		}, ruleOn(live))
		refusedAssurance(t, "CreatePendingOIDC with the rule turned on while it waited", err)
		requireNoAccount(t, f)
	})
	t.Run("pending_admin_link_rule_on_while_waiting", func(t *testing.T) {
		t.Parallel()
		fs, live := newFaultStore(), lateRule()
		f, _, alice := adminLinkFixture(t, pwOptions{store: fs, rules: live.get}, nil)
		issued := issueFor(t, f, socket, alice, account.TemporaryPasswordOptions{})
		cookie := pendingWith(t, f.svc, access.OIDCIdentity{Issuer: oidcIssuer, Subject: "alice-sub"}, withoutEvidence, access.Principal{})
		err := heldWrite(t, fs, func(ctx context.Context) error {
			_, err := f.svc.LinkPendingOIDCByAdmin(ctx, localClient, httptest.NewRecorder(), pendingRequest(ctx, cookie), account.AttemptOf(f.svc, cookie), "alice@home", issued.Password)
			return err
		}, ruleOn(live))
		refusedAssurance(t, "LinkPendingOIDCByAdmin with the rule turned on while it waited", err)
		requireUnlinked(t, f, alice)
	})
}
