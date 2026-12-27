package account_test

import (
	"errors"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
)

// TestOIDCIdentityBaseline pins the identity and admission baseline.
// OpenID Connect Core 1.0 §5.7: only iss and sub together identify an end
// user, so a subject is unique only within its issuer and neither email nor
// preferred_username selects an account. OpenID Connect Core 1.0 §5.1: an
// email whose email_verified is not true is not known to be the user's.
// OpenID Connect Core 1.0 §3.1.3.7: the relying party decides on the
// verified ID token.
func TestOIDCIdentityBaseline(t *testing.T) {
	t.Parallel()
	t.Run("same_subject_at_another_issuer", func(t *testing.T) {
		t.Parallel()
		f := newOIDCFixture(t, newOIDCRig(t, accesstest.IdPOptions{}), pwOptions{})
		mustOwner(t, f.mem, "root@home")
		alice := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
		other := access.OIDCIdentity{Issuer: "https://other.example", Subject: accesstest.DefaultIdPSubject}
		linkIdentity(t, f.mem, alice, other)
		out, err := f.complete(t, localClient, f.signInFlow(t))
		if err != nil || out.Kind != account.OutcomeNotLinked {
			t.Fatalf("a sign-in by alice's subject at another issuer = %+v, %v; want NotLinked", out, err)
		}
		if n := len(sessionsOf(t, f.mem, alice.ID)); n != 0 {
			t.Errorf("alice holds %d sessions, want none", n)
		}
		if got := storedUser(t, f.mem, alice.ID).OIDC; got != other {
			t.Errorf("alice's link = %+v, want %+v unchanged", got, other)
		}
	})
	// A step-up proves the session's own identity, never one that shares
	// its account's email and name.
	t.Run("step_up_by_email_and_name", func(t *testing.T) {
		t.Parallel()
		subject, name := "subject-t", "alice@home"
		f := newOIDCFixture(t, newOIDCRig(t, accesstest.IdPOptions{Subject: &subject, PreferredUsername: &name, EmailVerified: true}), pwOptions{})
		alice := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
		alice.Username = accesstest.DefaultIdPEmail
		if err := f.mem.UpdateUser(t.Context(), alice); err != nil {
			t.Fatalf("UpdateUser: %v", err)
		}
		linkIdentity(t, f.mem, alice, access.OIDCIdentity{Issuer: oidcIssuer, Subject: accesstest.DefaultIdPSubject})
		sess := liveSession(t, alice)
		sess.AuthTime = time.Now().Add(-time.Hour)
		p, _ := f.principalOf(t, &sess)
		sess = storedSession(t, f.mem, alice.ID, sess.ID)
		if _, err := f.complete(t, localClient, f.sessionFlow(t, startStepUp, p)); !errors.Is(err, account.ErrInvalidCredentials) {
			t.Fatalf("a step-up proving another subject with alice's email and name = %v, want ErrInvalidCredentials", err)
		}
		if got := storedSession(t, f.mem, alice.ID, sess.ID); !got.TokenHash.Equal(sess.TokenHash) || !got.AuthTime.Equal(sess.AuthTime) {
			t.Errorf("alice's session after the refusal = %+v, want it unchanged", got)
		}
	})
	// Provisioning names an account after a verified email only; an
	// unverified one gives no name, no hint and no account.
	for _, verified := range []bool{false, true} {
		t.Run("provisioning_email_verified_"+map[bool]string{false: "false", true: "true"}[verified], func(t *testing.T) {
			t.Parallel()
			none := ""
			rig := newOIDCRig(t, accesstest.IdPOptions{PreferredUsername: &none, EmailVerified: verified})
			f := newOIDCFixture(t, rig, pwOptions{rules: rulesWith(func(r *account.Rules) { r.Provisioning.Enabled, r.Provisioning.Rights = true, userRights })})
			mustOwner(t, f.mem, "root@home")
			out, cookie, err := finishPending(t, f.svc, localClient, f.signInFlow(t))
			if err != nil {
				t.Fatalf("OIDCFinish = %v", err)
			}
			u, found, err := f.mem.UserByOIDC(t.Context(), rig.identity())
			if err != nil {
				t.Fatalf("UserByOIDC: %v", err)
			}
			if verified {
				if out.Kind != account.OutcomeSignedIn || !found || u.Username != accesstest.DefaultIdPEmail {
					t.Errorf("a verified email = %+v, account %+v; want an account named %s signed in", out, u, accesstest.DefaultIdPEmail)
				}
				return
			}
			if out.Kind != account.OutcomeNotLinked || found || cookie == nil {
				t.Fatalf("an unverified email = %+v, account found %t; want NotLinked and no account", out, found)
			}
			if v := pendingView(t, f.svc, localClient, cookie); v.UsernameHint != "" || v.SuggestedUsername != "" || !v.CanCreate {
				t.Errorf("pending link = %+v, want a create offer with no email and no suggested name", v)
			}
			if n := userCount(t, f.fixture); n != 1 {
				t.Errorf("users = %d, want the owner alone", n)
			}
		})
	}
	// Admission reads the verified token's claim by its exact name, never
	// the local account and never a claim nested or named otherwise.
	admitted := rulesWith(staffAdmission)
	for name, tc := range map[string]struct {
		claims map[string]any
		local  func(u *access.User)
	}{
		"local_fields_hold_the_value": {local: func(u *access.User) { u.DisplayName = "staff" }},
		"claim_name_case_differs":     {claims: map[string]any{"Groups": []string{"staff"}}},
		"claim_nested":                {claims: map[string]any{"realm_access": map[string]any{"groups": []string{"staff"}}}},
	} {
		t.Run("admission_"+name, func(t *testing.T) {
			t.Parallel()
			f := newOIDCFixture(t, newOIDCRig(t, accesstest.IdPOptions{Claims: tc.claims}), pwOptions{rules: admitted})
			alice := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
			if tc.local != nil {
				tc.local(alice)
				if err := f.mem.UpdateUser(t.Context(), alice); err != nil {
					t.Fatalf("UpdateUser: %v", err)
				}
			}
			linkIdentity(t, f.mem, alice, f.rig.identity())
			if _, err := f.complete(t, localClient, f.signInFlow(t)); !errors.Is(err, account.ErrNotAdmitted) {
				t.Errorf("OIDCFinish = %v, want ErrNotAdmitted", err)
			}
			if n := len(sessionsOf(t, f.mem, alice.ID)); n != 0 {
				t.Errorf("alice holds %d sessions, want none", n)
			}
		})
	}
}
