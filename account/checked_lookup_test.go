package account_test

import (
	"errors"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
)

// TestCheckedLookupsEverywhere: account store contract rules 3 and 4, a
// name, an identity, a WebAuthn handle and a session's token hash are
// unique keys compared exactly, so a record a loose store answers for
// another key holds nothing: a name or an identity it answers is still
// free, a passkey of a handle it answers is unknown, and a session it
// answers for a token that session no longer holds is gone.
func TestCheckedLookupsEverywhere(t *testing.T) {
	t.Parallel()
	provisioning := rulesWith(func(r *account.Rules) { r.Provisioning.Enabled, r.Provisioning.Rights = true, userRights })
	bobIdentity := access.OIDCIdentity{Issuer: oidcIssuer, Subject: "bob-sub"}
	// withBob stores bob, linked to bobIdentity.
	withBob := func(t *testing.T, f *oidcFixture) *access.User {
		t.Helper()
		bob := passwordUser(t, f.mem, f.hasher, "bob@home", bobPassword)
		linkIdentity(t, f.mem, bob, bobIdentity)
		return bob
	}
	t.Run("pending_create_name_answered_with_another_user", func(t *testing.T) {
		t.Parallel()
		ls := newLooseStore()
		f := newOIDCFixture(t, newOIDCRig(t, accesstest.IdPOptions{}), pwOptions{edit: withLoose(ls), rules: provisioning})
		mustOwner(t, f.mem, "root@home")
		passwordUser(t, f.mem, f.hasher, accesstest.DefaultIdPEmail, goodPassword)
		cookie := notLinked(t, f.svc, localClient, f.signInFlow(t))
		withBob(t, f)
		ls.answerName("picked@home", "bob@home")
		in, _, err := createPending(t, f.svc, localClient, cookie, "Picked@Home")
		if err != nil {
			t.Fatalf("CreatePendingOIDC of a free name the store answers with bob = %v, want the account created", err)
		}
		if u := storedUser(t, f.mem, in.User.ID); u.Username != "picked@home" || u.OIDC != f.rig.identity() {
			t.Errorf("created %+v, want picked linked to %+v", u, f.rig.identity())
		}
	})
	t.Run("provisioned_name_answered_with_another_user", func(t *testing.T) {
		t.Parallel()
		ls := newLooseStore()
		f := newOIDCFixture(t, newOIDCRig(t, accesstest.IdPOptions{}), pwOptions{edit: withLoose(ls), rules: provisioning})
		mustOwner(t, f.mem, "root@home")
		withBob(t, f)
		ls.answerName(accesstest.DefaultIdPEmail, "bob@home")
		out, err := f.complete(t, localClient, f.signInFlow(t))
		if err != nil || out.Kind != account.OutcomeSignedIn || out.SignedIn.User.Username != accesstest.DefaultIdPEmail {
			t.Errorf("a provisioning sign-in whose free name the store answers with bob = %+v, %v; want %s provisioned and signed in", out, err, accesstest.DefaultIdPEmail)
		}
	})
	t.Run("invite_name_answered_with_another_user", func(t *testing.T) {
		t.Parallel()
		ls := newLooseStore()
		f := newOIDCFixture(t, newOIDCRig(t, accesstest.IdPOptions{}), pwOptions{edit: withLoose(ls)})
		mustOwner(t, f.mem, "root@home")
		withBob(t, f)
		ls.answerName(invitedName, "bob@home")
		out, err := f.complete(t, localClient, f.rig.inviteFlow(t, f.svc, storeInvite(t, f.mem, userRights, nil)))
		if err != nil || out.Kind != account.OutcomeSignedIn || out.SignedIn.User.Username != invitedName {
			t.Errorf("an invite whose free name the store answers with bob = %+v, %v; want %s created and signed in", out, err, invitedName)
		}
	})
	t.Run("invite_identity_answered_with_another_users_link", func(t *testing.T) {
		t.Parallel()
		ls := newLooseStore()
		f := newOIDCFixture(t, newOIDCRig(t, accesstest.IdPOptions{}), pwOptions{edit: withLoose(ls)})
		mustOwner(t, f.mem, "root@home")
		withBob(t, f)
		ls.answerLink(f.rig.identity(), bobIdentity)
		out, err := f.complete(t, localClient, f.rig.inviteFlow(t, f.svc, storeInvite(t, f.mem, userRights, nil)))
		if err != nil || out.Kind != account.OutcomeSignedIn || out.SignedIn.User.OIDC != f.rig.identity() {
			t.Errorf("an invite of a free identity the store answers with bob's = %+v, %v; want the account created linked to it", out, err)
		}
	})
	t.Run("link_identity_answered_with_another_users_link", func(t *testing.T) {
		t.Parallel()
		ls := newLooseStore()
		f := newOIDCFixture(t, newOIDCRig(t, accesstest.IdPOptions{}), pwOptions{edit: withLoose(ls)})
		alice := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
		withBob(t, f)
		ls.answerLink(f.rig.identity(), bobIdentity)
		sess := liveSession(t, alice)
		p, _ := f.principalOf(t, &sess)
		out, err := f.complete(t, localClient, f.sessionFlow(t, startLink, p))
		if err != nil || out.Kind != account.OutcomeLinked {
			t.Errorf("a link of a free identity the store answers with bob's = %+v, %v; want it linked", out, err)
		}
		if got := storedUser(t, f.mem, alice.ID).OIDC; got != f.rig.identity() {
			t.Errorf("alice's link = %+v, want %+v", got, f.rig.identity())
		}
	})
	t.Run("admin_link_identity_answered_with_another_users_link", func(t *testing.T) {
		t.Parallel()
		ls := newLooseStore()
		f, _, alice := adminLinkFixture(t, pwOptions{edit: withLoose(ls)}, nil)
		issued := issueFor(t, f, socket, alice, account.TemporaryPasswordOptions{})
		withBob(t, f)
		id := access.OIDCIdentity{Issuer: oidcIssuer, Subject: "pending-sub"}
		ls.answerLink(id, bobIdentity)
		if err := f.adminLink(t, localClient, pendingOf(t, f.svc, id), "alice@home", issued.Password.Reveal()); err != nil {
			t.Fatalf("an admin link of a free identity the store answers with bob's = %v, want it linked", err)
		}
		if got := storedUser(t, f.mem, alice.ID).OIDC; got != id {
			t.Errorf("alice's link = %+v, want %+v", got, id)
		}
	})
	t.Run("passkey_login_handle_answered_with_another_user", func(t *testing.T) {
		t.Parallel()
		ls := newLooseStore()
		p := newPK(t, pwOptions{edit: withLoose(ls)})
		alice := passwordUser(t, p.mem, p.hasher, "alice@home", goodPassword)
		bob := passwordUser(t, p.mem, p.hasher, "bob@home", bobPassword)
		dev := accesstest.NewPasskeyDevice(t)
		p.enrol(t, alice, dev)
		held := len(sessionsOf(t, p.mem, alice.ID))
		ls.answerHandle(alice.WebAuthnHandle, bob.WebAuthnHandle)
		// A read of bob's passkeys fails, so only discarding bob before it
		// answers an unknown credential.
		ls.refusePasskeysOf(bob.ID)
		if _, err := p.signIn(t.Context(), t, localClient, dev); !errors.Is(err, access.ErrUnknownCredential) || errors.Is(err, access.ErrAuthBackend) {
			t.Errorf("a passkey sign-in whose handle the store answers with bob = %v, want access.ErrUnknownCredential before any read of bob's passkeys", err)
		}
		if a, b := len(sessionsOf(t, p.mem, alice.ID)), len(sessionsOf(t, p.mem, bob.ID)); a != held || b != 0 {
			t.Errorf("sessions after the refused sign-in: alice %d, bob %d; want %d and 0", a, b, held)
		}
	})
	// A session rotated elsewhere after the request's was verified: the
	// store answers the presented token's hash with the session's new one.
	for _, op := range []struct {
		name string
		run  func(t *testing.T, f *sfFixture, fu *factorUser) error
		kept func(t *testing.T, f *sfFixture, fu *factorUser) bool
	}{
		{name: "remove_totp", run: func(t *testing.T, f *sfFixture, fu *factorUser) error {
			return f.svc.RemoveTOTP(t.Context(), clientAt(1), fu.pr, account.Removal{Proof: fu.proof()})
		}, kept: func(t *testing.T, f *sfFixture, fu *factorUser) bool {
			_, held := totpRecord(t, f.mem, fu.u.ID)
			return held
		}},
		{name: "remove_passkey", run: func(t *testing.T, f *sfFixture, fu *factorUser) error {
			other := addPasskey(t, f.mem, fu.u, rpID)
			return f.svc.RemovePasskey(t.Context(), clientAt(1), fu.pr, other.ID, account.Removal{Proof: fu.proof()})
		}, kept: func(t *testing.T, f *sfFixture, fu *factorUser) bool {
			return len(passkeysOf(t, f.mem, fu.u.ID)) == 2
		}},
	} {
		t.Run(op.name+"_on_a_session_answered_under_its_old_token", func(t *testing.T) {
			t.Parallel()
			ls := newLooseStore()
			f := newSF(t, account.Rules{}, pwOptions{edit: withLoose(ls)})
			fu := newFactorUser(t, f)
			presented := fu.pr.SessionTokenHash()
			next := storedSession(t, f.mem, fu.u.ID, fu.pr.SessionID)
			next.TokenHash = access.SessionHash("a-token-rotated-elsewhere")
			if err := f.mem.RotateSession(t.Context(), account.Rotation{ID: next.ID, UserID: next.UserID, ExpectHash: presented, Next: next}); err != nil {
				t.Fatalf("RotateSession: %v", err)
			}
			ls.answerInTx(presented, next.TokenHash)
			if err := op.run(t, f, fu); !errors.Is(err, account.ErrSessionGone) {
				t.Errorf("%s under a token its session no longer holds = %v, want ErrSessionGone", op.name, err)
			}
			if !op.kept(t, f, fu) {
				t.Errorf("%s under a token its session no longer holds removed the factor", op.name)
			}
		})
	}
}
