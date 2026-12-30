package account_test

import (
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
)

// called is an IdP that signs in subject and gives it the claims a page reads a
// name from: an email, verified or not, and a preferred_username; empty for a
// claim the token lacks.
func called(t testing.TB, subject, email string, verified bool, preferred string) *oidcRig {
	t.Helper()
	claims := map[string]any{"email": email}
	if email == "" {
		claims["email"] = nil
	}
	return rigWith(t, subject, accesstest.IdPOptions{EmailVerified: verified, PreferredUsername: &preferred, Claims: claims})
}

// TestLinkNameFromTheToken: OpenID Connect Core 1.0 §5.1 and §5.7: a name comes
// from the verified email, else from preferred_username, which the provider may
// leave out and a person may choose as they like. One a page cannot show
// (RFC 8266 §2.3) is none at all.
func TestLinkNameFromTheToken(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		email, preferred, want string
		verified               bool
	}{
		"verified_email":     {email: "kim@example.org", verified: true, preferred: "kim", want: "kim@example.org"},
		"unverified_email":   {email: "kim@example.org", preferred: "kim", want: "kim"},
		"no_email":           {preferred: "Kim  of\u00a0Accounts", want: "Kim of Accounts"},
		"none":               {},
		"unverified_alone":   {email: "kim@example.org"},
		"markup":             {preferred: `<img src=x onerror=alert(1)>`, want: `<img src=x onerror=alert(1)>`},
		"right_to_left_mark": {preferred: "kim\u202egro.elpmaxe@"},
		"control":            {preferred: "kim\nroot"},
		"longest":            {preferred: strings.Repeat("k", account.MaxUsernameLength), want: strings.Repeat("k", account.MaxUsernameLength)},
		"too_long":           {preferred: strings.Repeat("k", 10_000)},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newOIDCFixture(t, called(t, "subject-y", tc.email, tc.verified, tc.preferred), pwOptions{})
			u := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
			p, _ := f.signedInVia(t, u, access.MethodPassword)
			cookie := heldLink(t, f.svc, localClient, f.sessionFlow(t, startLink, p))
			if v := pendingView(t, f.svc, presenting(localClient, p), cookie); v.UsernameHint != tc.want {
				t.Errorf("the page asks about %q, want %q", v.UsernameHint, tc.want)
			}
			_, me, err := f.svc.LinkPendingOIDC(t.Context(), presenting(localClient, p), p, httptest.NewRecorder(), pendingRequest(t.Context(), cookie), account.AttemptOf(f.svc, cookie))
			if err != nil || me.User.OIDCName != tc.want {
				t.Fatalf("LinkPendingOIDC = %+v, %v; want the link called %q", me.User, err, tc.want)
			}
			if got := storedUser(t, f.mem, u.ID); got.OIDCName != tc.want || got.OIDC != f.rig.identity() || got.Username != "alice@home" {
				t.Errorf("stored alice = %+v, want her name kept and the link called %q", got, tc.want)
			}
		})
	}
}

// TestLinkNameLasts: each way an account gets a link keeps what the provider
// calls it, a later sign-in keeps the newer name, and each way the link goes
// takes the name with it.
func TestLinkNameLasts(t *testing.T) {
	t.Parallel()
	const first, second = "kim@example.org", "kim.new@example.org"
	named := func(t *testing.T, s account.Store, id int64, want string) {
		t.Helper()
		if got := storedUser(t, s, id); got.OIDCName != want {
			t.Errorf("the link is called %q, want %q", got.OIDCName, want)
		}
	}
	signIn := func(t *testing.T, f *oidcFixture) *access.User {
		t.Helper()
		out, err := f.complete(t, localClient, f.signInFlow(t))
		if err != nil || out.Kind != account.OutcomeSignedIn {
			t.Fatalf("sign-in = %+v, %v; want signed in", out, err)
		}
		return out.SignedIn.User
	}
	t.Run("a_sign_in_brings_a_newer_name", func(t *testing.T) {
		t.Parallel()
		f := newOIDCFixture(t, called(t, "subject-y", first, true, ""), pwOptions{})
		u := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
		linkIdentity(t, f.mem, u, f.rig.identity())
		signIn(t, f)
		named(t, f.mem, u.ID, first)
		*f.rig = *called(t, "subject-y", second, true, "")
		signIn(t, f)
		named(t, f.mem, u.ID, second)
		*f.rig = *called(t, "subject-y", "", false, "")
		signIn(t, f)
		named(t, f.mem, u.ID, second)
	})
	t.Run("a_provisioned_account", func(t *testing.T) {
		t.Parallel()
		f := newOIDCFixture(t, called(t, "subject-y", first, true, ""), pwOptions{rules: provisioningOn()})
		mustOwner(t, f.mem, "root@home")
		named(t, f.mem, signIn(t, f).ID, first)
	})
	t.Run("a_provisioned_account_with_another_name", func(t *testing.T) {
		t.Parallel()
		f := newOIDCFixture(t, called(t, "subject-y", first, true, ""), pwOptions{rules: provisioningOn()})
		mustOwner(t, f.mem, "root@home")
		passwordUser(t, f.mem, f.hasher, first, goodPassword)
		in, _, err := createPending(t, f.svc, localClient, notLinked(t, f.svc, localClient, f.signInFlow(t)), "picked@home")
		if err != nil {
			t.Fatalf("CreatePendingOIDC = %v", err)
		}
		named(t, f.mem, in.User.ID, first)
	})
	t.Run("an_invitation", func(t *testing.T) {
		t.Parallel()
		f := newOIDCFixture(t, called(t, "subject-y", first, true, ""), pwOptions{})
		mustOwner(t, f.mem, "root@home")
		out, err := f.complete(t, localClient, f.rig.inviteFlow(t, f.svc, storeInvite(t, f.mem, userRights, nil)))
		if err != nil {
			t.Fatalf("OIDCFinish = %v", err)
		}
		named(t, f.mem, out.SignedIn.User.ID, first)
	})
	t.Run("an_admins_link_and_its_end", func(t *testing.T) {
		t.Parallel()
		f := newOIDCFixture(t, called(t, "subject-y", first, true, ""), pwOptions{rules: keyRules})
		mustOwner(t, f.mem, "root@home")
		u := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
		storeMode(t, f.mem, account.SSOOnly)
		secret := issueFor(t, f, socket, u, account.TemporaryPasswordOptions{}).Password
		cookie := f.confirmed(t, notLinked(t, f.svc, localClient, f.signInFlow(t)))
		if _, err := f.svc.LinkPendingOIDCByAdmin(t.Context(), localClient, httptest.NewRecorder(), pendingRequest(t.Context(), cookie), account.AttemptOf(f.svc, cookie), "alice@home", secret); err != nil {
			t.Fatalf("LinkPendingOIDCByAdmin = %v", err)
		}
		named(t, f.mem, u.ID, first)
		if _, err := f.svc.AdminRelinkOIDC(t.Context(), socket, u.ID, account.TemporaryPasswordOptions{}); err != nil {
			t.Fatalf("AdminRelinkOIDC = %v", err)
		}
		named(t, f.mem, u.ID, "")
	})
	t.Run("a_person_ends_their_link", func(t *testing.T) {
		t.Parallel()
		f := newOIDCFixture(t, called(t, "subject-y", first, true, ""), pwOptions{})
		u := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
		linkIdentity(t, f.mem, u, f.rig.identity())
		signIn(t, f)
		if err := f.svc.UnlinkOIDC(t.Context(), f.sessionPrincipal(t, storedUser(t, f.mem, u.ID), time.Now())); err != nil {
			t.Fatalf("UnlinkOIDC = %v", err)
		}
		named(t, f.mem, u.ID, "")
	})
}
