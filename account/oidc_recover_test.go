package account_test

import (
	"errors"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
)

// recoverFixture is a Service under SSOOnly with provisioning on, edited
// by edit, OIDC on a rig whose IdP signs subject in, presenting idp, an
// owner root, and alice, whose link to an earlier identity an admin may
// replace.
func recoverFixture(t *testing.T, subject string, idp accesstest.IdPOptions, edit func(*account.Rules)) (f *oidcFixture, alice *access.User) {
	t.Helper()
	idp.Subject = &subject
	rules := func() account.Rules {
		r := keyRules()
		r.Provisioning.Enabled, r.Provisioning.Rights = true, userRights
		if edit != nil {
			edit(&r)
		}
		return r
	}
	f = newOIDCFixture(t, newOIDCRig(t, idp), pwOptions{options: keyOptions(options{rules: rules}, nil)})
	passwordOwner(t, f.pwFixture, "root@home")
	alice = passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
	linkIdentity(t, f.mem, alice, access.OIDCIdentity{Issuer: oidcIssuer, Subject: "alice-old"})
	storeMode(t, f.mem, account.SSOOnly)
	return f, storedUser(t, f.mem, alice.ID)
}

// recoverFlow is a recovery f's Service began from a browser signed out,
// that f's rig answered, and the URL the begin answered.
func (f *oidcFixture) recoverFlow(t testing.TB) (callback, *url.URL) {
	t.Helper()
	rec := httptest.NewRecorder()
	authURL, err := f.svc.OIDCStartRecover(startClient, rec, startRequest(t))
	if err != nil {
		t.Fatalf("OIDCStartRecover: %v", err)
	}
	u, err := url.Parse(authURL)
	if err != nil {
		t.Fatalf("the authorization URL %q: %v", authURL, err)
	}
	return f.rig.follow(t, rec, authURL), u
}

// TestRecoverNeverProvisions: the standard's rule 6.4 recovers a lost
// provider account through the admin channel's relink and the admin link,
// so under provisioning a recovery flow (OpenID Connect Core 1.0 sec.
// 3.1.2.1, the relying party's own state) holds the identity and creates
// no account, and the admin link lands on the original account.
func TestRecoverNeverProvisions(t *testing.T) {
	t.Parallel()
	t.Run("recovery_links_the_original_account", func(t *testing.T) {
		t.Parallel()
		f, alice := recoverFixture(t, "alice-new", accesstest.IdPOptions{}, nil)
		issued, err := f.svc.AdminRelinkOIDC(t.Context(), socket, alice.ID, account.TemporaryPasswordOptions{})
		if err != nil {
			t.Fatalf("AdminRelinkOIDC = %v", err)
		}
		users := userCount(t, f.fixture)
		cb, _ := f.recoverFlow(t)
		out, cookie, err := finishPending(t, f.svc, localClient, cb)
		if err != nil || out.Kind != account.OutcomeNotLinked || cookie == nil {
			t.Fatalf("the recovery's OIDCFinish = %+v, %v, pending cookie %v; want NotLinked with the cookie", out, err, cookie)
		}
		if n := userCount(t, f.fixture); n != users {
			t.Errorf("the recovery left %d accounts, want %d: it provisioned one", n, users)
		}
		if v := pendingView(t, f.svc, localClient, cookie); v.CanCreate || !v.Fresh {
			t.Errorf("pending view = %+v, want no creation offered and a fresh proof", v)
		}
		if err := f.adminLink(t, localClient, cookie, "alice@home", issued.Password.Reveal()); err != nil {
			t.Fatalf("the admin link of the recovered identity = %v, want linked", err)
		}
		if u := storedUser(t, f.mem, alice.ID); u.OIDC != f.rig.identity() {
			t.Errorf("alice's link = %+v, want %+v", u.OIDC, f.rig.identity())
		}
		if n := userCount(t, f.fixture); n != users {
			t.Errorf("after the admin link %d accounts, want %d", n, users)
		}
	})
	// The contrast: the sign-in intent still provisions the same identity.
	t.Run("sign_in_provisions", func(t *testing.T) {
		t.Parallel()
		f, alice := recoverFixture(t, "alice-new", accesstest.IdPOptions{}, nil)
		users := userCount(t, f.fixture)
		out, err := f.complete(t, localClient, f.signInFlow(t))
		if err != nil || out.Kind != account.OutcomeSignedIn || out.SignedIn.User == nil || out.SignedIn.User.ID == alice.ID {
			t.Fatalf("the sign-in's OIDCFinish = %+v, %v; want a provisioned account signed in", out, err)
		}
		if n := userCount(t, f.fixture); n != users+1 {
			t.Errorf("the sign-in left %d accounts, want %d", n, users+1)
		}
	})
}

// TestRecoverRefusesLinkedIdentity: an identity linked to an account is not
// held for another (an identity links to at most one account), and the
// recovery signs no one in.
func TestRecoverRefusesLinkedIdentity(t *testing.T) {
	t.Parallel()
	f, alice := recoverFixture(t, "bob-sub", accesstest.IdPOptions{}, nil)
	bob := passwordUser(t, f.mem, f.hasher, "bob@home", goodPassword)
	linkIdentity(t, f.mem, bob, f.rig.identity())
	mark := len(f.events.all())
	cb, _ := f.recoverFlow(t)
	out, cookie, err := finishPending(t, f.svc, localClient, cb)
	if !errors.Is(err, account.ErrOIDCIdentityTaken) || cookie != nil {
		t.Fatalf("the recovery's OIDCFinish = %+v, %v, pending cookie %v; want ErrOIDCIdentityTaken and no cookie", out, err, cookie)
	}
	for _, u := range []*access.User{alice, bob} {
		if s := sessionsOf(t, f.mem, u.ID); len(s) != 0 {
			t.Errorf("%s holds sessions %+v, want none", u.Username, s)
		}
	}
	if evs := f.events.all()[mark:]; len(evs) != 0 {
		t.Errorf("the refusal journalled %+v, want nothing", evs)
	}
}

// TestRecoverChecksAdmission: Rules.OIDCAdmission refuses at a recovery's
// callback as at a sign-in's, the same answer whether or not the identity
// is linked, and holds nothing.
func TestRecoverChecksAdmission(t *testing.T) {
	t.Parallel()
	f, _ := recoverFixture(t, "carol-sub", accesstest.IdPOptions{Groups: []string{"dev"}}, func(r *account.Rules) {
		r.OIDCAdmission = account.OIDCAdmission{Claim: "groups", AllowedValues: []string{"ops"}}
	})
	users := userCount(t, f.fixture)
	cb, _ := f.recoverFlow(t)
	out, cookie, err := finishPending(t, f.svc, localClient, cb)
	if !errors.Is(err, account.ErrNotAdmitted) || cookie != nil {
		t.Fatalf("the recovery's OIDCFinish = %+v, %v, pending cookie %v; want ErrNotAdmitted and no cookie", out, err, cookie)
	}
	if evs := eventsOf(f.events, account.EventOIDCNotAdmitted); len(evs) != 1 || evs[0].UserID != 0 {
		t.Errorf("oidc_not_admitted = %+v, want one naming no account", evs)
	}
	if n := userCount(t, f.fixture); n != users {
		t.Errorf("the refusal left %d accounts, want %d", n, users)
	}
}

// TestRecoverGrantsNothing: a recovery asks the provider to sign the person
// in again (OpenID Connect Core 1.0 sec. 3.1.2.1, prompt=login and
// max_age=600), so its pending identity is fresh for the admin link, and its
// callback creates no session.
func TestRecoverGrantsNothing(t *testing.T) {
	t.Parallel()
	f, _ := recoverFixture(t, "dave-sub", accesstest.IdPOptions{}, func(r *account.Rules) { r.Provisioning.Enabled = false })
	mark := len(f.events.all())
	cb, authURL := f.recoverFlow(t)
	if q := authURL.Query(); q.Get("prompt") != "login" || q.Get("max_age") != "600" {
		t.Errorf("the authorization request asks prompt %q, max_age %q; want login and 600", q.Get("prompt"), q.Get("max_age"))
	}
	out, cookie, err := finishPending(t, f.svc, localClient, cb)
	if err != nil || out.Kind != account.OutcomeNotLinked || out.SignedIn.User != nil || cookie == nil {
		t.Fatalf("the recovery's OIDCFinish = %+v, %v, pending cookie %v; want NotLinked with the cookie alone", out, err, cookie)
	}
	if v := pendingView(t, f.svc, localClient, cookie); !v.Fresh || v.CanCreate {
		t.Errorf("pending view = %+v, want fresh with no creation offered", v)
	}
	if evs := f.events.all()[mark:]; len(evs) != 0 {
		t.Errorf("the recovery journalled %+v, want nothing", evs)
	}
}
