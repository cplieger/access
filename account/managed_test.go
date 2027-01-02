package account_test

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
	"github.com/cplieger/go/core/masked"
)

// managedWorld is an app with single sign-on and passkeys, its owner root, and
// kim, who came through the provider and has nothing else.
func managedWorld(t *testing.T) (f *oidcFixture, root access.Principal, kim *access.User) {
	t.Helper()
	f = newOIDCFixture(t, newOIDCRig(t, accesstest.IdPOptions{}), pwOptions{})
	owner := mustOwner(t, f.mem, "root@home")
	kim = passwordUser(t, f.mem, nil, "kim@home", "")
	linkIdentity(t, f.mem, kim, f.rig.identity())
	return f, f.sessionPrincipal(t, owner, time.Now()), kim
}

// adds is what somebody signed in as u answers to adding a password and a
// passkey, and whether their page says that single sign-on is all they have.
func adds(t *testing.T, f *oidcFixture, u *access.User) (password, passkey error, ssoOnly bool) {
	t.Helper()
	pr := f.sessionPrincipal(t, u, time.Now())
	_, password = f.svc.SetPassword(t.Context(), localClient, pr, toPassword("", goodPassword))
	pr = f.sessionPrincipal(t, u, time.Now())
	_, passkey = f.svc.PasskeyRegisterBegin(t.Context(), localClient, pr, account.SecondFactorProof{})
	me, err := f.svc.Me(t.Context(), localClient, pr)
	if err != nil {
		t.Fatalf("Me = %v", err)
	}
	if me.SSOOnly == me.Methods.PasskeysAvailable {
		t.Errorf("the page of %s: single sign-on alone %t, passkeys offered %t", u.Username, me.SSOOnly, me.Methods.PasskeysAvailable)
	}
	return password, passkey, me.SSOOnly
}

// TestManagedAccountAddsNothing: whoever came through the provider and has no
// sign-in of the app cannot make one for themselves.
func TestManagedAccountAddsNothing(t *testing.T) {
	t.Parallel()
	f, _, kim := managedWorld(t)
	if password, passkey, only := adds(t, f, kim); !errors.Is(password, account.ErrSSOOnly) || !errors.Is(passkey, account.ErrSSOOnly) || !only {
		t.Errorf("kim adding a password = %v, a passkey = %v, single sign-on alone %t; want both refused as ErrSSOOnly and her page to say so", password, passkey, only)
	}
	if !storedUser(t, f.mem, kim.ID).PasswordHash.IsZero() {
		t.Error("the refused password is stored")
	}
}

// TestAnAccountOfTheAppStaysLocalOnceLinked: whoever had a password before the
// link goes on managing it, and a passkey beside it.
func TestAnAccountOfTheAppStaysLocalOnceLinked(t *testing.T) {
	t.Parallel()
	f, _, _ := managedWorld(t)
	sam := passwordUser(t, f.mem, f.hasher, "sam@home", goodPassword)
	linkIdentity(t, f.mem, sam, access.OIDCIdentity{Issuer: f.rig.identity().Issuer, Subject: "sam"})
	if _, err := f.setPassword(t.Context(), f.sessionPrincipal(t, sam, time.Now()), goodPassword, chosenPassword); err != nil {
		t.Errorf("sam's new password = %v", err)
	}
	if _, passkey, only := adds(t, f, sam); passkey != nil || only {
		t.Errorf("sam adding a passkey = %v, single sign-on alone %t; want it begun", passkey, only)
	}
}

// TestAPasskeyBegunBeforeTheAccountWasManaged: the finish asks once more.
func TestAPasskeyBegunBeforeTheAccountWasManaged(t *testing.T) {
	t.Parallel()
	f, _, _ := managedWorld(t)
	sam := passwordUser(t, f.mem, f.hasher, "sam@home", goodPassword)
	linkIdentity(t, f.mem, sam, access.OIDCIdentity{Issuer: f.rig.identity().Issuer, Subject: "sam"})
	pr := f.sessionPrincipal(t, sam, time.Now())
	pc, err := f.svc.PasskeyRegisterBegin(t.Context(), localClient, pr, account.SecondFactorProof{})
	if err != nil {
		t.Fatalf("PasskeyRegisterBegin = %v", err)
	}
	sam = storedUser(t, f.mem, sam.ID)
	sam.PasswordHash = access.Hash{}
	if err := accesstest.Direct(f.mem).UpdateUser(t.Context(), sam); err != nil {
		t.Fatalf("UpdateUser: %v", err)
	}
	body := accesstest.NewPasskeyDevice(t).Register(pc.Options)
	if _, err := f.svc.PasskeyRegisterFinish(t.Context(), pr, pc.ID, bytes.NewReader(body)); !errors.Is(err, account.ErrSSOOnly) {
		t.Errorf("the finish = %v, want ErrSSOOnly: the password it was begun beside is gone", err)
	}
}

// TestAManagedAccountIsOpenedOnTheServer: the admin's button gives no password to
// whoever is managed at the provider; the command on the server does, and an
// admin once the app has no provider any more.
func TestAManagedAccountIsOpenedOnTheServer(t *testing.T) {
	t.Parallel()
	opened := func(t *testing.T, f *oidcFixture, issued account.IssuedTemporaryPassword) {
		t.Helper()
		out, err := f.step1(t.Context(), localClient, "kim@home", issued.Password.Reveal())
		ticket := pending(t, out, err, account.NextSetCredential, access.MethodPassword, access.MethodPasskey).Ticket
		if _, err := f.svc.SetCredentialPassword(t.Context(), localClient, ticket, masked.NewSecret(chosenPassword), false); err != nil {
			t.Fatalf("SetCredentialPassword = %v", err)
		}
		if in, err := f.login(t.Context(), localClient, "kim@home", chosenPassword); err != nil || in.User.OIDC.IsZero() {
			t.Errorf("kim's sign-in with her password = %+v, %v; want it, and the link kept", in.User, err)
		}
	}
	t.Run("by_the_command", func(t *testing.T) {
		t.Parallel()
		f, root, kim := managedWorld(t)
		if _, err := f.svc.GiveTemporaryPassword(t.Context(), root, kim.ID, false); !errors.Is(err, account.ErrSSOLinked) {
			t.Errorf("GiveTemporaryPassword(kim) = %v, want ErrSSOLinked", err)
		}
		issued, err := f.svc.SetTemporaryPassword(t.Context(), socket, kim.ID, account.TemporaryPasswordOptions{})
		if err != nil {
			t.Fatalf("SetTemporaryPassword(kim) = %v", err)
		}
		opened(t, f, issued)
		if _, passkey, only := adds(t, f, kim); passkey != nil || only {
			t.Errorf("kim adding a passkey = %v, single sign-on alone %t; want it begun", passkey, only)
		}
	})
	t.Run("without_a_provider", func(t *testing.T) {
		t.Parallel()
		live := newLiveRules(account.Rules{})
		f := newOIDCFixture(t, newOIDCRig(t, accesstest.IdPOptions{}), pwOptions{edit: func(c *account.Config) {
			editRules(c, func(r *account.Rules) {
				if live.get().DisableTOTP { // stands for the day the provider went
					r.OIDC = account.Rules{}.OIDC
				}
			})
		}})
		owner := mustOwner(t, f.mem, "root@home")
		kim := passwordUser(t, f.mem, nil, "kim@home", "")
		linkIdentity(t, f.mem, kim, f.rig.identity())
		live.set(account.Rules{DisableTOTP: true})
		issued, err := f.svc.GiveTemporaryPassword(t.Context(), f.sessionPrincipal(t, owner, time.Now()), kim.ID, false)
		if err != nil {
			t.Fatalf("GiveTemporaryPassword(kim) without a provider = %v", err)
		}
		opened(t, f, issued)
	})
}

// TestATemporaryPasswordUnderTheMode: a mode that keeps linked people at the
// provider still refuses one.
func TestATemporaryPasswordUnderTheMode(t *testing.T) {
	t.Parallel()
	f, root, kim := managedWorld(t)
	if err := accesstest.Direct(f.mem).SetSSOMode(t.Context(), account.SSOForLinked); err != nil {
		t.Fatalf("SetSSOMode: %v", err)
	}
	if _, err := f.svc.GiveTemporaryPassword(t.Context(), root, kim.ID, false); !errors.Is(err, account.ErrSSOLinked) {
		t.Errorf("GiveTemporaryPassword(kim) under SSOForLinked = %v, want ErrSSOLinked", err)
	}
}

// TestManagedStaysManagedWithoutTheProvider: an app that takes single sign-on out
// opens no account by it.
func TestManagedStaysManagedWithoutTheProvider(t *testing.T) {
	t.Parallel()
	f := newSF(t, account.Rules{}, pwOptions{})
	mustOwner(t, f.mem, "root@home")
	kim := passwordUser(t, f.mem, nil, "kim@home", "")
	linkIdentity(t, f.mem, kim, access.OIDCIdentity{Issuer: "https://gone.example", Subject: "kim"})
	if _, err := f.svc.SetPassword(t.Context(), localClient, f.sessionPrincipal(t, kim, time.Now()), toPassword("", goodPassword)); !errors.Is(err, account.ErrSSOOnly) {
		t.Errorf("kim's first password in an app without a provider = %v, want ErrSSOOnly", err)
	}
	if impact, err := f.svc.UsableMethods(t.Context(), f.mem, kim.ID, f.next(account.Rules{})); err != nil || access.CanDisableMethod("", impact) {
		t.Errorf("kim's ways in = %+v, %v; want none, so that a save that takes the provider out counts her", impact, err)
	}
}
