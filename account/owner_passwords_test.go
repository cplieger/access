package account_test

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/totp"
	"github.com/cplieger/go/core/masked"
)

// ownerOnly leaves passwords to the owners, in an app that lets people sign up.
var ownerOnly = account.Rules{OwnerPasswordsOnly: true, Registration: account.RegistrationOpen, RegistrationRights: plainRights, SetupTokenRequired: tokenless}

// everybodys is ownerOnly before it is switched on.
func everybodys() account.Rules {
	r := ownerOnly
	r.OwnerPasswordsOnly = false
	return r
}

// ownerOnlyWorld is an app under ownerOnly with root, the owner, and alice, each
// with goodPassword.
func ownerOnlyWorld(t *testing.T, r account.Rules) (f *sfFixture, root, alice *access.User) {
	t.Helper()
	f = newSF(t, r, pwOptions{})
	root = passwordUser(t, f.mem, f.hasher, "root@home", goodPassword)
	root.Owner = true
	if err := accesstest.Direct(f.mem).UpdateUser(t.Context(), root); err != nil {
		t.Fatalf("UpdateUser(root): %v", err)
	}
	return f, root, passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
}

// TestOwnerPasswordsOnlySignIn: a right password of somebody who is no owner
// answers as a wrong one, and signs in again once the rule is off or they are an
// owner.
func TestOwnerPasswordsOnlySignIn(t *testing.T) {
	t.Parallel()
	f, root, alice := ownerOnlyWorld(t, ownerOnly)
	if st, err := f.svc.State(t.Context(), localClient); err != nil || !st.OwnerPasswordsOnly {
		t.Errorf("State = %+v, %v; want it to tell the page", st, err)
	}
	signsIn := func(name string) bool {
		t.Helper()
		in, err := f.login(t.Context(), localClient, name, goodPassword)
		if err != nil && !errors.Is(err, account.ErrInvalidCredentials) {
			t.Fatalf("PasswordLogin(%s) = %v, want a session or ErrInvalidCredentials", name, err)
		}
		return err == nil && !in.Token.IsZero()
	}
	if signsIn("alice@home") || !signsIn("root@home") {
		t.Error("under the rule alice's password signs in, or root's does not")
	}
	if n := len(sessionsOf(t, f.mem, alice.ID)); n != 0 {
		t.Errorf("alice has %d sessions, want none", n)
	}
	f.set(everybodys())
	if !signsIn("alice@home") {
		t.Error("alice's password does not sign in with the rule off")
	}
	f.set(ownerOnly)
	if _, err := f.svc.SetOwner(t.Context(), account.As(f.sessionPrincipal(t, root, time.Now())), alice.ID, true); err != nil {
		t.Fatalf("SetOwner(alice) = %v, want the password that rested to be her way in", err)
	}
	if !signsIn("alice@home") {
		t.Error("alice's password does not sign in once she is an owner")
	}
}

// TestOwnerPasswordsOnlyEndsASignInUnderWay: a sign-in that passed the password
// before the rule came does not get in with its second step.
func TestOwnerPasswordsOnlyEndsASignInUnderWay(t *testing.T) {
	t.Parallel()
	f, _, alice := ownerOnlyWorld(t, everybodys())
	storeTOTP(t, f.mem, alice)
	out, err := f.step1(t.Context(), localClient, "alice@home", goodPassword)
	ticket := pending(t, out, err, account.NextSecondFactor, access.MethodTOTP).Ticket
	f.set(ownerOnly)
	if _, err := f.svc.SignInWithCode(t.Context(), localClient, ticket, "123456"); !errors.Is(err, access.ErrTokenInvalid) {
		t.Errorf("the second step under the rule = %v, want access.ErrTokenInvalid", err)
	}
}

// TestOwnerPasswordsOnlyDrafts: neither does a sign-up or an invitation whose
// password was chosen before the rule came.
func TestOwnerPasswordsOnlyDrafts(t *testing.T) {
	t.Parallel()
	before := everybodys()
	before.RequireSecondFactor, before.HTTPSOrigin = true, testHTTPSOrigin
	f, _, _ := ownerOnlyWorld(t, before)
	out, err := f.svc.RegisterPassword(t.Context(), localClient, newcomer("newcomer@home"))
	if err != nil || out.Pending == nil {
		t.Fatalf("RegisterPassword = %+v, %v; want a second factor to enrol", out, err)
	}
	after := before
	after.OwnerPasswordsOnly = true
	f.set(after)
	if _, err := f.svc.PendingTOTPBegin(t.Context(), localClient, out.Pending.Ticket); !errors.Is(err, access.ErrTokenInvalid) {
		t.Errorf("PendingTOTPBegin under the rule = %v, want access.ErrTokenInvalid", err)
	}
	if usernameTakenIn(t, f.mem, "newcomer@home") {
		t.Error("the sign-up left an account")
	}
}

// TestOwnerPasswordsOnlyInASession: somebody who is no owner cannot confirm with
// a password or set one, and may take theirs away.
func TestOwnerPasswordsOnlyInASession(t *testing.T) {
	t.Parallel()
	f, root, alice := ownerOnlyWorld(t, ownerOnly)
	dev := accesstest.NewPasskeyDevice(t)
	pk := f.enrol(t, alice, dev)
	pr := f.sessionPrincipal(t, alice, time.Now())
	if _, err := f.stepUp(t.Context(), localClient, pr, goodPassword); !errors.Is(err, account.ErrPasswordOwnerOnly) {
		t.Errorf("alice's StepUpPassword = %v, want ErrPasswordOwnerOnly", err)
	}
	if _, err := f.stepUp(t.Context(), localClient, f.sessionPrincipal(t, root, time.Now()), goodPassword); err != nil {
		t.Errorf("root's StepUpPassword = %v", err)
	}
	if me, err := f.svc.Me(t.Context(), localClient, pr); err != nil || slices.Contains(me.Methods.StepUp, access.MethodPassword) {
		t.Errorf("alice's step-ups = %v, %v; want no password", me.Methods.StepUp, err)
	}
	if _, err := f.setPassword(t.Context(), pr, goodPassword, chosenPassword); !errors.Is(err, account.ErrPasswordOwnerOnly) {
		t.Errorf("alice's SetPassword = %v, want ErrPasswordOwnerOnly", err)
	}
	if err := f.svc.RemovePasskey(t.Context(), localClient, pr, pk.ID, account.Removal{}); !errors.Is(err, account.ErrLastMethod) {
		t.Errorf("removing alice's one passkey = %v, want ErrLastMethod: her password is no way in", err)
	}
	if avail, err := f.svc.UsableMethods(t.Context(), f.mem, alice.ID, f.next(ownerOnly)); err != nil || avail.HasPassword || avail.PasskeyCount != 1 {
		t.Errorf("alice's methods = %+v, %v; want her passkey alone", avail, err)
	}
	if _, err := f.svc.RemovePassword(t.Context(), localClient, pr, masked.NewSecret(goodPassword)); err != nil {
		t.Errorf("alice's RemovePassword = %v", err)
	}
}

// TestOwnerPasswordsOnlyNewPeople: a sign-up and an invitation take a passkey
// alone, and a refused password spends nothing.
func TestOwnerPasswordsOnlyNewPeople(t *testing.T) {
	t.Parallel()
	f, root, _ := ownerOnlyWorld(t, ownerOnly)
	if _, err := f.svc.RegisterPassword(t.Context(), localClient, newcomer("someone@home")); !errors.Is(err, account.ErrPasswordOwnerOnly) {
		t.Errorf("RegisterPassword = %v, want ErrPasswordOwnerOnly", err)
	}
	if usernameTakenIn(t, f.mem, "someone@home") {
		t.Error("the refused sign-up left an account")
	}
	if _, err := registerPasskey(t, f, localClient, "someone@home", accesstest.NewPasskeyDevice(t)); err != nil {
		t.Errorf("a sign-up with a passkey = %v", err)
	}
	inv := f.invite(t, f.sessionPrincipal(t, root, time.Now()), userRights)
	if _, err := f.svc.AcceptInvitePassword(t.Context(), localClient, account.AcceptInvite{Token: inv.Plaintext, Password: masked.NewSecret(goodPassword)}); !errors.Is(err, account.ErrPasswordOwnerOnly) {
		t.Errorf("AcceptInvitePassword = %v, want ErrPasswordOwnerOnly", err)
	}
	if !tokenLive(t, f.mem, hashOf(inv)) {
		t.Error("the refused password spent the invitation")
	}
	if _, err := acceptByPasskey(t, f, inv.Plaintext, accesstest.NewPasskeyDevice(t), nil); err != nil {
		t.Errorf("accepting with a passkey = %v", err)
	}
}

// TestOwnerPasswordsOnlyTemporaryPassword: a temporary password still lets its
// holder in, to a passkey alone, and an owner to a password.
func TestOwnerPasswordsOnlyTemporaryPassword(t *testing.T) {
	t.Parallel()
	f, root, alice := ownerOnlyWorld(t, ownerOnly)
	out, err := f.step1(t.Context(), localClient, "alice@home", issueTemp(t, f, account.OutOfBand("cli"), alice))
	ticket := pending(t, out, err, account.NextSetCredential, access.MethodPasskey).Ticket
	if _, err := f.svc.SetCredentialPassword(t.Context(), localClient, ticket, masked.NewSecret(chosenPassword), false); !errors.Is(err, account.ErrPasswordOwnerOnly) {
		t.Errorf("SetCredentialPassword = %v, want ErrPasswordOwnerOnly", err)
	}
	dev := accesstest.NewPasskeyDevice(t)
	if _, err := setPasskey(t, f, localClient, ticket, dev); err != nil {
		t.Fatalf("a passkey in place of the temporary password = %v", err)
	}
	if in, err := f.signIn(t.Context(), t, localClient, dev); err != nil || in.User.ID != alice.ID {
		t.Errorf("alice's sign-in with it = %+v, %v", in, err)
	}
	out, err = f.step1(t.Context(), localClient, "root@home", issueTemp(t, f, account.OutOfBand("cli"), root))
	ticket = pending(t, out, err, account.NextSetCredential, access.MethodPassword).Ticket
	if _, err := f.svc.SetCredentialPassword(t.Context(), localClient, ticket, masked.NewSecret(chosenPassword), false); err != nil {
		t.Errorf("root's new password = %v", err)
	}
}

// TestOwnerPasswordsOnlyImpact: the question before the rule is saved counts who
// has nothing but a password.
func TestOwnerPasswordsOnlyImpact(t *testing.T) {
	t.Parallel()
	f, _, _ := ownerOnlyWorld(t, everybodys())
	kim := passwordUser(t, f.mem, f.hasher, "kim@home", goodPassword)
	f.enrol(t, kim, accesstest.NewPasskeyDevice(t))
	off := passwordUser(t, f.mem, f.hasher, "off@home", goodPassword)
	off.Enabled = false
	if err := accesstest.Direct(f.mem).UpdateUser(t.Context(), off); err != nil {
		t.Fatalf("UpdateUser: %v", err)
	}
	next := f.next(ownerOnly)
	if got, err := f.svc.RulesImpact(t.Context(), f.mem, next); err != nil || got != (account.RulesImpact{LockedOut: 1}) {
		t.Errorf("RulesImpact = %+v, %v; want alice alone locked out, not kim with a passkey nor root", got, err)
	}
	if err := f.svc.CheckRules(t.Context(), f.mem, next); err != nil {
		t.Errorf("CheckRules = %v, want the save to stand: the owner keeps the way in", err)
	}
}

// TestOwnerPasswordsOnlyAfterTheFlagWent: a sign-in with a password that is under
// way when its holder stops being an owner ends there.
func TestOwnerPasswordsOnlyAfterTheFlagWent(t *testing.T) {
	t.Parallel()
	f, root, alice := ownerOnlyWorld(t, ownerOnly)
	if _, err := f.svc.SetOwner(t.Context(), account.As(f.sessionPrincipal(t, root, time.Now())), alice.ID, true); err != nil {
		t.Fatalf("SetOwner(alice, true) = %v", err)
	}
	secret := enrolTOTP(t, f, f.sessionPrincipal(t, storedUser(t, f.mem, alice.ID), time.Now()))
	code := totp.Code(secret, totp.Step(f.nextStep()))
	out, err := f.step1(t.Context(), localClient, "alice@home", goodPassword)
	ticket := pending(t, out, err, account.NextSecondFactor, access.MethodTOTP, access.MethodRecoveryCode).Ticket
	// The store alone: the flag goes under a step that has read its ticket.
	alice = storedUser(t, f.mem, alice.ID)
	alice.Owner = false
	if err := accesstest.Direct(f.mem).UpdateUser(t.Context(), alice); err != nil {
		t.Fatalf("UpdateUser: %v", err)
	}
	if _, err := f.svc.SignInWithCode(t.Context(), localClient, ticket, code); !errors.Is(err, access.ErrTokenInvalid) {
		t.Errorf("the second step of an owner who is none any more = %v, want access.ErrTokenInvalid", err)
	}
	if _, err := f.step1(t.Context(), localClient, "alice@home", goodPassword); !errors.Is(err, account.ErrInvalidCredentials) {
		t.Errorf("their password afterwards = %v, want ErrInvalidCredentials", err)
	}
}

// TestATemporaryPasswordWaitsForAPageWithPasskeys: at an address where no passkey
// works there is nothing to set under the rule, so the temporary password stays.
func TestATemporaryPasswordWaitsForAPageWithPasskeys(t *testing.T) {
	t.Parallel()
	f, _, alice := ownerOnlyWorld(t, ownerOnly)
	storeTOTP(t, f.mem, alice)
	storeRecoveryCode(t, f.mem, alice)
	secret := issueTemp(t, f, account.OutOfBand("cli"), alice)
	at := localClient
	at.Host, at.Origin = "192.168.1.5", originOf("https://192.168.1.5")
	if _, err := f.step1(t.Context(), at, "alice@home", secret); !errors.Is(err, account.ErrNoUsableMethod) {
		t.Errorf("the temporary password at an address in numbers = %v, want ErrNoUsableMethod", err)
	}
	if _, held, err := f.mem.TemporaryPasswordByUserID(t.Context(), alice.ID); err != nil || !held {
		t.Errorf("the temporary password is there: %t, %v; want it kept for the app's own address", held, err)
	}
}
