package account_test

import (
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
)

// browser is a client whose browser keeps the set-up cookie it is given.
type browser struct{ c account.Client }

func (b *browser) keep(setup access.Secret) {
	if !setup.IsZero() {
		b.c.TOTPSetup = setup
	}
}

// begin is what b's settings page shows p, and its ticket.
func (b *browser) begin(t *testing.T, f *sfFixture, p access.Principal) (text string, e account.TOTPEnrolment) {
	t.Helper()
	e, err := f.svc.BeginTOTP(t.Context(), b.c, p)
	if err != nil {
		t.Fatalf("BeginTOTP = %v", err)
	}
	b.keep(e.Setup)
	return e.Text.Reveal(), e
}

// beginPending is what b's sign-in page shows for ticket.
func (b *browser) beginPending(t *testing.T, f *sfFixture, ticket access.Secret) string {
	t.Helper()
	e, err := f.svc.PendingTOTPBegin(t.Context(), b.c, ticket)
	if err != nil {
		t.Fatalf("PendingTOTPBegin = %v", err)
	}
	b.keep(e.Setup)
	return e.Text.Reveal()
}

// signIn is the ticket alice's password is answered with, to enrol.
func (b *browser) signIn(t *testing.T, f *sfFixture, password string) access.Secret {
	t.Helper()
	out, err := f.step1(t.Context(), b.c, "alice@home", password)
	return pending(t, out, err, account.NextEnrol, access.MethodTOTP, access.MethodPasskey).Ticket
}

// TestSettingsShowTheSameCode: the browser that was shown a secret is shown it
// again for the same account, and nobody else is.
func TestSettingsShowTheSameCode(t *testing.T) {
	t.Parallel()
	t0 := time.Now().Truncate(time.Second)
	world := func(t *testing.T) (*sfFixture, *access.User, access.Principal, *browser) {
		f := newSF(t, account.Rules{}, pwOptions{})
		f.at.Store(&t0)
		alice := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
		return f, alice, f.sessionPrincipal(t, alice, t0), &browser{c: clientAt(1)}
	}
	t.Run("a_page_opened_anew", func(t *testing.T) {
		t.Parallel()
		f, _, p, b := world(t)
		first, _ := b.begin(t, f, p)
		again, e := b.begin(t, f, p)
		if again != first || !e.Setup.IsZero() {
			t.Errorf("the page shows the same code: %t, with a new cookie: %t; want the same and no new cookie", again == first, !e.Setup.IsZero())
		}
		if _, err := f.svc.FinishTOTP(t.Context(), clientAt(1), p, account.TOTPFinish{Ticket: e.Ticket, Code: codeAt(secretOf(t, e), t0)}); err != nil {
			t.Errorf("FinishTOTP with the code scanned before = %v, want enrolled", err)
		}
		if after, _ := b.begin(t, f, p); after == first {
			t.Error("a secret that was enrolled is shown again")
		}
	})
	t.Run("a_new_session_of_the_same_account", func(t *testing.T) {
		t.Parallel()
		f, alice, p, b := world(t)
		first, _ := b.begin(t, f, p)
		if again, _ := b.begin(t, f, f.sessionPrincipal(t, alice, t0)); again != first {
			t.Error("somebody who had to sign in again is shown another code")
		}
	})
	// Whoever has a copy of the session's cookie has no set-up cookie, whether
	// they ask after the owner or before.
	t.Run("a_copy_of_the_sessions_cookie", func(t *testing.T) {
		t.Parallel()
		f, _, p, b := world(t)
		first, _ := b.begin(t, f, p)
		thief := &browser{c: clientAt(2)}
		stolen, _ := thief.begin(t, f, p)
		if stolen == first {
			t.Fatal("another browser is shown the secret of the first")
		}
		if again, _ := b.begin(t, f, p); again == stolen || again == first {
			t.Error("the owner is shown the secret another browser was shown, or one that ended with that browser's begin")
		}
	})
	t.Run("another_account_in_the_same_browser", func(t *testing.T) {
		t.Parallel()
		f, _, p, b := world(t)
		first, _ := b.begin(t, f, p)
		if bobs, _ := b.begin(t, f, f.sessionPrincipal(t, passwordUser(t, f.mem, f.hasher, "bob@home", goodPassword), t0)); bobs == first {
			t.Error("bob is shown alice's secret")
		}
	})
	t.Run("after_a_sign_out", func(t *testing.T) {
		t.Parallel()
		f, alice, _, b := world(t)
		p, token := f.principalOf(t, &access.Session{ID: newSessionID(t), UserID: alice.ID, AuthMethod: access.MethodPassword, CreatedAt: t0, LastActivity: t0, AuthTime: t0})
		first, _ := b.begin(t, f, p)
		if err := f.svc.Logout(t.Context(), access.SessionHash(token.Reveal())); err != nil {
			t.Fatalf("Logout = %v", err)
		}
		if again, _ := b.begin(t, f, f.sessionPrincipal(t, alice, t0)); again == first {
			t.Error("a sign-out left the code to be shown again")
		}
	})
	// A changed password cuts off whoever was in this browser before, and they
	// may have seen the secret.
	t.Run("after_a_changed_password", func(t *testing.T) {
		t.Parallel()
		f, alice, p, b := world(t)
		first, _ := b.begin(t, f, p)
		if _, err := f.svc.SetPassword(t.Context(), clientAt(1), p, access.NewSecret(goodPassword), access.NewSecret("another long good password")); err != nil {
			t.Fatalf("SetPassword = %v", err)
		}
		if again, _ := b.begin(t, f, f.sessionPrincipal(t, alice, t0)); again == first {
			t.Error("a secret from before the change is shown again")
		}
	})
	t.Run("ten_minutes_from_the_first_time", func(t *testing.T) {
		t.Parallel()
		f, alice, p, b := world(t)
		first, _ := b.begin(t, f, p)
		at := t0.Add(9 * time.Minute)
		f.at.Store(&at)
		if again, _ := b.begin(t, f, f.sessionPrincipalAt(t, alice, at, at)); again != first {
			t.Error("the code is gone within its ten minutes")
		}
		over := t0.Add(10 * time.Minute)
		f.at.Store(&over)
		if again, _ := b.begin(t, f, f.sessionPrincipalAt(t, alice, over, over)); again == first {
			t.Error("showing the code again made its ten minutes longer")
		}
	})
}

// TestFirstSignInShowsTheSameCode: a page opened anew has lost its ticket, so
// the person gives the password again and is then shown the code they scanned.
func TestFirstSignInShowsTheSameCode(t *testing.T) {
	t.Parallel()
	accountWorld := func(t *testing.T) (*sfFixture, *access.User, *browser) {
		f := newSF(t, ruleOn, pwOptions{})
		b := &browser{c: clientAt(1)}
		alice := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
		b.c.Device = f.knownDevice("alice@home")
		return f, alice, b
	}
	t.Run("an_account", func(t *testing.T) {
		t.Parallel()
		f, alice, b := accountWorld(t)
		first := b.beginPending(t, f, b.signIn(t, f, goodPassword))
		ticket := b.signIn(t, f, goodPassword)
		if again := b.beginPending(t, f, ticket); again != first {
			t.Fatal("the second sign-in shows another code")
		}
		if _, err := f.svc.PendingTOTPFinish(t.Context(), b.c, ticket, codeNow(secretOf(t, account.TOTPEnrolment{Text: access.NewSecret(first)}))); err != nil {
			t.Errorf("PendingTOTPFinish with the code scanned before = %v, want enrolled", err)
		}
		if after, _ := b.begin(t, f, f.sessionPrincipal(t, alice, time.Now())); after == first {
			t.Error("a secret that was enrolled is shown again")
		}
	})
	t.Run("an_account_whose_password_changed", func(t *testing.T) {
		t.Parallel()
		f, alice, b := accountWorld(t)
		const newPassword = "another long good password"
		first := b.beginPending(t, f, b.signIn(t, f, goodPassword))
		if _, err := f.svc.SetPassword(t.Context(), b.c, f.sessionPrincipal(t, alice, time.Now()), access.NewSecret(goodPassword), access.NewSecret(newPassword)); err != nil {
			t.Fatalf("SetPassword = %v", err)
		}
		b.c.Device = f.knownDevice("alice@home")
		if again := b.beginPending(t, f, b.signIn(t, f, newPassword)); again == first {
			t.Error("a secret from before the change is shown again")
		}
	})
	// A recovery that ends with a passkey binds no code, and the secret may be
	// one that somebody else was shown.
	t.Run("an_account_that_took_a_passkey", func(t *testing.T) {
		t.Parallel()
		f, alice, b := accountWorld(t)
		first := b.beginPending(t, f, b.signIn(t, f, goodPassword))
		if _, err := pendingEnrolPasskey(t, f, b.c, b.signIn(t, f, goodPassword), accesstest.NewPasskeyDevice(t)); err != nil {
			t.Fatalf("PendingPasskeyFinish = %v", err)
		}
		if again, _ := b.begin(t, f, f.sessionPrincipal(t, alice, time.Now())); again == first {
			t.Error("the secret is shown again after a passkey ended the enrolment")
		}
	})
	t.Run("an_invitation", func(t *testing.T) {
		t.Parallel()
		f, p := inviteWorld(t, ruleOn)
		b := &browser{c: localClient}
		inv := f.invite(t, p, userRights)
		first := b.beginPending(t, f, inviteDraft(t, f, inv))
		if again := b.beginPending(t, f, inviteDraft(t, f, inv)); again != first {
			t.Error("the same invitation shows another code")
		}
		if other := b.beginPending(t, f, inviteDraft(t, f, f.invite(t, p, userRights))); other == first {
			t.Error("another invitation is shown the first one's code")
		}
	})
	t.Run("the_first_setup", func(t *testing.T) {
		t.Parallel()
		r := ruleOn
		r.SetupTokenRequired = tokenless
		f := newSF(t, r, pwOptions{})
		b := &browser{c: localClient}
		draft := func(name string) access.Secret {
			return setupDraft(t, f, localClient, setupIn(name), access.MethodTOTP, access.MethodPasskey)
		}
		first := b.beginPending(t, f, draft("owner@home"))
		if again := b.beginPending(t, f, draft("owner@home")); again != first {
			t.Error("the same address shows another code")
		}
		if other := b.beginPending(t, f, draft("somebody@home")); other == first {
			t.Error("another address is shown the first one's code")
		}
	})
	// Nothing says that two open sign-ups are one person.
	t.Run("an_open_sign_up_is_not_remembered", func(t *testing.T) {
		t.Parallel()
		r := ruleOn
		r.Registration, r.RegistrationRights = account.RegistrationOpen, plainRights
		f := newSF(t, r, pwOptions{})
		passwordUser(t, f.mem, f.hasher, "owner@home", goodPassword) // nobody signs up before the app is set up
		b := &browser{c: localClient}
		draft := func() access.Secret {
			out, err := f.svc.RegisterPassword(t.Context(), localClient, newcomer("eve@home"))
			if err != nil || out.Pending == nil {
				t.Fatalf("RegisterPassword = %+v, %v; want a pending enrolment", out, err)
			}
			return out.Pending.Ticket
		}
		first := b.beginPending(t, f, draft())
		if !b.c.TOTPSetup.IsZero() {
			t.Error("an open sign-up got a set-up cookie")
		}
		if again := b.beginPending(t, f, draft()); again == first {
			t.Error("a second sign-up is shown the first one's code")
		}
	})
}
