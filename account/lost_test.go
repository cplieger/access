package account_test

import (
	"errors"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
	"github.com/cplieger/go/core/masked"
)

// lose is the admin's button: root takes from alice what she has lost.
func (w *linkWorld) lose(t *testing.T, lost account.Lost) (account.WayBack, error) {
	t.Helper()
	return w.svc.RemoveFactors(t.Context(), w.giver(t), w.alice.ID, lost)
}

// alices is alice's passkeys as stored.
func (w *linkWorld) alices(t *testing.T) []access.PasskeyCredential {
	t.Helper()
	keys, err := w.mem.PasskeysByUserID(t.Context(), w.alice.ID)
	if err != nil {
		t.Fatal(err)
	}
	return keys
}

// TestALostPhone: one write takes the authenticator app away and opens the way back, by
// a link to the confirmed address or by a temporary password where no mail can go there.
// Whoever has the phone has nothing: every sign-in, every known browser and the password
// end with it. Their API key and the invite they gave stay.
func TestALostPhone(t *testing.T) {
	t.Parallel()
	linked := func(u *access.User) { u.OIDC = access.OIDCIdentity{Issuer: "https://idp.example", Subject: "alice"} }
	for name, tc := range map[string]struct {
		rules  account.Rules
		edit   func(u *access.User)
		byMail bool
	}{
		"linked_too":            {rules: linkRules(), edit: linked}, // their account is the provider's without a password
		"by_mail":               {rules: linkRules(), byMail: true},
		"without_mail":          {rules: account.Rules{HTTPSOrigin: testHTTPSOrigin}},
		"address_not_confirmed": {rules: linkRules(), edit: func(u *access.User) { u.ConfirmedAt = time.Time{} }},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newLinkWorld(t, tc.rules)
			sealTOTP(t, w.mem, w.sealer, w.alice)
			lockMethod(t, w.sfFixture, "alice@home", access.MethodTOTP)
			w.owned(t)
			if tc.edit != nil {
				w.change(t, w.alice, tc.edit)
			}
			back, err := w.lose(t, account.Lost{TOTP: true})
			if err != nil {
				t.Fatalf("RemoveFactors = %v", err)
			}
			w.requireLeft(t, "without the phone", 0, 0, 1, 1)
			if _, found := totpRecord(t, w.mem, w.alice.ID); found {
				t.Error("the authenticator app is still there")
			}
			if rec, found := failureOf(t, w.mem, w.svc, "alice@home", access.MethodTOTP); found {
				t.Errorf("its lock is still there: %+v", rec)
			}
			if _, err := w.login(t.Context(), clientAt(70), "alice@home", goodPassword); !errors.Is(err, account.ErrInvalidCredentials) {
				t.Errorf("the password of before = %v, want ErrInvalidCredentials", err)
			}
			if evs := eventsOf(w.events, account.EventSecondFactorReset); len(evs) != 1 || evs[0].UserID != w.alice.ID || evs[0].Actor.UserID != 1 {
				t.Errorf("second_factor_reset = %+v, want one by root", evs)
			}
			if !tc.byMail {
				if back.Mail != "" || back.Temporary.Password.IsZero() {
					t.Fatalf("the way back = %+v, want a temporary password", back)
				}
				out, err := w.step1(t.Context(), clientAt(71), "alice@home", back.Temporary.Password.Reveal())
				pending(t, out, err, account.NextSetCredential, access.MethodPassword, access.MethodPasskey)
				return
			}
			if back.Mail != account.InviteMailWaiting || !back.Temporary.Password.IsZero() {
				t.Fatalf("the way back = %+v, want a mail on its way and no password", back)
			}
			if evs := eventsOf(w.events, account.EventPasswordLinkSent); len(evs) != 1 || evs[0].UserID != w.alice.ID || evs[0].Actor.UserID != 1 {
				t.Errorf("password_link_sent = %+v, want one by root", evs)
			}
			var link masked.Secret
			told := false
			for _, l := range w.notes(t) {
				switch {
				case l.Kind == account.LetterPasswordLink && l.To == "alice@home":
					link = l.Secret
				case l.Kind == account.LetterChange && l.Change == account.EventSecondFactorReset && l.By == account.ByAdmin:
					told = true
				default:
					t.Errorf("a letter nobody expects: %+v", l)
				}
			}
			if !told {
				t.Error("alice got no note about what the admin did")
			}
			ticket := w.open(t, link, account.NextSetCredential, access.MethodPassword, access.MethodPasskey).Ticket
			out, err := w.svc.SetCredentialPassword(t.Context(), localClient, ticket, masked.NewSecret(chosenPassword))
			if err != nil || out.CredentialSet == nil {
				t.Fatalf("the new password = %+v, %v", out, err)
			}
			if _, err := w.login(t.Context(), clientAt(72), "alice@home", chosenPassword); err != nil {
				t.Errorf("signing in with it = %v", err)
			}
		})
	}
}

// TestALostPhoneWithARecoveryCodeLeft: the admin took the authenticator app alone, so the
// way back asks for the code, by mail and by a temporary password, also while nobody has
// to have a second factor. Whoever has only the mailbox gets no further.
func TestALostPhoneWithARecoveryCodeLeft(t *testing.T) {
	t.Parallel()
	for name, r := range map[string]account.Rules{"by_mail": linkRules(), "by_a_temporary_password": {HTTPSOrigin: testHTTPSOrigin}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newLinkWorld(t, r)
			sealTOTP(t, w.mem, w.sealer, w.alice)
			storeKnownRecoveryCode(t, w.sfFixture, w.alice)
			back, err := w.lose(t, account.Lost{TOTP: true})
			if err != nil {
				t.Fatalf("RemoveFactors = %v", err)
			}
			var p *account.Pending
			if back.Mail != "" {
				p = w.open(t, w.linkIn(t), account.NextSecondFactor, access.MethodRecoveryCode)
			} else {
				out, err := w.step1(t.Context(), localClient, "alice@home", back.Temporary.Password.Reveal())
				p = pending(t, out, err, account.NextSecondFactor, access.MethodRecoveryCode)
			}
			out, err := w.svc.SignInWithRecoveryCode(t.Context(), localClient, p.Ticket, knownRecoveryCode)
			pending(t, out, err, account.NextSetCredential, access.MethodPassword, access.MethodPasskey)
		})
	}
}

// TestTheWayBackNeedsRoom: where the mail that opens the way back finds no room, nothing
// is taken away, and the admin tries again. Mail that an owner switched off a moment ago
// is no way back: then it is a temporary password.
func TestTheWayBackNeedsRoom(t *testing.T) {
	t.Parallel()
	w := newLinkWorld(t, linkRules())
	sealTOTP(t, w.mem, w.sealer, w.alice)
	w.post.refuse = errors.New("full")
	if back, err := w.lose(t, account.Lost{TOTP: true}); !errors.Is(err, account.ErrMailBusy) {
		t.Fatalf("with no room = %+v, %v; want ErrMailBusy", back, err)
	}
	if _, found := totpRecord(t, w.mem, w.alice.ID); !found {
		t.Error("the authenticator app is gone, and nothing opens the way back")
	}
	if _, err := w.step1(t.Context(), clientAt(70), "alice@home", goodPassword); err != nil {
		t.Errorf("her password = %v, want it untouched", err)
	}
	w.post.refuse = nil
	w.post.onHold = func() { w.set(account.Rules{HTTPSOrigin: testHTTPSOrigin}) }
	if back, err := w.lose(t, account.Lost{TOTP: true}); err != nil || back.Mail != "" || back.Temporary.Password.IsZero() {
		t.Errorf("with mail switched off meanwhile = %+v, %v; want a temporary password", back, err)
	}
}

// TestALostPasskey: whoever had a passkey alone gets a link and never a temporary
// password, and the list says who has no way in until they have used it.
func TestALostPasskey(t *testing.T) {
	t.Parallel()
	w := newLinkWorld(t, linkRules())
	w.enrol(t, w.alice, accesstest.NewPasskeyDevice(t))
	w.enrol(t, w.alice, accesstest.NewPasskeyDevice(t))
	w.change(t, w.alice, func(u *access.User) { u.PasswordHash = access.Hash{} })
	keys := w.alices(t)

	var pe *account.PolicyError
	if _, err := w.svc.GiveTemporaryPassword(t.Context(), w.giver(t), w.alice.ID); !errors.As(err, &pe) || pe.Reason != account.ReasonLinkOnly {
		t.Errorf("a temporary password for her = %v, want link_only", err)
	}
	if _, err := w.lose(t, account.Lost{Passkeys: []int64{keys[0].ID, 4711}}); !errors.Is(err, account.ErrNotFound) {
		t.Errorf("a passkey that is not hers = %v, want ErrNotFound", err)
	}
	if n := len(w.alices(t)); n != 2 {
		t.Fatalf("after a refusal she has %d passkeys, want both", n)
	}
	if _, err := w.lose(t, account.Lost{}); !errors.Is(err, account.ErrNoChange) {
		t.Errorf("nothing lost, with a way in = %v, want ErrNoChange", err)
	}
	w.notes(t)

	back, err := w.lose(t, account.Lost{Passkeys: []int64{keys[0].ID}})
	if err != nil || back.Mail == "" {
		t.Fatalf("one of two = %+v, %v; want a mail", back, err)
	}
	left := w.alices(t)
	if len(left) != 1 || left[0].ID != keys[1].ID {
		t.Fatalf("she has %d passkeys, want the one she still holds", len(left))
	}
	w.open(t, w.linkIn(t), account.NextSecondFactor, access.MethodPasskey)

	if back, err = w.lose(t, account.Lost{Passkeys: []int64{keys[1].ID}}); err != nil || back.Mail == "" {
		t.Fatalf("the last one = %+v, %v; want a mail", back, err)
	}
	dead := w.linkLetter(t)
	first := dead.Secret
	row := func() account.ListedUser {
		t.Helper()
		all, err := w.svc.Users(t.Context(), w.giver(t))
		if err != nil {
			t.Fatal(err)
		}
		for i := range all {
			if all[i].User.ID == w.alice.ID {
				return all[i]
			}
		}
		t.Fatal("alice is not in the list")
		return account.ListedUser{}
	}
	if got := row(); !got.NoWayIn || got.LinkMail != account.InviteMailWaiting {
		t.Errorf("the list says no way in %v, the mail %q; want true and waiting", got.NoWayIn, got.LinkMail)
	}
	// The mail never came: the same button, with nothing lost, sends another.
	if back, err = w.lose(t, account.Lost{}); err != nil || back.Mail == "" {
		t.Fatalf("once more = %+v, %v; want a mail", back, err)
	}
	dead.Done(errors.New("never came"))
	if got := row(); got.LinkMail != account.InviteMailWaiting {
		t.Errorf("once the mail from before failed the list says %q, want how the one that counts is doing", got.LinkMail)
	}
	second := w.linkIn(t)
	w.requireOver(t, "after another one", first)
	ticket := w.open(t, second, account.NextSetCredential, access.MethodPassword, access.MethodPasskey).Ticket
	if _, err := setPasskey(t, w.sfFixture, localClient, ticket, accesstest.NewPasskeyDevice(t)); err != nil {
		t.Fatalf("a new passkey = %v", err)
	}
	if got := row(); got.NoWayIn || got.LinkMail != "" {
		t.Errorf("afterwards the list says no way in %v, the mail %q; want neither", got.NoWayIn, got.LinkMail)
	}
}

// linkLetter is the letter with a link among those since the last look.
func (w *linkWorld) linkLetter(t *testing.T) account.Letter {
	t.Helper()
	for _, l := range w.notes(t) {
		if l.Kind == account.LetterPasswordLink {
			return l
		}
	}
	t.Fatal("no link was sent")
	return account.Letter{}
}

func (w *linkWorld) linkIn(t *testing.T) masked.Secret { return w.linkLetter(t).Secret }

// TestWhoTakesFactorsAway: the refusals of a temporary password, since either lets the
// admin into the account.
func TestWhoTakesFactorsAway(t *testing.T) {
	t.Parallel()
	w := newLinkWorld(t, linkRules())
	sealTOTP(t, w.mem, w.sealer, w.alice)
	bob := passwordUser(t, w.mem, w.hasher, "bob@home", goodPassword)
	lost := account.Lost{TOTP: true}
	if _, err := w.svc.RemoveFactors(t.Context(), w.sessionPrincipal(t, bob, w.now()), w.alice.ID, lost); err == nil {
		t.Error("somebody who manages nobody took alice's authenticator app away")
	}
	old := w.sessionPrincipalAt(t, storedUser(t, w.mem, 1), w.now(), w.now().Add(-time.Hour))
	if _, err := w.svc.RemoveFactors(t.Context(), old, w.alice.ID, lost); !errors.Is(err, access.ErrRecentAuthRequired) {
		t.Errorf("an old sign-in = %v, want ErrRecentAuthRequired", err)
	}
	var pe *account.PolicyError
	if _, err := w.svc.RemoveFactors(t.Context(), w.giver(t), 1, lost); !errors.As(err, &pe) || pe.Reason != account.ReasonOutOfBandOnly {
		t.Errorf("an owner = %v, want out_of_band_only", err)
	}
	if _, found := totpRecord(t, w.mem, w.alice.ID); !found {
		t.Error("a refusal took the authenticator app away")
	}
	if _, err := w.lose(t, account.Lost{TOTP: true, RecoveryCode: true}); !errors.Is(err, account.ErrNotFound) {
		t.Errorf("a recovery code she never had = %v, want ErrNotFound", err)
	}
}

// TestFactorsOfAPerson is what the button's page shows.
func TestFactorsOfAPerson(t *testing.T) {
	t.Parallel()
	w := newLinkWorld(t, linkRules())
	w.enrol(t, w.alice, accesstest.NewPasskeyDevice(t))
	sealTOTP(t, w.mem, w.sealer, w.alice)
	got, err := w.svc.Factors(t.Context(), w.giver(t), w.alice.ID)
	if err != nil || !got.TOTP || got.RecoveryCode || len(got.Passkeys) != 1 || got.Passkeys[0].ID != w.alices(t)[0].ID {
		t.Errorf("Factors = %+v, %v; want the authenticator app and one passkey", got, err)
	}
	if _, err := w.svc.Factors(t.Context(), w.giver(t), 4711); !errors.Is(err, account.ErrNotFound) {
		t.Errorf("of nobody = %v, want ErrNotFound", err)
	}
	if _, err := w.svc.Factors(t.Context(), w.sessionPrincipal(t, w.alice, w.now()), w.alice.ID); err == nil {
		t.Error("somebody who manages nobody reads them")
	}
}
