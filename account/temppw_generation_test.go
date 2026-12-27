package account_test

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
)

// heldHasher holds the first Hash after arm until its gate is released, so
// a test changes the store while a request sits between its ticket read and
// its Update.
type heldHasher struct {
	inner account.Hashing
	gate  atomic.Pointer[hashGate]
}

type hashGate struct {
	entered, release chan struct{}
	once             sync.Once
}

func (g *hashGate) open() { g.once.Do(func() { close(g.release) }) }

func (h *heldHasher) Hash(ctx context.Context, password string) (access.Hash, error) {
	if g := h.gate.Swap(nil); g != nil {
		close(g.entered)
		<-g.release
	}
	return h.inner.Hash(ctx, password)
}

// HashAnonymous passes through: the flows these tests hold hash in the
// protected share.
func (h *heldHasher) HashAnonymous(ctx context.Context, password string) (access.Hash, error) {
	return h.inner.HashAnonymous(ctx, password)
}

func (h *heldHasher) Reserve(ctx context.Context) (account.HashPermit, error) {
	return h.inner.Reserve(ctx)
}

func (h *heldHasher) ReserveAnonymous(ctx context.Context) (account.HashPermit, error) {
	return h.inner.ReserveAnonymous(ctx)
}

// heldFixture is newSF over a heldHasher, with edit applied to the Config.
func heldFixture(t *testing.T, r account.Rules, edit func(*account.Config)) (*sfFixture, *heldHasher) {
	t.Helper()
	h := &heldHasher{}
	wrap := func(inner account.Hashing) account.Hashing { h.inner = inner; return h }
	return newSF(t, r, pwOptions{edit: edit, hooks: account.Hooks{WrapHasher: wrap}}), h
}

// copied runs SetCredentialPassword on ticket from a copy taken before its
// hash and holds it there (heldAtHash).
func copied(t *testing.T, f *sfFixture, h *heldHasher, ticket access.Secret) (resume func() error) {
	t.Helper()
	return heldAtHash(t, h, func() error {
		_, err := f.svc.SetCredentialPassword(context.Background(), localClient, ticket, access.NewSecret(chosenPassword))
		return err
	})
}

// heldAtHash runs finish and holds it at its hash; resume lets it reach its
// Update and answers it.
func heldAtHash(t *testing.T, h *heldHasher, finish func() error) (resume func() error) {
	t.Helper()
	g := &hashGate{entered: make(chan struct{}), release: make(chan struct{})}
	h.gate.Store(g)
	done := make(chan error, 1)
	go func() { done <- finish() }()
	t.Cleanup(g.open)
	select {
	case <-g.entered:
	case <-time.After(time.Minute):
		t.Fatal("the finish never reached its hash")
	}
	return func() error {
		g.open()
		return <-done
	}
}

// recoveryOf issues u a temporary password out of band and answers u's
// NextSetCredential ticket over HTTPS, listing password and passkey.
func recoveryOf(t *testing.T, f *sfFixture, u *access.User) access.Secret {
	t.Helper()
	out, err := f.step1(t.Context(), localClient, u.Username, issueTemp(t, f, account.OutOfBand("cli"), u))
	return pending(t, out, err, account.NextSetCredential, access.MethodPassword, access.MethodPasskey).Ticket
}

// requireEnded requires the copied finish to be refused as a ticket gone,
// having written no password: u holds none, and password_set was journalled
// sets times, by the test's own steps.
func requireEnded(t *testing.T, f *sfFixture, err error, u *access.User, sets int) {
	t.Helper()
	if !errors.Is(err, access.ErrTokenInvalid) {
		t.Errorf("the copied ticket's finish = %v, want ErrTokenInvalid", err)
	}
	if got := storedUser(t, f.mem, u.ID); !got.PasswordHash.IsZero() {
		t.Error("the copied ticket's finish wrote a password")
	}
	if got := eventsOf(f.events, account.EventPasswordSet); len(got) != sets {
		t.Errorf("password_set events = %d, want %d", len(got), sets)
	}
}

// TestTicketRecoveryGeneration: a recovery grant is single use
// (RFC 6749 §10.5; OWASP Forgot Password Cheat Sheet), and a recovery or a
// change to the account voids every outstanding one (OWASP, "Account
// Recovery After Suspected Compromise"). A copy of its ticket taken before a
// reissue, SetPassword, or a rights, owner or enabled-state change completes
// nothing, and every finish raises the generation itself.
func TestTicketRecoveryGeneration(t *testing.T) {
	t.Parallel()
	// The reissue's own ticket still finishes after the copy is refused.
	t.Run("reissue", func(t *testing.T) {
		t.Parallel()
		f, h := heldFixture(t, account.Rules{}, nil)
		mustOwner(t, f.mem, "root@home")
		alice := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
		resume := copied(t, f, h, recoveryOf(t, f, alice))
		next := recoveryOf(t, f, alice)
		requireEnded(t, f, resume(), alice, 0)
		out, err := f.svc.SetCredentialPassword(t.Context(), localClient, next, access.NewSecret(chosenPassword))
		requireCredentialSet(t, f, out, err, alice.ID)
	})
	// SetPassword revokes the temporary password; removing that password
	// again leaves the account as the copy found it.
	t.Run("credential_change", func(t *testing.T) {
		t.Parallel()
		f, h := heldFixture(t, account.Rules{}, nil)
		mustOwner(t, f.mem, "root@home")
		alice := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
		dev := accesstest.NewPasskeyDevice(t)
		f.enrol(t, alice, dev)
		resume := copied(t, f, h, recoveryOf(t, f, alice))
		in, err := f.signIn(t.Context(), t, localClient, dev)
		if err != nil {
			t.Fatalf("passkey sign-in = %v", err)
		}
		set, err := f.svc.SetPassword(t.Context(), localClient, f.principal(t, in.Token), access.Secret{}, access.NewSecret(goodPassword))
		if err != nil {
			t.Fatalf("SetPassword = %v", err)
		}
		if _, err := f.svc.RemovePassword(t.Context(), localClient, f.principal(t, set.Issued.Token), access.NewSecret(goodPassword)); err != nil {
			t.Fatalf("RemovePassword = %v", err)
		}
		requireEnded(t, f, resume(), alice, 1)
	})
	// An issue to a user, finished after the user became an admin.
	t.Run("promotion", func(t *testing.T) {
		t.Parallel()
		f, h := heldFixture(t, account.Rules{}, nil)
		root := mustOwner(t, f.mem, "root@home")
		alice := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
		issued, err := f.svc.SetTemporaryPassword(t.Context(), account.OutOfBand("cli"), alice.ID, account.TemporaryPasswordOptions{})
		if err != nil {
			t.Fatalf("SetTemporaryPassword = %v", err)
		}
		out, err := f.step1(t.Context(), localClient, "alice@home", issued.Password.Reveal())
		resume := copied(t, f, h, pending(t, out, err, account.NextSetCredential, access.MethodPassword, access.MethodPasskey).Ticket)
		admin := adminRights
		if _, err := f.svc.UpdateUser(t.Context(), f.sessionPrincipal(t, root, time.Now()), alice.ID, account.UserChange{Rights: &admin}); err != nil {
			t.Fatalf("UpdateUser(rights) = %v", err)
		}
		requireEnded(t, f, resume(), alice, 0)
	})
	// A first second factor enrolled from a known browser, finished after a
	// change that makes every browser a new one for it.
	t.Run("first_enrolment", func(t *testing.T) {
		t.Parallel()
		f, h := heldFixture(t, account.Rules{RequireSecondFactor: true, HTTPSOrigin: testHTTPSOrigin}, nil)
		root := mustOwner(t, f.mem, "root@home")
		alice := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
		c := localClient
		c.Device = f.knownDevice("alice@home")
		out, err := f.step1(t.Context(), c, "alice@home", goodPassword)
		ticket := pending(t, out, err, account.NextEnrol, access.MethodTOTP, access.MethodPasskey).Ticket
		e, err := f.svc.PendingTOTPBegin(t.Context(), c, ticket)
		if err != nil {
			t.Fatalf("PendingTOTPBegin = %v", err)
		}
		resume := heldAtHash(t, h, func() error {
			_, err := f.svc.PendingTOTPFinish(context.Background(), c, ticket, codeNow(secretOf(t, account.TOTPEnrolment{URI: e.URI, Text: e.Text})))
			return err
		})
		admin := adminRights
		if _, err := f.svc.UpdateUser(t.Context(), f.sessionPrincipal(t, root, time.Now()), alice.ID, account.UserChange{Rights: &admin}); err != nil {
			t.Fatalf("UpdateUser(rights) = %v", err)
		}
		if err := resume(); !errors.Is(err, access.ErrTokenInvalid) {
			t.Errorf("a first enrolment finished after a change of rights = %v, want ErrTokenInvalid", err)
		}
		if _, found := totpRecord(t, f.mem, alice.ID); found {
			t.Error("the ended enrolment bound the authenticator app")
		}
	})
	t.Run("owner@home", func(t *testing.T) {
		t.Parallel()
		f, h := heldFixture(t, account.Rules{}, nil)
		mustOwner(t, f.mem, "root@home")
		alice := mustOwner(t, f.mem, "alice@home")
		out, err := f.step1(t.Context(), localClient, "alice@home", issueTemp(t, f, account.OutOfBand("cli"), alice))
		resume := copied(t, f, h, pending(t, out, err, account.NextSetCredential, access.MethodPassword).Ticket)
		if _, err := f.svc.SetOwner(t.Context(), account.OutOfBand("cli"), alice.ID, false); err != nil {
			t.Fatalf("SetOwner = %v", err)
		}
		requireEnded(t, f, resume(), alice, 0)
	})
	t.Run("disable_then_enable", func(t *testing.T) {
		t.Parallel()
		f, h := heldFixture(t, account.Rules{}, nil)
		root := mustOwner(t, f.mem, "root@home")
		alice := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
		resume := copied(t, f, h, recoveryOf(t, f, alice))
		pr := f.sessionPrincipal(t, root, time.Now())
		for _, on := range []bool{false, true} {
			if _, err := f.svc.UpdateUser(t.Context(), pr, alice.ID, account.UserChange{Enabled: &on}); err != nil {
				t.Fatalf("UpdateUser(enabled %t) = %v", on, err)
			}
		}
		requireEnded(t, f, resume(), alice, 0)
	})
	// Password sign-in turned off after the person chose a password: an
	// authenticator app beside it would report an account set up that nobody
	// signs in to, so its begin and its finish refuse. A passkey still signs
	// in, so the same ticket enrols one.
	t.Run("password_sign_in_turned_off", func(t *testing.T) {
		t.Parallel()
		on := account.Rules{RequireSecondFactor: true, HTTPSOrigin: testHTTPSOrigin}
		f := newSF(t, on, pwOptions{})
		mustOwner(t, f.mem, "root@home")
		alice := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
		ticket := staged(t, f, recoveryOf(t, f, alice))
		e, err := f.svc.PendingTOTPBegin(t.Context(), localClient, ticket)
		if err != nil {
			t.Fatalf("PendingTOTPBegin = %v", err)
		}
		on.DisablePasswordLogin = true
		f.set(on)
		_, finishErr := f.svc.PendingTOTPFinish(t.Context(), localClient, ticket, codeNow(secretOf(t, account.TOTPEnrolment{URI: e.URI, Text: e.Text})))
		_, beginErr := f.svc.PendingTOTPBegin(t.Context(), localClient, ticket)
		for step, err := range map[string]error{"finish": finishErr, "begin": beginErr} {
			if !errors.Is(err, access.ErrTokenInvalid) {
				t.Errorf("a TOTP %s beside a password that may not sign in = %v, want ErrTokenInvalid", step, err)
			}
		}
		if _, found := totpRecord(t, f.mem, alice.ID); found || !storedUser(t, f.mem, alice.ID).PasswordHash.IsZero() {
			t.Error("the refused enrolment wrote the authenticator app or the password")
		}
		if _, err := pendingEnrolPasskeyRaw(t, f, localClient, ticket, accesstest.NewPasskeyDevice(t)); err != nil {
			t.Errorf("a passkey enrolled by the same ticket = %v, want it", err)
		}
	})
	// Every finish that completes a temporary password's ticket stores the
	// user's generation raised, the password-setting ones included.
	t.Run("finish_spends", func(t *testing.T) {
		t.Parallel()
		on := account.Rules{RequireSecondFactor: true, HTTPSOrigin: testHTTPSOrigin}
		for _, tc := range []struct {
			name   string
			rules  account.Rules
			finish func(t *testing.T, f *sfFixture, ticket access.Secret) error
		}{
			{"set_password", account.Rules{}, func(t *testing.T, f *sfFixture, ticket access.Secret) error {
				_, err := f.svc.SetCredentialPassword(t.Context(), localClient, ticket, access.NewSecret(chosenPassword))
				return err
			}},
			{"staged_totp", on, func(t *testing.T, f *sfFixture, ticket access.Secret) error {
				return pendingEnrolTOTPRaw(t, f, localClient, staged(t, f, ticket))
			}},
			{"staged_passkey", on, func(t *testing.T, f *sfFixture, ticket access.Secret) error {
				_, err := pendingEnrolPasskeyRaw(t, f, localClient, staged(t, f, ticket), accesstest.NewPasskeyDevice(t))
				return err
			}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				f := newSF(t, tc.rules, pwOptions{})
				mustOwner(t, f.mem, "root@home")
				alice := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
				ticket := recoveryOf(t, f, alice)
				minted := storedUser(t, f.mem, alice.ID).RecoveryGeneration
				if err := tc.finish(t, f, ticket); err != nil {
					t.Fatalf("the finish = %v, want the credential set", err)
				}
				if got := storedUser(t, f.mem, alice.ID).RecoveryGeneration; got <= minted {
					t.Errorf("RecoveryGeneration after the finish = %d, want above %d", got, minted)
				}
			})
		}
	})
}

// staged answers SetCredentialPassword's NextEnrol ticket for ticket under
// Rules.RequireSecondFactor.
func staged(t *testing.T, f *sfFixture, ticket access.Secret) access.Secret {
	t.Helper()
	out, err := f.svc.SetCredentialPassword(t.Context(), localClient, ticket, access.NewSecret(chosenPassword))
	return pending(t, out, err, account.NextEnrol, access.MethodTOTP, access.MethodPasskey).Ticket
}
