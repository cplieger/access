package account_test

import (
	"bytes"
	"errors"
	"fmt"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/accesstest/fixturestore"
	"github.com/cplieger/access/account"
)

// docs/configuration.md, the Registration row: the first account is setup's
// owner, so registration opens only once owner setup is done (as Gitea
// serves no sign-up route until its install step has run, INSTALL_LOCK).
func TestRegistrationNeedsOwnerSetup(t *testing.T) {
	t.Parallel()
	modes := []account.RegistrationMode{account.RegistrationOpen, account.RegistrationApproval}
	for _, mode := range modes {
		for _, rule := range []bool{false, true} {
			t.Run(fmt.Sprintf("empty_store_%s_rule_%t", mode, rule), func(t *testing.T) {
				t.Parallel()
				f := newSF(t, regRules(mode, rule), pwOptions{})
				if _, err := f.svc.RegisterPassword(t.Context(), localClient, newcomer("newcomer")); !errors.Is(err, account.ErrRegistrationClosed) {
					t.Errorf("RegisterPassword before setup = %v, want ErrRegistrationClosed", err)
				}
				if _, err := f.svc.RegisterPasskeyBegin(t.Context(), localClient, account.RegistrationPasskey{Username: "newcomer", Origin: f.origin}); !errors.Is(err, account.ErrRegistrationClosed) {
					t.Errorf("RegisterPasskeyBegin before setup = %v, want ErrRegistrationClosed", err)
				}
				requireNoUsers(t, f.mem)
				for _, c := range []account.Client{localClient, plainClientOf()} {
					st, err := f.svc.State(t.Context(), c)
					if err != nil || !st.SetupRequired || st.Registration != account.RegistrationOff {
						t.Errorf("State (secure %t) = setup %t, registration %v, %v; want setup required and registration off", c.Secure, st.SetupRequired, st.Registration, err)
					}
				}
			})
		}
	}
	// A passkey registration's finish and a password registration draft's
	// finish re-read the store in their Update: one begun beside an owner
	// creates nothing once the store holds no user.
	t.Run("passkey_finish_after_store_emptied", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, regRules(account.RegistrationOpen, false), pwOptions{})
		root := mustOwner(t, f.mem, "root")
		pc, err := f.svc.RegisterPasskeyBegin(t.Context(), localClient, account.RegistrationPasskey{Username: "newcomer", Origin: f.origin})
		if err != nil {
			t.Fatalf("RegisterPasskeyBegin beside an owner = %v", err)
		}
		removeUser(t, f.mem, root.ID)
		if err := finishPasskeyRegistration(t, f, pc); !errors.Is(err, account.ErrRegistrationClosed) {
			t.Errorf("RegisterPasskeyFinish on an empty store = %v, want ErrRegistrationClosed", err)
		}
		requireNoUsers(t, f.mem)
	})
	t.Run("draft_finish_after_store_emptied", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, regRules(account.RegistrationOpen, true), pwOptions{})
		root := mustOwner(t, f.mem, "root")
		out, err := f.svc.RegisterPassword(t.Context(), localClient, newcomer("newcomer"))
		p := pending(t, account.LoginResult{Pending: out.Pending}, err, account.NextEnrol, access.MethodTOTP, access.MethodPasskey)
		removeUser(t, f.mem, root.ID)
		if err := pendingEnrolTOTPRaw(t, f, localClient, p.Ticket); !errors.Is(err, account.ErrRegistrationClosed) {
			t.Errorf("the draft's finish on an empty store = %v, want ErrRegistrationClosed", err)
		}
		requireNoUsers(t, f.mem)
		if live(f, p.Ticket) {
			t.Error("a finish refused as closed kept its ticket")
		}
	})
	// Guard: once setup has created the owner, the configured mode applies.
	for _, mode := range modes {
		t.Run(fmt.Sprintf("after_setup_%s", mode), func(t *testing.T) {
			t.Parallel()
			f := newSF(t, regRules(mode, false), pwOptions{})
			if _, err := completed(f.svc.SetupWithPassword(t.Context(), localClient, setupIn("owner"))); err != nil {
				t.Fatalf("SetupWithPassword = %v", err)
			}
			if st, err := f.svc.State(t.Context(), localClient); err != nil || st.SetupRequired || st.Registration != mode {
				t.Errorf("State after setup = setup %t, registration %v, %v; want %v", st.SetupRequired, st.Registration, err, mode)
			}
			out, err := f.svc.RegisterPassword(t.Context(), localClient, newcomer("newcomer"))
			if err != nil || (out.SignedIn.User == nil && out.Waiting == nil) {
				t.Errorf("RegisterPassword after setup = %+v, %v; want the account", out, err)
			}
		})
	}
}

// removeUser deletes the user id from s.
func removeUser(t *testing.T, s *fixturestore.Store, id int64) {
	t.Helper()
	if err := s.DeleteUser(t.Context(), id); err != nil {
		t.Fatalf("DeleteUser: %v", err)
	}
}

// finishPasskeyRegistration answers pc's finish with a fresh device's
// registration.
func finishPasskeyRegistration(t *testing.T, f *sfFixture, pc account.PendingCeremony) error {
	t.Helper()
	body := accesstest.NewPasskeyDevice(t).Register(pc.Options)
	_, err := f.svc.RegisterPasskeyFinish(t.Context(), localClient, pc.ID, bytes.NewReader(body))
	return err
}
