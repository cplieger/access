package account_test

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
)

// withdrawEvents is the temporary_password_withdrawn events f recorded.
func withdrawEvents(f *sfFixture) []account.Event {
	return eventsOf(f.events, account.EventTemporaryPasswordWithdrawn)
}

// TestWithdrawTemporaryPassword checks an out-of-band withdrawal (the
// standard's rules 6.4 and 6.7: the temporary password is the admin
// channel's grant and is used once): the secret no longer signs in, the
// entry names the channel, the admin list shows none, and a second
// withdrawal is ErrNotFound writing nothing.
func TestWithdrawTemporaryPassword(t *testing.T) {
	t.Parallel()
	f := newSF(t, account.Rules{}, pwOptions{})
	mustOwner(t, f.mem, "root")
	alice := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
	temp := issueTemp(t, f, socket, alice)
	if err := f.svc.WithdrawTemporaryPassword(t.Context(), socket, alice.ID); err != nil {
		t.Fatalf("WithdrawTemporaryPassword = %v", err)
	}
	if _, found := tempRecord(t, f.mem, alice.ID); found {
		t.Error("the withdrawal kept the record")
	}
	want := []account.Event{{Kind: account.EventTemporaryPasswordWithdrawn, UserID: alice.ID, Actor: account.EventActorOf(socket)}}
	if got := withdrawEvents(f); len(got) != 1 || got[0].UserID != want[0].UserID || got[0].Actor != want[0].Actor {
		t.Errorf("temporary_password_withdrawn = %+v, want %+v", got, want)
	}
	if _, err := f.step1(t.Context(), localClient, "alice", temp); !errors.Is(err, account.ErrInvalidCredentials) {
		t.Errorf("the withdrawn secret at sign-in = %v, want ErrInvalidCredentials", err)
	}
	if n := len(usedEvents(f)); n != 0 {
		t.Errorf("%d temporary_password_used entries, want none", n)
	}
	mark := len(f.events.all())
	if err := f.svc.WithdrawTemporaryPassword(t.Context(), socket, alice.ID); !errors.Is(err, account.ErrNotFound) {
		t.Errorf("a second withdrawal = %v, want ErrNotFound", err)
	}
	if n := len(f.events.all()) - mark; n != 0 {
		t.Errorf("the refused withdrawal journalled %d entries", n)
	}
}

// TestWithdrawEndsSignInInFlight checks the withdrawal against a sign-in
// whose secret verified before it and whose write runs after: the write
// re-reads the record, so the sign-in opens no step and spends nothing.
func TestWithdrawEndsSignInInFlight(t *testing.T) {
	t.Parallel()
	var hook armed
	f := newSF(t, account.Rules{}, pwOptions{hooks: account.Hooks{AfterVerify: hook.hook}})
	mustOwner(t, f.mem, "root")
	alice := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
	temp := issueTemp(t, f, socket, alice)
	hook.arm(func(ctx context.Context) {
		hook.disarm()
		if err := f.svc.WithdrawTemporaryPassword(context.WithoutCancel(ctx), socket, alice.ID); err != nil {
			t.Errorf("WithdrawTemporaryPassword during the sign-in = %v", err)
		}
	})
	out, err := f.step1(t.Context(), localClient, "alice", temp)
	if !errors.Is(err, account.ErrInvalidCredentials) || out.Pending != nil {
		t.Fatalf("a sign-in verified before the withdrawal = %+v, %v; want ErrInvalidCredentials", out, err)
	}
	if n := len(usedEvents(f)); n != 0 {
		t.Errorf("%d temporary_password_used entries, want none", n)
	}
	if n := len(withdrawEvents(f)); n != 1 {
		t.Errorf("%d temporary_password_withdrawn entries, want 1", n)
	}
}

// TestWithdrawEndsOpenedStep checks the grant end to end (RFC 6749 sec.
// 10.5, a grant is single use; OWASP Forgot Password Cheat Sheet, a
// revoked reset voids every outstanding one): a set-credential step the
// secret opened before the withdrawal finishes nothing after it, a copy of
// its request already under way included, and the grant is then held no
// more.
func TestWithdrawEndsOpenedStep(t *testing.T) {
	t.Parallel()
	t.Run("ticket", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, account.Rules{}, pwOptions{})
		mustOwner(t, f.mem, "root")
		alice := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
		ticket := recoveryOf(t, f, alice)
		if err := f.svc.WithdrawTemporaryPassword(t.Context(), socket, alice.ID); err != nil {
			t.Fatalf("withdrawing a spent secret whose step is open = %v", err)
		}
		if err := f.svc.WithdrawTemporaryPassword(t.Context(), socket, alice.ID); !errors.Is(err, account.ErrNotFound) {
			t.Errorf("a second withdrawal = %v, want ErrNotFound", err)
		}
		_, err := f.svc.SetCredentialPassword(t.Context(), localClient, ticket, access.NewSecret(chosenPassword))
		requireEnded(t, f, err, alice, 0)
		if n := len(withdrawEvents(f)); n != 1 {
			t.Errorf("%d temporary_password_withdrawn entries, want 1", n)
		}
	})
	t.Run("request_under_way", func(t *testing.T) {
		t.Parallel()
		f, h := heldFixture(t, account.Rules{}, nil)
		mustOwner(t, f.mem, "root")
		alice := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
		resume := copied(t, f, h, recoveryOf(t, f, alice))
		if err := f.svc.WithdrawTemporaryPassword(t.Context(), socket, alice.ID); err != nil {
			t.Fatalf("WithdrawTemporaryPassword = %v", err)
		}
		requireEnded(t, f, resume(), alice, 0)
	})
	t.Run("step_finished", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, account.Rules{}, pwOptions{})
		mustOwner(t, f.mem, "root")
		alice := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
		out, err := f.svc.SetCredentialPassword(t.Context(), localClient, recoveryOf(t, f, alice), access.NewSecret(chosenPassword))
		requireCredentialSet(t, f, out, err, alice.ID)
		if err := f.svc.WithdrawTemporaryPassword(t.Context(), socket, alice.ID); !errors.Is(err, account.ErrNotFound) {
			t.Errorf("withdrawing a finished grant = %v, want ErrNotFound", err)
		}
		if _, err := f.login(t.Context(), localClient, "alice", chosenPassword); err != nil {
			t.Errorf("the chosen password after the refused withdrawal = %v", err)
		}
	})
}

// TestWithdrawNotFound checks the answers that write nothing: an expired
// record, which the admin list shows as none, and an unknown user.
func TestWithdrawNotFound(t *testing.T) {
	t.Parallel()
	f := newSF(t, account.Rules{}, pwOptions{})
	mustOwner(t, f.mem, "root")
	alice := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
	past := time.Now().Add(-time.Minute)
	rec := access.TemporaryPassword{UserID: alice.ID, Hash: access.NewHash("x"), CreatedAt: past.Add(-time.Hour), ExpiresAt: past}
	if err := f.mem.SetTemporaryPassword(t.Context(), rec); err != nil {
		t.Fatalf("SetTemporaryPassword: %v", err)
	}
	for name, id := range map[string]int64{"expired": alice.ID, "unknown_user": alice.ID + 1000} {
		if err := f.svc.WithdrawTemporaryPassword(t.Context(), socket, id); !errors.Is(err, account.ErrNotFound) {
			t.Errorf("%s = %v, want ErrNotFound", name, err)
		}
	}
	if _, found := tempRecord(t, f.mem, alice.ID); !found {
		t.Error("a refused withdrawal deleted the expired record")
	}
	if n := len(withdrawEvents(f)); n != 0 {
		t.Errorf("%d temporary_password_withdrawn entries, want none", n)
	}
}

// TestWithdrawKeepsOwnerBreakGlass checks the standard's rule 1.4 as
// ResetSecondFactor applies it: an owner whose only break-glass path is the
// live temporary password keeps it (ErrOwnerNeedsBreakGlass, matching
// ErrLastMethod, nothing written), and an owner with a password that signs
// in has it withdrawn.
func TestWithdrawKeepsOwnerBreakGlass(t *testing.T) {
	t.Parallel()
	f := newSF(t, account.Rules{}, pwOptions{})
	bare := mustOwner(t, f.mem, "bare")
	issueTemp(t, f, socket, bare)
	mark := len(f.events.all())
	err := f.svc.WithdrawTemporaryPassword(t.Context(), socket, bare.ID)
	if !errors.Is(err, account.ErrOwnerNeedsBreakGlass) || !errors.Is(err, account.ErrLastMethod) {
		t.Errorf("withdrawing the owner's only path = %v, want ErrOwnerNeedsBreakGlass", err)
	}
	if _, found := tempRecord(t, f.mem, bare.ID); !found {
		t.Error("the refused withdrawal deleted the owner's record")
	}
	if got := kinds(f.events.all()[mark:]); len(got) != 0 {
		t.Errorf("the refused withdrawal journalled %v", got)
	}
	root := passwordUser(t, f.mem, f.hasher, "root", goodPassword)
	root.Role, root.Owner = access.RoleAdmin, true
	if err := f.mem.UpdateUser(t.Context(), root); err != nil {
		t.Fatalf("UpdateUser(root): %v", err)
	}
	now := time.Now()
	if err := f.mem.SetTemporaryPassword(t.Context(), access.TemporaryPassword{UserID: root.ID, Hash: access.NewHash("x"), CreatedAt: now, ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatalf("SetTemporaryPassword: %v", err)
	}
	if err := f.svc.WithdrawTemporaryPassword(t.Context(), socket, root.ID); err != nil {
		t.Errorf("withdrawing from an owner whose password signs in = %v", err)
	}
	if got := withdrawEvents(f); !slices.ContainsFunc(got, func(ev account.Event) bool { return ev.UserID == root.ID }) {
		t.Errorf("temporary_password_withdrawn = %+v, want one for root", got)
	}
}
