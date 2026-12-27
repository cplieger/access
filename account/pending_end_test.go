package account_test

import (
	"errors"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
)

// TestAWriteTheStoreMayHoldEndsItsPendingSignIns pins storage rule 10 for
// the pending sign-ins a write ends: one that published and then erred or
// panicked may have committed, so it ends them as a confirmed one does,
// and one whose callback failed (rule 5) keeps them. Each row's arm
// names a write only the row's deciding Update makes.
func TestAWriteTheStoreMayHoldEndsItsPendingSignIns(t *testing.T) {
	t.Parallel()
	disabled := false
	rows := []struct {
		name  string
		write string
		setup func(t *testing.T, f *sfFixture) (op func() error, held func() bool)
	}{
		{"an_admin_disable", "UpdateUser", func(t *testing.T, f *sfFixture) (func() error, func() bool) {
			p := f.sessionPrincipal(t, mustOwner(t, f.mem, "root"), time.Now())
			alice := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
			return func() error {
				_, err := f.svc.UpdateUser(t.Context(), p, alice.ID, account.UserChange{Enabled: &disabled})
				return err
			}, pendingSignIn(t, f.svc, alice)
		}},
		{"an_admin_delete", "DeleteUser", func(t *testing.T, f *sfFixture) (func() error, func() bool) {
			p := f.sessionPrincipal(t, mustOwner(t, f.mem, "root"), time.Now())
			alice := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
			return func() error { return f.svc.DeleteUser(t.Context(), p, alice.ID) }, pendingSignIn(t, f.svc, alice)
		}},
		{"an_admin_unlink", "UpdateUser", func(t *testing.T, f *sfFixture) (func() error, func() bool) {
			alice := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
			linkIdentity(t, f.mem, alice, access.OIDCIdentity{Issuer: oidcIssuer, Subject: "alice"})
			return func() error { return f.svc.AdminUnlinkOIDC(t.Context(), socket, alice.ID) }, pendingSignIn(t, f.svc, alice)
		}},
		{"a_second_step", "CreateSession", func(t *testing.T, f *sfFixture) (func() error, func() bool) {
			_, ticket, secret := codeTicket(t, f, clientAt(1))
			return func() error {
				_, err := f.svc.SignInWithCode(t.Context(), clientAt(1), ticket, access.NewSecret(codeNow(secret)))
				return err
			}, func() bool { return live(f, ticket) }
		}},
		{"a_set_credential_step", "CreateSession", func(t *testing.T, f *sfFixture) (func() error, func() bool) {
			_, _, ticket := setCredentialTicket(t, f, localClient, access.MethodPassword, access.MethodPasskey)
			return func() error {
				_, err := f.svc.SetCredentialPassword(t.Context(), localClient, ticket, access.NewSecret(chosenPassword))
				return err
			}, func() bool { return live(f, ticket) }
		}},
	}
	arms := []struct {
		arm    func(fs *faultStore, write string)
		name   string
		ended  bool
		panics bool
	}{
		{name: "callback_failed", arm: (*faultStore).failCall},
		{name: "published_then_erred", arm: (*faultStore).failAfterApplyOf, ended: true},
		{name: "published_then_panicked", arm: (*faultStore).panicAfterApplyOf, ended: true, panics: true},
	}
	for _, row := range rows {
		for _, arm := range arms {
			t.Run(row.name+"/"+arm.name, func(t *testing.T) {
				t.Parallel()
				fs := newFaultStore()
				f := newSF(t, account.Rules{}, pwOptions{options: keyOptions(options{store: fs}, nil)})
				op, held := row.setup(t, f)
				if !held() {
					t.Fatal("the pending sign-in is gone before the write")
				}
				arm.arm(fs, row.write)
				if arm.panics {
					mustPanicInjected(t, func() { _ = op() })
				} else if err := op(); !errors.Is(err, errFault) {
					t.Fatalf("the faulted write = %v, want errFault", err)
				}
				if got := held(); got == arm.ended {
					t.Errorf("after the faulted write the pending sign-in is held %t, want %t", got, !arm.ended)
				}
			})
		}
	}
}
