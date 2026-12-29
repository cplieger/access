package account_test

import (
	"bytes"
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

// afterCustody runs revoke once, at the start of the first Update after
// pk's stored sign count reached dev's: between an assertion's custody
// write and the write that commits what it proved.
func afterCustody(t *testing.T, fs *faultStore, u *access.User, pk access.PasskeyCredential, dev *accesstest.PasskeyDevice, revoke func(ctx context.Context, tx account.Tx) error) *atomic.Bool {
	t.Helper()
	var (
		once sync.Once
		ran  atomic.Bool
	)
	want := dev.SignCount
	fs.onUpdate(func(ctx context.Context, _ int) {
		held, err := fs.mem.PasskeysByUserID(ctx, u.ID)
		if err != nil {
			t.Errorf("PasskeysByUserID: %v", err)
			return
		}
		for i := range held {
			if held[i].ID != pk.ID || held[i].SignCount != want {
				continue
			}
			once.Do(func() {
				if err := fs.mem.Update(ctx, func(tx account.Tx) error { return revoke(ctx, tx) }); err != nil {
					t.Errorf("revoke: %v", err)
				}
				ran.Store(true)
			})
		}
	})
	return &ran
}

// removing deletes pk, as a user's own removal does.
func removing(pk access.PasskeyCredential) func(context.Context, account.Tx) error {
	return func(ctx context.Context, tx account.Tx) error {
		return tx.DeletePasskey(ctx, access.PasskeyRef{ID: pk.ID, UserID: pk.UserID})
	}
}

// TestPasskeyCredentialLiveAtCommit checks that what a verified assertion
// proves is written only while the credential record it verified against is
// still stored for its user under the relying party's ID.
func TestPasskeyCredentialLiveAtCommit(t *testing.T) {
	// WebAuthn Level 3 §7.2: the credential record the assertion verified
	// against is the one its relying party updates.
	t.Parallel()
	t.Run("sign_in_after_recovery", func(t *testing.T) {
		t.Parallel()
		fs := newFaultStore()
		p := newPK(t, pwOptions{store: fs})
		u := passwordUser(t, p.mem, p.hasher, "alice@home", goodPassword)
		dev := accesstest.NewPasskeyDevice(t)
		pk := p.enrol(t, u, dev)
		pc, err := p.svc.PasskeyLoginBegin(t.Context(), localClient)
		if err != nil {
			t.Fatalf("PasskeyLoginBegin: %v", err)
		}
		body := dev.Assert(pc.Options)
		ran := afterCustody(t, fs, u, pk, dev, func(ctx context.Context, tx account.Tx) error {
			if err := removing(pk)(ctx, tx); err != nil {
				return err
			}
			_, err := tx.DeleteUserSessions(ctx, u.ID, "")
			return err
		})
		if _, err := p.svc.PasskeyLoginFinish(t.Context(), localClient, pc.ID, bytes.NewReader(body)); !errors.Is(err, access.ErrUnknownCredential) {
			t.Errorf("a sign-in whose passkey and sessions an admin recovery deleted after its verification = %v, want access.ErrUnknownCredential", err)
		}
		if !ran.Load() {
			t.Fatal("the recovery never ran between the custody write and the session write")
		}
		if n := len(sessionsOf(t, p.mem, u.ID)); n != 0 {
			t.Errorf("%d sessions after the refused sign-in, want none", n)
		}
	})
	t.Run("step_up_after_removal", func(t *testing.T) {
		t.Parallel()
		fs := newFaultStore()
		p := newPK(t, pwOptions{store: fs})
		u := passwordUser(t, p.mem, p.hasher, "alice@home", goodPassword)
		dev := accesstest.NewPasskeyDevice(t)
		pk := p.enrol(t, u, dev)
		pr, _ := p.signedInVia(t, u, access.MethodPassword)
		pc, err := p.svc.StepUpPasskeyBegin(t.Context(), localClient, pr)
		if err != nil {
			t.Fatalf("StepUpPasskeyBegin: %v", err)
		}
		body := dev.Assert(pc.Options)
		ran := afterCustody(t, fs, u, pk, dev, removing(pk))
		if _, err := p.svc.StepUpPasskeyFinish(t.Context(), localClient, pr, pc.ID, bytes.NewReader(body)); !errors.Is(err, access.ErrUnknownCredential) {
			t.Errorf("a step-up whose passkey was removed after its verification = %v, want access.ErrUnknownCredential", err)
		}
		if !ran.Load() {
			t.Fatal("the removal never ran between the custody write and the rotation")
		}
		sess, found, err := p.mem.SessionByHash(t.Context(), pr.SessionTokenHash())
		if err != nil || !found || sess.AuthMethod != access.MethodPassword {
			t.Errorf("the session after the refused step-up = %+v, %t, %v; want it unrotated, still a password session", sess, found, err)
		}
	})
	t.Run("second_step_after_removal", func(t *testing.T) {
		t.Parallel()
		fs := newFaultStore()
		f := newSF(t, account.Rules{RequireSecondFactor: true, HTTPSOrigin: testHTTPSOrigin}, pwOptions{store: fs})
		u := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
		dev := accesstest.NewPasskeyDevice(t)
		pk := f.enrol(t, u, dev)
		before := len(sessionsOf(t, f.mem, u.ID))
		out, err := f.step1(t.Context(), clientAt(1), "alice@home", goodPassword)
		ticket := pending(t, out, err, account.NextSecondFactor, access.MethodPasskey, access.MethodRecoveryCode).Ticket
		pc, err := f.svc.SecondFactorPasskeyBegin(t.Context(), clientAt(1), ticket)
		if err != nil {
			t.Fatalf("SecondFactorPasskeyBegin: %v", err)
		}
		body := dev.Assert(pc.Options)
		ran := afterCustody(t, fs, u, pk, dev, removing(pk))
		if _, err := f.svc.SecondFactorPasskeyFinish(t.Context(), clientAt(1), pc.ID, bytes.NewReader(body)); !errors.Is(err, access.ErrUnknownCredential) {
			t.Errorf("a second step whose passkey was removed after its verification = %v, want access.ErrUnknownCredential", err)
		}
		if !ran.Load() {
			t.Fatal("the removal never ran between the custody write and the session write")
		}
		if n := len(sessionsOf(t, f.mem, u.ID)); n != before {
			t.Errorf("%d sessions after the refused second step, want %d", n, before)
		}
	})
	t.Run("record_under_another_rp_id", func(t *testing.T) {
		t.Parallel()
		p := newPK(t, pwOptions{})
		u := passwordUser(t, p.mem, p.hasher, "alice@home", goodPassword)
		dev := accesstest.NewPasskeyDevice(t)
		pk := p.enrol(t, u, dev)
		moved := pk
		moved.ID, moved.RPID = 0, foreignRP
		if err := p.mem.Update(t.Context(), func(tx account.Tx) error {
			if err := removing(pk)(t.Context(), tx); err != nil {
				return err
			}
			return tx.CreatePasskey(t.Context(), &moved)
		}); err != nil {
			t.Fatalf("moving the record: %v", err)
		}
		before := len(sessionsOf(t, p.mem, u.ID))
		if _, err := p.signIn(t.Context(), t, localClient, dev); !errors.Is(err, access.ErrUnknownCredential) {
			t.Errorf("a sign-in with a record stored under another relying party's ID = %v, want access.ErrUnknownCredential", err)
		}
		if n := len(sessionsOf(t, p.mem, u.ID)); n != before {
			t.Errorf("%d sessions after the refused sign-in, want %d", n, before)
		}
	})
}

// factorUser is alice with a password, a TOTP record, the recovery code
// whose hash is recovery and the passkey dev, on a fresh session pr, with a
// step-up ceremony begun on pr and dev's answer to it.
type factorUser struct {
	u        *access.User
	dev      *accesstest.PasskeyDevice
	ceremony string
	answer   []byte
	pr       access.Principal
	pk       access.PasskeyCredential
	recovery access.Hash
	totp     []byte // the enrolled TOTP secret
}

func newFactorUser(t *testing.T, f *sfFixture) *factorUser {
	t.Helper()
	fu := &factorUser{u: passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword), dev: accesstest.NewPasskeyDevice(t)}
	setup, _ := f.signedInVia(t, fu.u, access.MethodPassword)
	secret := enrolTOTP(t, f, setup)
	fu.totp = secret
	fu.pr, _ = f.signedInVia(t, fu.u, access.MethodPassword)
	pc, err := f.svc.PasskeyRegisterBegin(t.Context(), clientAt(1), fu.pr, account.ProofCode(codeAt(secret, f.nextStep())))
	if err != nil {
		t.Fatalf("PasskeyRegisterBegin: %v", err)
	}
	reg, err := f.svc.PasskeyRegisterFinish(t.Context(), fu.pr, pc.ID, bytes.NewReader(fu.dev.Register(pc.Options)))
	if err != nil {
		t.Fatalf("PasskeyRegisterFinish: %v", err)
	}
	fu.pk, fu.pr = reg.Passkey.Credential, f.principal(t, reg.Issued.Token)
	step, err := f.svc.StepUpPasskeyBegin(t.Context(), localClient, fu.pr)
	if err != nil {
		t.Fatalf("StepUpPasskeyBegin: %v", err)
	}
	fu.ceremony, fu.answer = step.ID, fu.dev.Assert(step.Options)
	rc, found, err := f.mem.RecoveryCodeByUserID(t.Context(), fu.u.ID)
	if err != nil || !found {
		t.Fatalf("RecoveryCodeByUserID = %t, %v; want the code the enrolment issued", found, err)
	}
	fu.recovery = rc.Hash
	return fu
}

// proof is fu's passkey proof.
func (fu *factorUser) proof() account.SecondFactorProof {
	return account.ProofPasskey(fu.ceremony, fu.answer)
}

// signCount is fu's passkey's stored sign count.
func (fu *factorUser) signCount(t *testing.T, s account.Store) uint32 {
	t.Helper()
	for _, pk := range passkeysOf(t, s, fu.u.ID) {
		if pk.ID == fu.pk.ID {
			return pk.SignCount
		}
	}
	t.Fatalf("passkey %d is gone", fu.pk.ID)
	return 0
}

// TestFactorWritesRecheckAuthority checks that a write changing a user's
// authenticators commits only under the authority it was begun with: an
// add begun with no proof takes one when a factor was bound meanwhile, and
// a removal, a recovery code's replacement or an enrolment needs the
// enabled user's live session in its own transaction, the passkey proof's
// counter update committing with it.
func TestFactorWritesRecheckAuthority(t *testing.T) {
	// NIST SP 800-63B-4 §4.1.2.1: binding an additional authenticator needs
	// authentication at the lower of the account's highest level and the
	// level the new authenticator serves.
	// WebAuthn Level 3 §7.2: the assertion updates its credential record.
	t.Parallel()
	t.Run("add_after_a_new_factor", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, account.Rules{}, pwOptions{})
		u := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
		pr, _ := f.signedInVia(t, u, access.MethodPassword)
		pc, err := f.svc.PasskeyRegisterBegin(t.Context(), clientAt(1), pr, account.SecondFactorProof{})
		if err != nil {
			t.Fatalf("PasskeyRegisterBegin with no factor held: %v", err)
		}
		enrolTOTP(t, f, pr)
		dev := accesstest.NewPasskeyDevice(t)
		if _, err := f.svc.PasskeyRegisterFinish(t.Context(), pr, pc.ID, bytes.NewReader(dev.Register(pc.Options))); !errors.Is(err, account.ErrSecondFactorProofRequired) {
			t.Errorf("an add begun before TOTP was enrolled = %v, want ErrSecondFactorProofRequired", err)
		}
		if n := len(passkeysOf(t, f.mem, u.ID)); n != 0 {
			t.Errorf("%d passkeys stored, want none", n)
		}
	})
	t.Run("add_with_a_proof", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, account.Rules{}, pwOptions{})
		u := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
		pr, _ := f.signedInVia(t, u, access.MethodPassword)
		secret := enrolTOTP(t, f, pr)
		pc, err := f.svc.PasskeyRegisterBegin(t.Context(), clientAt(1), pr, account.ProofCode(codeAt(secret, f.nextStep())))
		if err != nil {
			t.Fatalf("PasskeyRegisterBegin with a code: %v", err)
		}
		dev := accesstest.NewPasskeyDevice(t)
		if _, err := f.svc.PasskeyRegisterFinish(t.Context(), pr, pc.ID, bytes.NewReader(dev.Register(pc.Options))); err != nil {
			t.Errorf("an add whose begin took the held factor's proof = %v, want it stored", err)
		}
	})
	ops := []struct {
		name string
		run  func(t *testing.T, f *sfFixture, fu *factorUser) error
		kept func(t *testing.T, f *sfFixture, fu *factorUser) bool
	}{
		{name: "remove_totp", run: func(t *testing.T, f *sfFixture, fu *factorUser) error {
			return f.svc.RemoveTOTP(t.Context(), clientAt(1), fu.pr, account.Removal{Proof: fu.proof()})
		}, kept: func(t *testing.T, f *sfFixture, fu *factorUser) bool {
			_, held := totpRecord(t, f.mem, fu.u.ID)
			return held
		}},
		{name: "remove_passkey", run: func(t *testing.T, f *sfFixture, fu *factorUser) error {
			other := addPasskey(t, f.mem, fu.u, rpID)
			return f.svc.RemovePasskey(t.Context(), clientAt(1), fu.pr, other.ID, account.Removal{Proof: fu.proof()})
		}, kept: func(t *testing.T, f *sfFixture, fu *factorUser) bool {
			return len(passkeysOf(t, f.mem, fu.u.ID)) == 2
		}},
		{name: "regenerate_recovery_code", run: func(t *testing.T, f *sfFixture, fu *factorUser) error {
			_, err := f.svc.RegenerateRecoveryCode(t.Context(), clientAt(1), fu.pr, fu.proof())
			return err
		}, kept: func(t *testing.T, f *sfFixture, fu *factorUser) bool {
			rc, found, err := f.mem.RecoveryCodeByUserID(t.Context(), fu.u.ID)
			return err == nil && found && rc.Hash.Equal(fu.recovery)
		}},
		{name: "add_passkey_begin", run: func(t *testing.T, f *sfFixture, fu *factorUser) error {
			_, err := f.svc.PasskeyRegisterBegin(t.Context(), clientAt(1), fu.pr, fu.proof())
			return err
		}, kept: func(*testing.T, *sfFixture, *factorUser) bool { return true }},
	}
	ends := []struct {
		name string
		end  func(t *testing.T, f *sfFixture, fu *factorUser)
	}{
		{name: "revoked", end: func(t *testing.T, f *sfFixture, fu *factorUser) {
			if err := f.mem.DeleteSession(t.Context(), access.SessionRef{ID: fu.pr.SessionID, UserID: fu.u.ID}); err != nil {
				t.Fatalf("DeleteSession: %v", err)
			}
		}},
		{name: "expired", end: func(t *testing.T, f *sfFixture, fu *factorUser) {
			sess := storedSession(t, f.mem, fu.u.ID, fu.pr.SessionID)
			sess.IdleCap = time.Nanosecond
			if err := f.mem.RotateSession(t.Context(), account.Rotation{ID: sess.ID, UserID: sess.UserID, Next: sess}); err != nil {
				t.Fatalf("RotateSession: %v", err)
			}
		}},
		{name: "disabled", end: func(t *testing.T, f *sfFixture, fu *factorUser) {
			cur := storedUser(t, f.mem, fu.u.ID)
			cur.Enabled = false
			if err := f.mem.UpdateUser(t.Context(), cur); err != nil {
				t.Fatalf("UpdateUser: %v", err)
			}
		}},
	}
	for _, op := range ops {
		for _, e := range ends {
			t.Run(op.name+"_"+e.name, func(t *testing.T) {
				t.Parallel()
				f, fu := factorFixture(t, nil)
				count := fu.signCount(t, f.mem)
				e.end(t, f, fu)
				if err := op.run(t, f, fu); !errors.Is(err, account.ErrSessionGone) {
					t.Errorf("%s on a session %s after it was verified = %v, want ErrSessionGone", op.name, e.name, err)
				}
				if !op.kept(t, f, fu) {
					t.Errorf("%s committed on a session %s", op.name, e.name)
				}
				if got := fu.signCount(t, f.mem); got != count {
					t.Errorf("the proof's sign count is %d after the refused write, want %d: its counter update commits only with the write", got, count)
				}
			})
		}
		t.Run(op.name+"_live", func(t *testing.T) {
			t.Parallel()
			f, fu := factorFixture(t, nil)
			if err := op.run(t, f, fu); err != nil {
				t.Fatalf("%s on a live session = %v", op.name, err)
			}
			if got := fu.signCount(t, f.mem); got != fu.dev.SignCount {
				t.Errorf("the proof's sign count is %d after the write, want %d", got, fu.dev.SignCount)
			}
		})
	}
	for _, e := range ends {
		t.Run("add_passkey_finish_"+e.name, func(t *testing.T) {
			t.Parallel()
			f, fu := factorFixture(t, nil)
			pc, err := f.svc.PasskeyRegisterBegin(t.Context(), clientAt(1), fu.pr, fu.proof())
			if err != nil {
				t.Fatalf("PasskeyRegisterBegin: %v", err)
			}
			e.end(t, f, fu)
			body := accesstest.NewPasskeyDevice(t).Register(pc.Options)
			if _, err := f.svc.PasskeyRegisterFinish(t.Context(), fu.pr, pc.ID, bytes.NewReader(body)); !errors.Is(err, account.ErrSessionGone) {
				t.Errorf("an add finished on a session %s after it was verified = %v, want ErrSessionGone", e.name, err)
			}
			if n := len(passkeysOf(t, f.mem, fu.u.ID)); n != 1 {
				t.Errorf("%d passkeys stored after the refused add, want 1", n)
			}
		})
	}
	// The proof's passkey rule is asked in the deciding write, for the user
	// that write reads: the user becomes an admin as that write starts.
	for _, op := range ops {
		t.Run(op.name+"_passkey_refused_for_the_user_the_write_reads", func(t *testing.T) {
			t.Parallel()
			fs := newFaultStore()
			f, fu := factorFixture(t, fs)
			count := fu.signCount(t, f.mem)
			f.set(account.Rules{MethodUsable: refuseAdminPasskeys})
			fs.onUpdate(func(ctx context.Context, _ int) {
				fs.onUpdate(nil)
				admin := storedUser(t, fs.mem, fu.u.ID)
				admin.Rights = adminRights
				if err := fs.mem.UpdateUser(ctx, admin); err != nil {
					t.Errorf("UpdateUser: %v", err)
				}
			})
			if err := op.run(t, f, fu); !errors.Is(err, account.ErrPasskeysUnavailable) || errors.Is(err, access.ErrAuthBackend) {
				t.Errorf("%s with the user made an admin as its write starts = %v, want ErrPasskeysUnavailable", op.name, err)
			}
			if !op.kept(t, f, fu) {
				t.Errorf("%s committed for a user the rules refuse the passkey", op.name)
			}
			if got := fu.signCount(t, f.mem); got != count {
				t.Errorf("the proof's sign count is %d after the refused write, want %d", got, count)
			}
		})
	}
	t.Run("proof_credential_removed", func(t *testing.T) {
		t.Parallel()
		fs := newFaultStore()
		f, fu := factorFixture(t, fs)
		var once sync.Once
		fs.onUpdate(func(ctx context.Context, _ int) {
			once.Do(func() {
				if err := fs.mem.Update(ctx, func(tx account.Tx) error { return removing(fu.pk)(ctx, tx) }); err != nil {
					t.Errorf("removing the proof's passkey: %v", err)
				}
			})
		})
		if err := f.svc.RemoveTOTP(t.Context(), clientAt(1), fu.pr, account.Removal{Proof: fu.proof()}); !errors.Is(err, access.ErrUnknownCredential) {
			t.Errorf("a removal whose proof's passkey was removed after its verification = %v, want access.ErrUnknownCredential", err)
		}
		if _, held := totpRecord(t, f.mem, fu.u.ID); !held {
			t.Error("the TOTP record went on a proof whose passkey was removed")
		}
	})
	t.Run("totp_enrolment_revoked", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, account.Rules{}, pwOptions{})
		u := passwordUser(t, f.mem, f.hasher, "alice@home", goodPassword)
		pr, _ := f.signedInVia(t, u, access.MethodPassword)
		e, err := f.svc.BeginTOTP(t.Context(), account.Client{}, pr)
		if err != nil {
			t.Fatalf("BeginTOTP: %v", err)
		}
		if err := f.mem.DeleteSession(t.Context(), access.SessionRef{ID: pr.SessionID, UserID: u.ID}); err != nil {
			t.Fatalf("DeleteSession: %v", err)
		}
		if _, err := f.svc.FinishTOTP(t.Context(), clientAt(1), pr, account.TOTPFinish{Ticket: e.Ticket, Code: codeNow(secretOf(t, e))}); !errors.Is(err, account.ErrSessionGone) {
			t.Errorf("an enrolment finished on a revoked session = %v, want ErrSessionGone", err)
		}
		if _, held := totpRecord(t, f.mem, u.ID); held {
			t.Error("the enrolment stored a TOTP record on a revoked session")
		}
	})
}

// factorFixture is an sfFixture over fs, when set, with a factorUser.
func factorFixture(t *testing.T, fs *faultStore) (*sfFixture, *factorUser) {
	t.Helper()
	f := newSF(t, account.Rules{}, pwOptions{store: fs})
	return f, newFactorUser(t, f)
}

// TestWrongSessionFinishSpends checks that a ceremony begun on session A
// and finished on session B of the same user is refused and spent: A must
// begin again, and nothing is stored, asserted or rotated.
func TestWrongSessionFinishSpends(t *testing.T) {
	// WebAuthn Level 3 §13.4.3 (a challenge is used once).
	t.Parallel()
	t.Run("add_passkey", func(t *testing.T) {
		t.Parallel()
		p := newPK(t, pwOptions{})
		u := passwordUser(t, p.mem, p.hasher, "alice@home", goodPassword)
		a, _ := p.signedInVia(t, u, access.MethodPassword)
		b, _ := p.signedInVia(t, u, access.MethodPassword)
		pc, err := p.svc.PasskeyRegisterBegin(t.Context(), localClient, a, account.SecondFactorProof{})
		if err != nil {
			t.Fatalf("PasskeyRegisterBegin: %v", err)
		}
		body := accesstest.NewPasskeyDevice(t).Register(pc.Options)
		if _, err := p.svc.PasskeyRegisterFinish(t.Context(), b, pc.ID, bytes.NewReader(body)); !errors.Is(err, access.ErrCeremonyInvalid) {
			t.Errorf("A's add finished on B = %v, want access.ErrCeremonyInvalid", err)
		}
		if _, err := p.svc.PasskeyRegisterFinish(t.Context(), a, pc.ID, bytes.NewReader(body)); !errors.Is(err, access.ErrCeremonyInvalid) {
			t.Errorf("A's add finished on A after B's attempt = %v, want access.ErrCeremonyInvalid: the ceremony is spent", err)
		}
		if n := len(passkeysOf(t, p.mem, u.ID)); n != 0 {
			t.Errorf("%d passkeys stored, want none", n)
		}
	})
	t.Run("step_up", func(t *testing.T) {
		t.Parallel()
		p := newPK(t, pwOptions{})
		u := passwordUser(t, p.mem, p.hasher, "alice@home", goodPassword)
		dev := accesstest.NewPasskeyDevice(t)
		p.enrol(t, u, dev)
		a, _ := p.signedInVia(t, u, access.MethodPassword)
		b, _ := p.signedInVia(t, u, access.MethodPassword)
		pc, err := p.svc.StepUpPasskeyBegin(t.Context(), localClient, a)
		if err != nil {
			t.Fatalf("StepUpPasskeyBegin: %v", err)
		}
		body := dev.Assert(pc.Options)
		count := passkeysOf(t, p.mem, u.ID)[0].SignCount
		if _, err := p.svc.StepUpPasskeyFinish(t.Context(), localClient, b, pc.ID, bytes.NewReader(body)); !errors.Is(err, access.ErrCeremonyInvalid) {
			t.Errorf("A's step-up finished on B = %v, want access.ErrCeremonyInvalid", err)
		}
		if _, err := p.svc.StepUpPasskeyFinish(t.Context(), localClient, a, pc.ID, bytes.NewReader(body)); !errors.Is(err, access.ErrCeremonyInvalid) {
			t.Errorf("A's step-up finished on A after B's attempt = %v, want access.ErrCeremonyInvalid: the ceremony is spent", err)
		}
		if got := passkeysOf(t, p.mem, u.ID)[0].SignCount; got != count {
			t.Errorf("sign count %d after the refused finishes, want %d: nothing was asserted", got, count)
		}
		for _, pr := range []access.Principal{a, b} {
			if sess, found, err := p.mem.SessionByHash(t.Context(), pr.SessionTokenHash()); err != nil || !found || sess.AuthMethod != access.MethodPassword {
				t.Errorf("session %s = %+v, %t, %v; want it unrotated", pr.SessionID, sess, found, err)
			}
		}
	})
	t.Run("proof", func(t *testing.T) {
		t.Parallel()
		f, fu := factorFixture(t, nil)
		b, _ := f.signedInVia(t, fu.u, access.MethodPassword)
		if err := f.svc.RemoveTOTP(t.Context(), clientAt(1), b, account.Removal{Proof: fu.proof()}); !errors.Is(err, access.ErrCeremonyInvalid) {
			t.Errorf("A's step-up sent as B's proof = %v, want access.ErrCeremonyInvalid", err)
		}
		if err := f.svc.RemoveTOTP(t.Context(), clientAt(1), fu.pr, account.Removal{Proof: fu.proof()}); !errors.Is(err, access.ErrCeremonyInvalid) {
			t.Errorf("A's step-up sent as A's proof after B's attempt = %v, want access.ErrCeremonyInvalid: the ceremony is spent", err)
		}
		if _, held := totpRecord(t, f.mem, fu.u.ID); !held {
			t.Error("the TOTP record is gone after two refused removals")
		}
	})
}
