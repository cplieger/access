package account_test

import (
	"bytes"
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/webauthn"
)

// fate is what a step left of alice's ticket, of the ticket's passkey
// ceremony and of the TOTP secret PendingTOTPBegin drew for it, in the
// words of docs/configuration.md "Pending sign-ins". newer is the ticket a
// sign-in of alice minted while the step ran, "" when none ran.
type fate struct{ ticket, ceremony, totp, newer string }

// fateWorld is alice's ticket on one route, with its passkey ceremony and,
// where the route has one, its drawn TOTP secret, beside bob's ticket on
// the same Service.
type fateWorld struct {
	f         *sfFixture
	c         account.Client
	alice     *access.User
	ticket    access.Secret
	pc        account.PendingCeremony
	purpose   account.PendingPurpose
	dev       *accesstest.PasskeyDevice // the device respond answers with
	respond   func(account.PendingCeremony) []byte
	secret    []byte                        // the drawn TOTP secret; nil for none
	stored    []byte                        // alice's stored TOTP secret on the second-factor route
	control   access.Secret                 // bob's ticket; zero on a setup draft, beside which no account exists
	token     access.Hash                   // a draft's setup token or invite
	plaintext access.Secret                 // an invite draft's invite
	rp        atomicRP                      // Config.Passkeys' relying party; nil turns passkeys off
	newer     atomic.Pointer[access.Secret] // alice's ticket of signInMeanwhile
	counted   atomic.Pointer[func()]        // runs once, after the next code's count
}

// stepped is a step's answer, with the ticket, ceremony or secret it
// answered in place of the world's; after, when set, checks what the row
// says of a later step once the fate is read.
type stepped struct {
	err    error
	ticket access.Secret
	pc     account.PendingCeremony
	secret []byte
	after  func()
}

// TestTicketFate drives each row of docs/configuration.md "Pending
// sign-ins" through the real steps and checks the row's answer and what is
// left of the ticket, its passkey ceremony and its TOTP secret. Bob's
// ticket on the same Service stays live in every case. A route whose
// ticket can hold no TOTP enrolment reads "none" in that column: its
// begin refuses (TestPendingEnrolment).
func TestTicketFate(t *testing.T) {
	t.Parallel()
	busy := &access.Error{Code: "setup_busy", Status: 409, Detail: "Setup is busy."}
	keep := fate{ticket: "kept", ceremony: "kept", totp: "kept"}
	end := fate{ticket: "ended", ceremony: "ended", totp: "ended"}
	cases := []struct {
		name   string
		world  func(t *testing.T) *fateWorld
		step   func(t *testing.T, w *fateWorld) stepped
		answer func(error) bool
		want   fate
	}{
		{"plain_request", enrolling, func(t *testing.T, w *fateWorld) stepped {
			plain := w.c
			plain.Secure = false
			return w.totpFinish(t, plain, w.secret)
		}, is(access.ErrHTTPSRequired), keep},
		{"request_ends_while_another_step_runs", enrolling, func(t *testing.T, w *fateWorld) stepped {
			release, err := account.HoldTicket(t.Context(), w.f.svc, w.ticket)
			if err != nil {
				t.Fatalf("HoldTicket = %v", err)
			}
			defer release()
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			_, err = w.f.svc.PendingTOTPFinish(ctx, w.c, w.ticket, access.NewSecret(codeAt(w.secret, w.f.now())))
			return stepped{err: err}
		}, is(context.Canceled), keep},
		{"password_sign_in_turned_off", enrolling, func(t *testing.T, w *fateWorld) stepped {
			w.f.set(account.Rules{RequireSecondFactor: true, HTTPSOrigin: testHTTPSOrigin, DisablePasswordLogin: true})
			return w.totpFinish(t, w.c, w.secret)
		}, is(access.ErrTokenInvalid), end},
		{"ticket_at_another_step", enrolling, func(t *testing.T, w *fateWorld) stepped {
			_, err := w.f.svc.SignInWithCode(t.Context(), w.c, w.ticket, access.NewSecret("000000"))
			return stepped{err: err}
		}, is(access.ErrTokenInvalid), keep},
		{"totp_turned_off", enrolling, func(t *testing.T, w *fateWorld) stepped {
			defer w.while(account.Rules{RequireSecondFactor: true, HTTPSOrigin: testHTTPSOrigin, DisableTOTP: true})()
			return w.totpFinish(t, w.c, w.secret)
		}, is(account.ErrTOTPDisabled), keep},
		{"unknown_ceremony", enrolling, func(t *testing.T, w *fateWorld) stepped {
			_, err := w.f.svc.PendingPasskeyFinish(t.Context(), w.c, "unknown", unreadBody{t})
			return stepped{err: err}
		}, is(access.ErrCeremonyInvalid), keep},
		{"ceremony_begun_for_another_step", enrolling, func(t *testing.T, w *fateWorld) stepped {
			_, err := w.f.svc.SecondFactorPasskeyFinish(t.Context(), w.c, w.pc.ID, unreadBody{t})
			return stepped{err: err}
		}, is(access.ErrCeremonyInvalid), keep},
		{"passkeys_off_since_the_begin", enrolling, func(t *testing.T, w *fateWorld) stepped {
			defer w.passkeysOff()()
			_, err := w.f.svc.PendingPasskeyFinish(t.Context(), w.c, w.pc.ID, bytes.NewReader(w.respond(w.pc)))
			return stepped{err: err}
		}, is(account.ErrPasskeysUnavailable), fate{ticket: "kept", ceremony: "spent", totp: "kept"}},
		{"passkeys_refused_since_the_begin", enrolling, func(t *testing.T, w *fateWorld) stepped {
			defer w.refusing(refusePasskeysInUpdate)()
			_, err := w.f.svc.PendingPasskeyFinish(t.Context(), w.c, w.pc.ID, bytes.NewReader(w.respond(w.pc)))
			w.requirePasskeys(t, 0)
			return stepped{err: err}
		}, plainly(account.ErrPasskeysUnavailable), fate{ticket: "kept", ceremony: "spent", totp: "kept"}},
		{"passkeys_refused_for_the_user_as_the_finish_reads_it", enrolling, func(t *testing.T, w *fateWorld) stepped {
			u := storedUser(t, w.f.mem, w.alice.ID)
			u.Role = access.RoleAdmin
			if err := w.f.mem.UpdateUser(t.Context(), u); err != nil {
				t.Fatalf("UpdateUser: %v", err)
			}
			defer w.refusing(refuseAdminPasskeys)()
			_, err := w.f.svc.PendingPasskeyFinish(t.Context(), w.c, w.pc.ID, bytes.NewReader(w.respond(w.pc)))
			w.requirePasskeys(t, 0)
			return stepped{err: err}
		}, plainly(account.ErrPasskeysUnavailable), fate{ticket: "kept", ceremony: "spent", totp: "kept"}},
		{"passkeys_refused_since_the_second_factor_begin", secondFactor, func(t *testing.T, w *fateWorld) stepped {
			before, sessions := w.signCount(t), len(sessionsOf(t, w.f.mem, w.alice.ID))
			defer w.refusing(refusePasskeysInUpdate)()
			_, err := w.f.svc.SecondFactorPasskeyFinish(t.Context(), w.c, w.pc.ID, bytes.NewReader(w.respond(w.pc)))
			if n := len(eventsOf(w.f.events, account.EventSecondFactorFailed)); n != 0 {
				t.Errorf("second_factor_failed entries = %d, want none for a rules refusal", n)
			}
			if n := len(sessionsOf(t, w.f.mem, w.alice.ID)); n != sessions {
				t.Errorf("alice's sessions = %d after %d, want no new one", n, sessions)
			}
			// WebAuthn L3 §7.2: a verified assertion's sign count is recorded.
			if after := w.signCount(t); after <= before {
				t.Errorf("the passkey's sign count = %d after %d, want the verified assertion's recorded", after, before)
			}
			return stepped{err: err}
		}, plainly(account.ErrPasskeysUnavailable), fate{ticket: "kept", ceremony: "spent", totp: "none"}},
		{"passkeys_refused_since_the_set_credential_begin", settingCredential, func(t *testing.T, w *fateWorld) stepped {
			defer w.refusing(refusePasskeysInUpdate)()
			_, err := w.f.svc.SetCredentialPasskeyFinish(t.Context(), w.c, w.pc.ID, bytes.NewReader(w.respond(w.pc)))
			w.requirePasskeys(t, 0)
			return stepped{err: err}
		}, plainly(account.ErrPasskeysUnavailable), fate{ticket: "kept", ceremony: "spent", totp: "none"}},
		{"passkeys_refused_for_the_created_owner", func(t *testing.T) *fateWorld {
			return ownerDraft(t, &fakeOwner{codes: lifecycleCodes})
		}, func(t *testing.T, w *fateWorld) stepped {
			var asked atomic.Int64
			defer w.refusing(func(ctx context.Context, tx account.Tx, u *access.User, m access.Method) bool {
				if refusePasskeysInUpdate(ctx, tx, u, m) {
					return true
				}
				asked.Store(u.ID)
				return false
			})()
			_, err := w.f.svc.PendingPasskeyFinish(t.Context(), w.c, w.pc.ID, bytes.NewReader(w.respond(w.pc)))
			if asked.Load() == 0 {
				t.Error("the finish's write asked MethodUsable about no created account")
			}
			requireUsers(t, w, 0)
			return stepped{err: err}
		}, plainly(account.ErrPasskeysUnavailable), fate{ticket: "kept", ceremony: "spent", totp: "kept"}},
		{"passkeys_refused_for_the_role_the_invite_write_accepts", inviting, func(t *testing.T, w *fateWorld) stepped {
			restoreInvite(t, w.f.mem, w.plaintext, access.RoleAdmin)
			var asked atomic.Int64
			defer w.refusing(func(ctx context.Context, tx account.Tx, u *access.User, m access.Method) bool {
				if refuseAdminPasskeys(ctx, tx, u, m) {
					return true
				}
				asked.Store(u.ID)
				return false
			})()
			_, err := w.f.svc.PendingPasskeyFinish(t.Context(), w.c, w.pc.ID, bytes.NewReader(w.respond(w.pc)))
			if asked.Load() == 0 {
				t.Error("the finish's write asked MethodUsable about no created account")
			}
			requireUsers(t, w, 1)
			if !tokenLive(t, w.f.mem, w.token) {
				t.Error("the refused finish spent the invite")
			}
			return stepped{err: err}
		}, plainly(account.ErrPasskeysUnavailable), fate{ticket: "kept", ceremony: "spent", totp: "kept"}},
		{"passkeys_refused_for_a_draft_holding_a_setup_token", tokenDrafting, func(t *testing.T, w *fateWorld) stepped {
			defer w.refusing(refusePasskeysInUpdate)()
			_, err := w.f.svc.PendingPasskeyFinish(t.Context(), w.c, w.pc.ID, bytes.NewReader(w.respond(w.pc)))
			requireUsers(t, w, 0)
			if !tokenLive(t, w.f.mem, w.token) {
				t.Error("the refused finish spent the setup token")
			}
			return stepped{err: err}
		}, plainly(account.ErrPasskeysUnavailable), fate{ticket: "kept", ceremony: "spent", totp: "kept"}},
		{"passkeys_off_at_a_begin", enrolling, func(t *testing.T, w *fateWorld) stepped {
			defer w.passkeysOff()()
			_, err := w.f.svc.PendingPasskeyBegin(t.Context(), w.c, w.ticket)
			return stepped{err: err}
		}, is(account.ErrPasskeysUnavailable), keep},
		{"passkeys_refused_at_a_begin", enrolling, func(t *testing.T, w *fateWorld) stepped {
			defer w.refusing(refusePasskeys)()
			_, err := w.f.svc.PendingPasskeyBegin(t.Context(), w.c, w.ticket)
			return stepped{err: err}
		}, is(account.ErrPasskeysUnavailable), keep},
		{"passkeys_refused_at_the_second_factor_begin", secondFactor, func(t *testing.T, w *fateWorld) stepped {
			defer w.refusing(refusePasskeys)()
			_, err := w.f.svc.SecondFactorPasskeyBegin(t.Context(), w.c, w.ticket)
			return stepped{err: err}
		}, is(account.ErrPasskeysUnavailable), fate{ticket: "kept", ceremony: "kept", totp: "none"}},
		{"passkeys_refused_at_a_draft_begin", func(t *testing.T) *fateWorld {
			return ownerDraft(t, &fakeOwner{codes: lifecycleCodes})
		}, func(t *testing.T, w *fateWorld) stepped {
			var asked atomic.Bool
			defer w.refusing(func(_ context.Context, tx account.Tx, u *access.User, m access.Method) bool {
				if _, store := tx.(account.Store); m == access.MethodPasskey && store && u.ID == 0 {
					asked.Store(true)
				}
				return m != access.MethodPasskey
			})()
			_, err := w.f.svc.PendingPasskeyBegin(t.Context(), w.c, w.ticket)
			if !asked.Load() {
				t.Error("the begin asked MethodUsable about no would-be account through the Store")
			}
			return stepped{err: err}
		}, is(account.ErrPasskeysUnavailable), keep},
		{"passkeys_refused_at_the_set_credential_begin", settingCredential, func(t *testing.T, w *fateWorld) stepped {
			defer w.refusing(refusePasskeys)()
			_, err := w.f.svc.SetCredentialPasskeyBegin(t.Context(), w.c, w.ticket)
			return stepped{err: err}
		}, is(account.ErrPasskeysUnavailable), fate{ticket: "kept", ceremony: "kept", totp: "none"}},
		{"user_changed_before_a_begin", enrolling, func(t *testing.T, w *fateWorld) stepped {
			w.disable(t)
			_, err := w.f.svc.PendingTOTPBegin(t.Context(), w.c, w.ticket)
			return stepped{err: err}
		}, is(access.ErrTokenInvalid), end},
		{"passkey_begin_succeeds", enrolling, func(t *testing.T, w *fateWorld) stepped {
			pc, err := w.f.svc.PendingPasskeyBegin(t.Context(), w.c, w.ticket)
			return stepped{err: err, pc: pc}
		}, is(nil), fate{ticket: "kept", ceremony: "replaced", totp: "kept"}},
		{"totp_begin_succeeds", enrolling, func(t *testing.T, w *fateWorld) stepped {
			e, err := w.f.svc.PendingTOTPBegin(t.Context(), w.c, w.ticket)
			if err != nil {
				return stepped{err: err}
			}
			return stepped{secret: secretOf(t, account.TOTPEnrolment{Text: e.Text})}
		}, is(nil), fate{ticket: "kept", ceremony: "kept", totp: "replaced"}},
		{"totp_removed_since_step_1", secondFactor, func(t *testing.T, w *fateWorld) stepped {
			if err := w.f.mem.DeleteTOTP(t.Context(), w.alice.ID); err != nil {
				t.Fatalf("DeleteTOTP: %v", err)
			}
			_, err := w.f.svc.SignInWithCode(t.Context(), w.c, w.ticket, access.NewSecret(codeAt(w.stored, w.f.now())))
			return stepped{err: err}
		}, is(access.ErrTokenInvalid), fate{ticket: "ended", ceremony: "ended", totp: "none"}},
		{"wrong_code", secondFactor, func(t *testing.T, w *fateWorld) stepped {
			_, err := w.f.svc.SignInWithCode(t.Context(), w.c, w.ticket, access.NewSecret(wrongCodeAt(w.stored, w.f.now())))
			return stepped{err: err}
		}, reasonIs(account.ReasonCodeInvalid), fate{ticket: "kept", ceremony: "kept", totp: "none"}},
		{"refused_assertion", secondFactor, func(t *testing.T, w *fateWorld) stepped {
			stranger := accesstest.NewPasskeyDevice(t)
			_, err := w.f.svc.SecondFactorPasskeyFinish(t.Context(), w.c, w.pc.ID, bytes.NewReader(stranger.Assert(w.pc.Options)))
			return stepped{err: err}
		}, is(access.ErrUnknownCredential), fate{ticket: "kept", ceremony: "spent", totp: "none"}},
		{"first_refusal_fails_to_journal", journalFails, func(t *testing.T, w *fateWorld) stepped {
			_, err := w.f.svc.SignInWithCode(t.Context(), w.c, w.ticket, access.NewSecret(wrongCodeAt(w.stored, w.f.now())))
			return stepped{err: err, after: func() {
				if _, next := w.f.svc.SignInWithCode(t.Context(), w.c, w.ticket, access.NewSecret(wrongCodeAt(w.stored, w.f.now()))); codeReason(next) != account.ReasonCodeInvalid {
					t.Errorf("the next wrong code = %v, want code_invalid", next)
				}
				if n := len(eventsOf(w.f.events, account.EventSecondFactorFailed)); n != 1 {
					t.Errorf("second_factor_failed entries = %d, want the next refusal's one", n)
				}
			}}
		}, is(errFault), fate{ticket: "kept", ceremony: "kept", totp: "none"}},
		{"second_factor_signs_in", secondFactor, func(t *testing.T, w *fateWorld) stepped {
			w.signInMeanwhile(t)
			out, err := w.f.svc.SignInWithCode(t.Context(), w.c, w.ticket, access.NewSecret(codeAt(w.stored, w.f.now())))
			w.signedIn(t, out.SignedIn, err)
			return stepped{err: err}
		}, is(nil), fate{ticket: "ended", ceremony: "ended", totp: "none", newer: "ended"}},
		{"recovery_code_matches", secondFactor, func(t *testing.T, w *fateWorld) stepped {
			out, err := w.f.svc.SignInWithRecoveryCode(t.Context(), w.c, w.ticket, access.NewSecret(knownRecoveryShown))
			return stepped{err: err, ticket: recovered(t, out, err, access.MethodTOTP, access.MethodPasskey).Ticket}
		}, is(nil), fate{ticket: "replaced", ceremony: "ended", totp: "none"}},
		{"user_disabled_between_the_recovery_count_and_clear", secondFactor, func(t *testing.T, w *fateWorld) stepped {
			disable := func() { w.disable(t) }
			w.counted.Store(&disable)
			_, err := w.f.svc.SignInWithRecoveryCode(t.Context(), w.c, w.ticket, access.NewSecret(knownRecoveryShown))
			ref := account.FailureRef{Name: account.FailureName(w.f.svc, "alice"), Method: access.MethodRecoveryCode}
			if rec, found, readErr := w.f.mem.AuthFailure(t.Context(), ref); readErr != nil || !found || rec.Count != 1 {
				t.Errorf("the recovery code's failure record = %+v, %t, %v; want the count's one failure kept", rec, found, readErr)
			}
			return stepped{err: err}
		}, plainly(access.ErrTokenInvalid), fate{ticket: "ended", ceremony: "ended", totp: "none"}},
		{"passkeys_refused_between_the_recovery_count_and_clear", secondFactor, func(t *testing.T, w *fateWorld) stepped {
			var withdrawn atomic.Bool
			defer w.refusing(func(_ context.Context, _ account.Tx, _ *access.User, m access.Method) bool {
				return m != access.MethodPasskey || !withdrawn.Load()
			})()
			withdraw := func() { withdrawn.Store(true) }
			w.counted.Store(&withdraw)
			out, err := w.f.svc.SignInWithRecoveryCode(t.Context(), w.c, w.ticket, access.NewSecret(knownRecoveryShown))
			return stepped{err: err, ticket: recovered(t, out, err, access.MethodTOTP).Ticket}
		}, is(nil), fate{ticket: "replaced", ceremony: "ended", totp: "none"}},
		{"ticket_ended_while_the_recovery_ran", secondFactor, func(t *testing.T, w *fateWorld) stepped {
			w.signInMeanwhile(t)
			_, err := w.f.svc.SignInWithRecoveryCode(t.Context(), w.c, w.ticket, access.NewSecret(knownRecoveryShown))
			return stepped{err: err}
		}, is(access.ErrTokenInvalid), fate{ticket: "ended", ceremony: "ended", totp: "none", newer: "kept"}},
		{"totp_finish_with_no_secret_drawn", enrollingBare, func(t *testing.T, w *fateWorld) stepped {
			_, err := w.f.svc.PendingTOTPFinish(t.Context(), w.c, w.ticket, access.NewSecret("000000"))
			return stepped{err: err}
		}, is(access.ErrTokenInvalid), fate{ticket: "kept", ceremony: "kept", totp: "none"}},
		{"wrong_enrolment_code", enrolling, func(t *testing.T, w *fateWorld) stepped {
			_, err := w.f.svc.PendingTOTPFinish(t.Context(), w.c, w.ticket, access.NewSecret(wrongCodeAt(w.secret, w.f.now())))
			return stepped{err: err}
		}, reasonIs(account.ReasonCodeInvalid), keep},
		{"totp_bound_since", enrolling, func(t *testing.T, w *fateWorld) stepped {
			storeTOTP(t, w.f.mem, w.alice)
			return w.totpFinish(t, w.c, w.secret)
		}, is(access.ErrTokenInvalid), end},
		// NIST SP 800-63B-4 §4.2.1.1 defines the saved recovery code these
		// rows store. That a code saved since step 1 ends a password's
		// enrolment, decided in the finish's write, is access's own rule.
		{"recovery_code_saved_since_step_1", enrolling, func(t *testing.T, w *fateWorld) stepped {
			storeKnownRecoveryCode(t, w.f, w.alice)
			_, err := w.f.svc.PendingPasskeyFinish(t.Context(), w.c, w.pc.ID, bytes.NewReader(w.respond(w.pc)))
			w.requirePasskeys(t, 0)
			return stepped{err: err}
		}, plainly(access.ErrTokenInvalid), end},
		// Later steps decide at step 1's page and the current state, access's
		// own rule, so a step from a page the relying party refuses decides
		// as one from step 1's page would. A registration's own origin is
		// still checked (WebAuthn L3 §7.1).
		{"recovery_code_saved_since_step_1_from_another_page", enrolling, func(t *testing.T, w *fateWorld) stepped {
			defer w.while(account.Rules{RequireSecondFactor: true, HTTPSOrigin: testHTTPSOrigin, DisableTOTP: true})()
			storeKnownRecoveryCode(t, w.f, w.alice)
			_, err := w.f.svc.PendingPasskeyFinish(t.Context(), elsewhere(w.c), w.pc.ID, bytes.NewReader(w.respond(w.pc)))
			w.requirePasskeys(t, 0)
			return stepped{err: err}
		}, plainly(access.ErrTokenInvalid), end},
		{"recovery_from_another_page", secondFactor, func(t *testing.T, w *fateWorld) stepped {
			defer w.while(account.Rules{RequireSecondFactor: true, HTTPSOrigin: testHTTPSOrigin, DisableTOTP: true})()
			out, err := w.f.svc.SignInWithRecoveryCode(t.Context(), elsewhere(w.c), w.ticket, access.NewSecret(knownRecoveryShown))
			return stepped{err: err, ticket: recovered(t, out, err, access.MethodPasskey).Ticket}
		}, is(nil), fate{ticket: "replaced", ceremony: "ended", totp: "none"}},
		{"recovery_code_saved_since_step_1_at_the_totp_finish", enrolling, func(t *testing.T, w *fateWorld) stepped {
			storeKnownRecoveryCode(t, w.f, w.alice)
			return w.totpFinish(t, w.c, w.secret)
		}, plainly(access.ErrTokenInvalid), end},
		// A store fault in the finish's admission read, before the TOTP is
		// staged, writes nothing and keeps the ticket (access's own rule).
		{"recovery_code_read_fails_in_the_finish", func(t *testing.T) *fateWorld {
			fs := newFaultStore()
			w := enrollingBareWith(t, pwOptions{store: fs})
			w.drawSecret(t)
			fs.onUpdate(func(context.Context, int) {
				fs.onUpdate(nil)
				fs.resetRecord()
				fs.refuseCall("RecoveryCodeByUserID", errFault)
			})
			return w
		}, func(t *testing.T, w *fateWorld) stepped {
			out := w.totpFinish(t, w.c, w.secret)
			for _, c := range w.f.cfg.Store.(*faultStore).recorded() {
				if c.name == "SetTOTP" {
					t.Error("the finish staged the TOTP before its refused recovery-code read")
				}
			}
			if _, held := totpRecord(t, w.f.mem, w.alice.ID); held {
				t.Error("the refused finish stored alice's TOTP")
			}
			return out
		}, is(access.ErrAuthBackend), keep},
		{"password_set_from_another_page", settingCredential, func(t *testing.T, w *fateWorld) stepped {
			defer w.while(account.Rules{RequireSecondFactor: true, HTTPSOrigin: testHTTPSOrigin, DisableTOTP: true})()
			out, err := w.f.svc.SetCredentialPassword(t.Context(), elsewhere(w.c), w.ticket, access.NewSecret(chosenPassword))
			return stepped{err: err, ticket: pending(t, out, err, account.NextEnrol, access.MethodPasskey).Ticket}
		}, is(nil), fate{ticket: "replaced", ceremony: "ended", totp: "none"}},
		{"totp_bound_since_step_1", enrolling, func(t *testing.T, w *fateWorld) stepped {
			storeTOTP(t, w.f.mem, w.alice)
			_, err := w.f.svc.PendingPasskeyFinish(t.Context(), w.c, w.pc.ID, bytes.NewReader(w.respond(w.pc)))
			w.requirePasskeys(t, 0)
			return stepped{err: err}
		}, plainly(access.ErrTokenInvalid), end},
		{"passkey_bound_since_step_1", enrolling, func(t *testing.T, w *fateWorld) stepped {
			w.f.enrol(t, w.alice, accesstest.NewPasskeyDevice(t))
			return w.totpFinish(t, w.c, w.secret)
		}, plainly(access.ErrTokenInvalid), end},
		{"passkey_already_registered", enrolling, func(t *testing.T, w *fateWorld) stepped {
			// WebAuthn L3 §7.1: a credential ID registered to another user is refused.
			w.heldByAnother(t)
			_, err := w.f.svc.PendingPasskeyFinish(t.Context(), w.c, w.pc.ID, bytes.NewReader(w.respond(w.pc)))
			return stepped{err: err}
		}, is(account.ErrDuplicateCredential), fate{ticket: "kept", ceremony: "spent", totp: "kept"}},
		{"hook_refuses_before_its_commit", func(t *testing.T) *fateWorld {
			return ownerDraft(t, &fakeOwner{codes: lifecycleCodes, refuse: busy})
		}, func(t *testing.T, w *fateWorld) stepped {
			s := w.totpFinish(t, localClient, w.secret)
			requireUsers(t, w, 0)
			return s
		}, ownerError, keep},
		{"hook_errs_after_its_commit", func(t *testing.T) *fateWorld {
			return ownerDraft(t, &fakeOwner{codes: lifecycleCodes, after: busy})
		}, func(t *testing.T, w *fateWorld) stepped {
			s := w.totpFinish(t, localClient, w.secret)
			requireUsers(t, w, 1)
			return s
		}, ownerError, end},
		{"hook_commits_twice", func(t *testing.T) *fateWorld {
			return drafting(t, &swallowingOwner{}, nil)
		}, func(t *testing.T, w *fateWorld) stepped {
			s := w.totpFinish(t, localClient, w.secret)
			requireUsers(t, w, 1)
			return s
		}, ownerError, end},
		{"hook_commits_again_after_a_failed_commit", func(t *testing.T) *fateWorld {
			fs := newFaultStore()
			return drafting(t, &failedTwiceOwner{arm: func() { fs.failWrite(1) }}, fs)
		}, func(t *testing.T, w *fateWorld) stepped {
			s := w.totpFinish(t, localClient, w.secret)
			requireUsers(t, w, 0)
			return s
		}, ownerError, keep},
		{"setup_token_asked_at_the_finish", func(t *testing.T) *fateWorld {
			return ownerDraft(t, &fakeOwner{codes: lifecycleCodes})
		}, func(t *testing.T, w *fateWorld) stepped {
			asked := &atomic.Bool{}
			asked.Store(true)
			defer w.while(askedLater(ruleOn, asked))()
			return w.totpFinish(t, localClient, w.secret)
		}, is(account.ErrSetupTokenRequired), keep},
		{"enrolment_signs_in", enrolling, func(t *testing.T, w *fateWorld) stepped {
			out, err := w.f.svc.PendingTOTPFinish(t.Context(), w.c, w.ticket, access.NewSecret(codeAt(w.secret, w.f.now())))
			w.signedIn(t, out.SignedIn, err)
			return stepped{err: err}
		}, is(nil), end},
		{"user_changed_before_the_credential", settingCredential, func(t *testing.T, w *fateWorld) stepped {
			w.disable(t)
			_, err := w.f.svc.SetCredentialPassword(t.Context(), w.c, w.ticket, access.NewSecret(chosenPassword))
			return stepped{err: err}
		}, is(access.ErrTokenInvalid), fate{ticket: "ended", ceremony: "ended", totp: "none"}},
		{"no_method_left_to_enrol", settingCredential, func(t *testing.T, w *fateWorld) stepped {
			defer w.while(account.Rules{RequireSecondFactor: true, HTTPSOrigin: testHTTPSOrigin, DisableTOTP: true, MethodUsable: refusePasskeys})()
			_, err := w.f.svc.SetCredentialPassword(t.Context(), w.c, w.ticket, access.NewSecret(chosenPassword))
			return stepped{err: err}
		}, is(account.ErrNoUsableMethod), fate{ticket: "kept", ceremony: "kept", totp: "none"}},
		{"passkey_already_registered_at_the_set_credential", settingCredential, func(t *testing.T, w *fateWorld) stepped {
			// WebAuthn L3 §7.1: a credential ID registered to another user is refused.
			w.heldByAnother(t)
			_, err := w.f.svc.SetCredentialPasskeyFinish(t.Context(), w.c, w.pc.ID, bytes.NewReader(w.respond(w.pc)))
			return stepped{err: err}
		}, is(account.ErrDuplicateCredential), fate{ticket: "kept", ceremony: "spent", totp: "none"}},
		{"password_held_for_the_enrolment", settingCredential, func(t *testing.T, w *fateWorld) stepped {
			out, err := w.f.svc.SetCredentialPassword(t.Context(), w.c, w.ticket, access.NewSecret(chosenPassword))
			return stepped{err: err, ticket: pending(t, out, err, account.NextEnrol, access.MethodTOTP, access.MethodPasskey).Ticket}
		}, is(nil), fate{ticket: "replaced", ceremony: "ended", totp: "none"}},
		{"credential_written", func(t *testing.T) *fateWorld {
			w := settingCredential(t)
			w.f.set(account.Rules{})
			return w
		}, func(t *testing.T, w *fateWorld) stepped {
			out, err := w.f.svc.SetCredentialPassword(t.Context(), w.c, w.ticket, access.NewSecret(chosenPassword))
			if err == nil && out.SignedIn.User == nil {
				t.Errorf("SetCredentialPassword = %+v, want a sign-in", out)
			}
			return stepped{err: err}
		}, is(nil), fate{ticket: "ended", ceremony: "ended", totp: "none"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := tc.world(t)
			s := tc.step(t, w)
			if !tc.answer(s.err) {
				t.Errorf("the step answered %v", s.err)
			}
			if got := w.read(t, s); got != tc.want {
				t.Errorf("fate = %+v, want %+v", got, tc.want)
			}
			if s.after != nil {
				s.after()
			}
		})
	}
}

// read is w's fate after s. Liveness comes from the cache, since a retry would
// spend what it reads; the TOTP secret is tried by the retry itself, last.
func (w *fateWorld) read(t *testing.T, s stepped) fate {
	t.Helper()
	var out fate
	switch {
	case live(w.f, w.ticket):
		out.ticket = "kept"
	case !s.ticket.IsZero() && live(w.f, s.ticket):
		out.ticket = "replaced"
	default:
		out.ticket = "ended"
	}
	if newer := w.newer.Load(); newer != nil {
		out.newer = "ended"
		if live(w.f, *newer) {
			out.newer = "kept"
		}
	}
	cache, now := account.PendingOf(w.f.svc), w.f.now()
	switch {
	case cache.Peek(w.pc.ID, w.purpose, now):
		out.ceremony = "kept"
	case s.pc.ID != "" && cache.Peek(s.pc.ID, w.purpose, now):
		out.ceremony = "replaced"
	case out.ticket == "kept":
		out.ceremony = "spent"
	default:
		out.ceremony = "ended"
	}
	if !w.control.IsZero() && !live(w.f, w.control) {
		t.Error("bob's ticket ended")
	}
	finishes := func(secret []byte) bool {
		_, err := w.f.svc.PendingTOTPFinish(t.Context(), w.c, w.ticket, access.NewSecret(codeAt(secret, w.f.now())))
		return err == nil
	}
	switch {
	case w.secret == nil:
		out.totp = "none"
	case out.ticket != "kept":
		out.totp = "ended"
	case finishes(w.secret):
		out.totp = "kept"
	case s.secret != nil && finishes(s.secret):
		out.totp = "replaced"
	default:
		out.totp = "lost"
	}
	return out
}

// elsewhere is c from a page the relying party refuses.
func elsewhere(c account.Client) account.Client {
	c.Origin = originOf("https://elsewhere.example")
	return c
}

// totpFinish is the TOTP enrolment finish of w's ticket from c with a code
// of secret.
func (w *fateWorld) totpFinish(t *testing.T, c account.Client, secret []byte) stepped {
	_, err := w.f.svc.PendingTOTPFinish(t.Context(), c, w.ticket, access.NewSecret(codeAt(secret, w.f.now())))
	return stepped{err: err}
}

// while sets r and returns the function that sets the world's rules back,
// for the retry the fate reads.
func (w *fateWorld) while(r account.Rules) func() {
	before := *w.f.rules.Load()
	w.f.set(r)
	return func() { w.f.set(before) }
}

// passkeysOff unwires the relying party and returns the function that
// wires it back.
func (w *fateWorld) passkeysOff() func() {
	rp := w.rp.get()
	w.rp.set(nil)
	return func() { w.rp.set(rp) }
}

// refusing is while with mu as Rules.MethodUsable.
func (w *fateWorld) refusing(mu func(context.Context, account.Tx, *access.User, access.Method) bool) func() {
	r := *w.f.rules.Load()
	r.MethodUsable = mu
	return w.while(r)
}

// refusePasskeysInUpdate is a Rules.MethodUsable that refuses passkeys
// inside an Update only, so a step refused by it checked the rules in its
// own write, not before.
func refusePasskeysInUpdate(_ context.Context, tx account.Tx, _ *access.User, m access.Method) bool {
	_, store := tx.(account.Store)
	return store || m != access.MethodPasskey
}

func (w *fateWorld) heldByAnother(t *testing.T) {
	t.Helper()
	w.f.enrol(t, passwordUser(t, w.f.mem, w.f.hasher, "carol", goodPassword), w.dev)
}

func (w *fateWorld) requirePasskeys(t *testing.T, n int) {
	t.Helper()
	if held, err := w.f.mem.PasskeysByUserID(t.Context(), w.alice.ID); err != nil || len(held) != n {
		t.Errorf("alice's passkeys = %d, %v; want %d", len(held), err, n)
	}
}

// refuseAdminPasskeys refuses passkeys to an admin inside an Update only.
func refuseAdminPasskeys(ctx context.Context, tx account.Tx, u *access.User, m access.Method) bool {
	return refusePasskeysInUpdate(ctx, tx, u, m) || u.Role != access.RoleAdmin
}

func (w *fateWorld) signCount(t *testing.T) uint32 {
	t.Helper()
	held, err := w.f.mem.PasskeysByUserID(t.Context(), w.alice.ID)
	if err != nil || len(held) != 1 {
		t.Fatalf("alice's passkeys = %d, %v; want one", len(held), err)
	}
	return held[0].SignCount
}

// plainly is is(target) for a step's own refusal: neither a store error
// nor a first-owner hook's answer that wraps it.
func plainly(target error) func(error) bool {
	return func(err error) bool {
		return errors.Is(err, target) && !errors.Is(err, access.ErrAuthBackend) && !ownerError(err)
	}
}

// disable stores alice disabled, as an admin's change would leave her.
func (w *fateWorld) disable(t *testing.T) {
	t.Helper()
	u := storedUser(t, w.f.mem, w.alice.ID)
	u.Enabled = false
	if err := w.f.mem.UpdateUser(t.Context(), u); err != nil {
		t.Fatalf("UpdateUser: %v", err)
	}
}

// fateRule is Rules.RequireSecondFactor over HTTPS.
var fateRule = account.Rules{RequireSecondFactor: true, HTTPSOrigin: testHTTPSOrigin}

// newFateWorld is a Service under r whose relying party w.rp holds, and
// whose next counted code runs w.counted.
func newFateWorld(t *testing.T, r account.Rules, o pwOptions) *fateWorld {
	t.Helper()
	w := &fateWorld{}
	edit := o.edit
	o.edit = func(c *account.Config) {
		c.Passkeys = webauthn.Method(w.rp.get)
		if edit != nil {
			edit(c)
		}
	}
	o.hooks.CodeCounted = func(context.Context) {
		if run := w.counted.Swap(nil); run != nil {
			(*run)()
		}
	}
	w.f = newSF(t, r, o)
	w.rp.set(w.f.rp)
	return w
}

// signInMeanwhile has alice sign in again from another client once the
// next code is counted, as a newer ticket that newer holds.
func (w *fateWorld) signInMeanwhile(t *testing.T) {
	run := func() {
		out, err := w.f.step1(t.Context(), clientAt(3), "alice", goodPassword)
		if err != nil || out.Pending == nil {
			t.Errorf("alice's sign-in while the step ran = %+v, %v; want a pending sign-in", out, err)
			return
		}
		w.newer.Store(&out.Pending.Ticket)
	}
	w.counted.Store(&run)
}

// bobTicket is bob's pending TOTP sign-in, the control.
func (w *fateWorld) bobTicket(t *testing.T) access.Secret {
	t.Helper()
	sealTOTP(t, w.f.mem, w.f.sealer, passwordUser(t, w.f.mem, w.f.hasher, "bob", goodPassword))
	out, err := w.f.step1(t.Context(), clientAt(2), "bob", goodPassword)
	return pending(t, out, err, account.NextSecondFactor, access.MethodTOTP).Ticket
}

// enrollingBare is alice's NextEnrol ticket from a known device under
// fateRule, with a passkey ceremony begun.
func enrollingBare(t *testing.T) *fateWorld { return enrollingBareWith(t, pwOptions{}) }

func enrollingBareWith(t *testing.T, o pwOptions) *fateWorld {
	w := newFateWorld(t, fateRule, o)
	w.alice = passwordUser(t, w.f.mem, w.f.hasher, "alice", goodPassword)
	w.c = clientAt(1)
	known := w.c
	known.Device = w.f.knownDevice("alice")
	out, err := w.f.step1(t.Context(), known, "alice", goodPassword)
	w.ticket = pending(t, out, err, account.NextEnrol, access.MethodTOTP, access.MethodPasskey).Ticket
	w.control = w.bobTicket(t)
	w.beginPasskey(t, account.PurposeEnrolPasskey, w.f.svc.PendingPasskeyBegin, (*accesstest.PasskeyDevice).Register)
	return w
}

// enrolling is enrollingBare with a TOTP secret drawn after the ceremony.
func enrolling(t *testing.T) *fateWorld {
	w := enrollingBare(t)
	w.drawSecret(t)
	return w
}

// secondFactor is alice's NextSecondFactor ticket over a TOTP, a passkey
// and knownRecoveryCode under fateRule, with its passkey ceremony begun.
func secondFactor(t *testing.T) *fateWorld { return secondFactorWith(t, pwOptions{}) }

// journalFails is secondFactor whose next security-log write fails.
func journalFails(t *testing.T) *fateWorld {
	fs := newFaultStore()
	w := secondFactorWith(t, pwOptions{store: fs})
	fs.failCall("AppendLog")
	return w
}

func secondFactorWith(t *testing.T, o pwOptions) *fateWorld {
	w := newFateWorld(t, fateRule, o)
	w.alice = passwordUser(t, w.f.mem, w.f.hasher, "alice", goodPassword)
	dev := accesstest.NewPasskeyDevice(t)
	w.f.enrol(t, w.alice, dev)
	w.stored = sealTOTP(t, w.f.mem, w.f.sealer, w.alice)
	storeKnownRecoveryCode(t, w.f, w.alice)
	w.c = clientAt(1)
	out, err := w.f.step1(t.Context(), w.c, "alice", goodPassword)
	w.ticket = pending(t, out, err, account.NextSecondFactor, access.MethodTOTP, access.MethodPasskey, access.MethodRecoveryCode).Ticket
	w.control = w.bobTicket(t)
	w.pc = mustBegin(t, w.f.svc.SecondFactorPasskeyBegin, w.c, w.ticket)
	w.purpose, w.dev = account.PurposeSecondFactor, dev
	w.respond = func(pc account.PendingCeremony) []byte { return dev.Assert(pc.Options) }
	return w
}

// settingCredential is alice's NextSetCredential ticket from an admin code
// under fateRule, with its passkey ceremony begun.
func settingCredential(t *testing.T) *fateWorld {
	w := newFateWorld(t, fateRule, pwOptions{})
	w.c = localClient
	w.alice, _, w.ticket = setCredentialTicket(t, w.f, w.c, access.MethodPassword, access.MethodPasskey)
	w.control = w.bobTicket(t)
	w.beginPasskey(t, account.PurposeSetPasskey, w.f.svc.SetCredentialPasskeyBegin, (*accesstest.PasskeyDevice).Register)
	return w
}

// drafting is setup's draft of an owner under ruleOn, with a passkey
// ceremony begun and a TOTP secret drawn; hook runs at the first finish
// and a plain commit at every later one, so a kept draft's retry finishes.
func drafting(t *testing.T, hook account.FirstOwner, fs *faultStore) *fateWorld {
	o := pwOptions{store: fs, edit: func(c *account.Config) { c.FirstOwner = &firstOnly{FirstOwner: hook} }}
	w := newFateWorld(t, ruleOn, o)
	w.c = localClient
	w.ticket = setupDraft(t, w.f, w.c, setupIn("owner"), access.MethodTOTP, access.MethodPasskey)
	w.beginPasskey(t, account.PurposeEnrolPasskey, w.f.svc.PendingPasskeyBegin, (*accesstest.PasskeyDevice).Register)
	w.drawSecret(t)
	return w
}

// inviting is an invite draft of a user under ruleOn, with a passkey
// ceremony begun and a TOTP secret drawn.
func inviting(t *testing.T) *fateWorld {
	w := newFateWorld(t, ruleOn, pwOptions{})
	w.c = localClient
	root := mustOwner(t, w.f.mem, "root")
	inv := w.f.invite(t, w.f.sessionPrincipal(t, root, time.Now()), access.RoleUser)
	w.token, w.plaintext = hashOf(inv), inv.Plaintext
	w.ticket = inviteDraft(t, w.f, inv)
	w.beginPasskey(t, account.PurposeEnrolPasskey, w.f.svc.PendingPasskeyBegin, (*accesstest.PasskeyDevice).Register)
	w.drawSecret(t)
	return w
}

// tokenDrafting is a setup draft under rules that ask every setup for a
// token, with a passkey ceremony begun and a TOTP secret drawn.
func tokenDrafting(t *testing.T) *fateWorld {
	r := ruleOn
	r.SetupTokenRequired = nil
	w := newFateWorld(t, r, pwOptions{})
	w.c = localClient
	tok, err := w.f.svc.IssueSetupToken(t.Context(), account.OutOfBand("cli"), 0)
	if err != nil {
		t.Fatalf("IssueSetupToken: %v", err)
	}
	in := setupIn("owner")
	in.Token = tok
	w.token = access.NewHash(access.HexSHA256(tok.Reveal()))
	w.ticket = setupDraft(t, w.f, w.c, in, access.MethodTOTP, access.MethodPasskey)
	w.beginPasskey(t, account.PurposeEnrolPasskey, w.f.svc.PendingPasskeyBegin, (*accesstest.PasskeyDevice).Register)
	w.drawSecret(t)
	return w
}

// ownerDraft is drafting with o, which reads the world's store.
func ownerDraft(t *testing.T, o *fakeOwner) *fateWorld {
	w := drafting(t, o, nil)
	o.store = w.f.mem
	return w
}

// firstOnly runs its hook at the first Owner call and commits plainly at
// every later one.
type firstOnly struct {
	account.FirstOwner
	ran atomic.Bool
}

func (o *firstOnly) Owner(ctx context.Context, choice []byte, commit func(context.Context) (string, error)) error {
	if o.ran.CompareAndSwap(false, true) {
		return o.FirstOwner.Owner(ctx, choice, commit)
	}
	_, err := commit(ctx)
	return err
}

// beginPasskey begins w's ticket's passkey ceremony of purpose, which a
// new device answers with respond.
func (w *fateWorld) beginPasskey(t *testing.T, purpose account.PendingPurpose, begin func(context.Context, account.Client, access.Secret) (account.PendingCeremony, error), respond func(*accesstest.PasskeyDevice, []byte) []byte) {
	t.Helper()
	dev := accesstest.NewPasskeyDevice(t)
	w.pc = mustBegin(t, begin, w.c, w.ticket)
	w.purpose, w.dev = purpose, dev
	w.respond = func(pc account.PendingCeremony) []byte { return respond(dev, pc.Options) }
}

// drawSecret draws w's ticket's TOTP secret.
func (w *fateWorld) drawSecret(t *testing.T) {
	t.Helper()
	e, err := w.f.svc.PendingTOTPBegin(t.Context(), w.c, w.ticket)
	if err != nil {
		t.Fatalf("PendingTOTPBegin = %v", err)
	}
	w.secret = secretOf(t, account.TOTPEnrolment{Text: e.Text})
}

func mustBegin(t *testing.T, begin func(context.Context, account.Client, access.Secret) (account.PendingCeremony, error), c account.Client, ticket access.Secret) account.PendingCeremony {
	t.Helper()
	pc, err := begin(t.Context(), c, ticket)
	if err != nil {
		t.Fatalf("the passkey begin = %v", err)
	}
	return pc
}

// signedIn fails unless the step answered alice's session.
func (w *fateWorld) signedIn(t *testing.T, in account.SignedIn, err error) {
	t.Helper()
	if err == nil && (in.User == nil || in.User.ID != w.alice.ID || in.Token.IsZero()) {
		t.Errorf("the step signed in %+v, want alice with a session", in.User)
	}
}

// requireUsers fails when the world's store does not hold n accounts.
func requireUsers(t *testing.T, w *fateWorld, n int) {
	t.Helper()
	if got, err := w.f.mem.UserCount(t.Context()); err != nil || got != n {
		t.Errorf("users = %d, %v; want %d", got, err, n)
	}
}

func reasonIs(r string) func(error) bool {
	return func(err error) bool { return codeReason(err) == r }
}

func ownerError(err error) bool {
	_, ok := errors.AsType[*account.OwnerError](err)
	return ok
}
