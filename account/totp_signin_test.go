package account_test

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/ratelimit"
	"github.com/cplieger/access/totp"
)

// codeTicket gives a password user alice a sealed TOTP record and answers
// her pending sign-in from c, with the record's secret.
func codeTicket(t *testing.T, f *sfFixture, c account.Client) (*access.User, access.Secret, []byte) {
	t.Helper()
	u := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
	secret := sealTOTP(t, f.mem, f.sealer, u)
	out, err := f.step1(t.Context(), c, "alice", goodPassword)
	return u, pending(t, out, err, account.NextSecondFactor, access.MethodTOTP).Ticket, secret
}

// again is alice's next pending sign-in from c.
func again(t *testing.T, f *sfFixture, c account.Client) access.Secret {
	t.Helper()
	out, err := f.step1(t.Context(), c, "alice", goodPassword)
	if err != nil || out.Pending == nil {
		t.Fatalf("step 1 = %v, want a pending sign-in", err)
	}
	return out.Pending.Ticket
}

// codeReason is err's CodeError Reason, "" for none.
func codeReason(err error) string {
	if ce, ok := errors.AsType[*account.CodeError](err); ok {
		return ce.Reason
	}
	return ""
}

func live(f *sfFixture, ticket access.Secret) bool {
	_, ok := account.TicketOf(f.svc, ticket)
	return ok
}

func TestCodeStepSignsInTheUserItsWriteRead(t *testing.T) {
	t.Parallel()
	fs := newFaultStore()
	var hk armed
	f := newSF(t, account.Rules{}, pwOptions{store: fs, hooks: account.Hooks{CodeCounted: hk.hook}})
	u, ticket, secret := codeTicket(t, f, clientAt(1))
	name := func(ctx context.Context, display string) {
		stored, _, err := f.mem.UserByID(ctx, u.ID)
		if err != nil {
			t.Errorf("UserByID: %v", err)
			return
		}
		stored.DisplayName = display
		if err := f.mem.UpdateUser(ctx, stored); err != nil {
			t.Errorf("UpdateUser: %v", err)
		}
	}
	hk.arm(func(ctx context.Context) {
		ctx = context.WithoutCancel(ctx)
		name(ctx, "Alice A.")
		fs.onReRun(func() { name(ctx, "Alice B.") })
		fs.reRun(true)
	})
	out, err := f.svc.SignInWithCode(t.Context(), clientAt(1), ticket, access.NewSecret(codeNow(secret)))
	hk.disarm()
	if err != nil || out.SignedIn.User == nil {
		t.Fatalf("SignInWithCode = %+v, %v; want a sign-in", out, err)
	}
	if got := out.SignedIn.User.DisplayName; got != "Alice B." {
		t.Errorf("the signed-in user's DisplayName = %q, want the kept run's \"Alice B.\"", got)
	}
}

// TestSignInWithCode checks the code step against RFC 6238.
func TestSignInWithCode(t *testing.T) {
	t.Parallel()
	t.Run("signs_in", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, account.Rules{}, pwOptions{})
		u, ticket, secret := codeTicket(t, f, clientAt(1))
		minted := totp.Step(time.Now()) // the sign-in may run a step later, inside the window
		out, err := f.svc.SignInWithCode(t.Context(), clientAt(1), ticket, access.NewSecret(totp.Code(secret, minted)))
		if err != nil || out.Pending != nil || out.SignedIn.User == nil || out.SignedIn.User.ID != u.ID {
			t.Fatalf("SignInWithCode = %+v, %v, want alice signed in", out.Pending, err)
		}
		if sess := storedSession(t, f.mem, u.ID, out.SignedIn.Session.ID); sess.AuthMethod != access.MethodPassword {
			t.Errorf("session method = %s, want password", sess.AuthMethod)
		}
		if out.SignedIn.DeviceCookie.IsZero() {
			t.Error("a completed sign-in answered no device cookie")
		}
		if live(f, ticket) {
			t.Error("the ticket outlived the sign-in it completed")
		}
		if rec, _ := totpRecord(t, f.mem, u.ID); rec.LastStep != minted {
			t.Errorf("LastStep = %d, want the matched step %d (RFC 6238 §5.2: accepted once)", rec.LastStep, minted)
		}
		if _, found := totpFailures(t, f.mem, f.svc, "alice", false); found {
			t.Error("a matched code left its failure record")
		}
		if n := len(eventsOf(f.events, account.EventSignedIn)); n != 1 {
			t.Errorf("signed_in events = %d, want 1", n)
		}
	})
	// RFC 6238 §5.2 and §6: one step of drift either side; Keycloak
	// CVE-2024-7318 records the previous step's code as accepted on purpose.
	for _, tc := range []struct {
		name   string
		offset time.Duration
		ok     bool
	}{
		{name: "previous_step", offset: -totp.Period, ok: true},
		{name: "next_step", offset: totp.Period, ok: true},
		{name: "two_steps_back", offset: -2 * totp.Period},
		{name: "two_steps_ahead", offset: 2 * totp.Period},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newSF(t, account.Rules{}, pwOptions{})
			now := time.Now()
			f.at.Store(&now)
			_, ticket, secret := codeTicket(t, f, clientAt(1))
			_, err := f.svc.SignInWithCode(t.Context(), clientAt(1), ticket, access.NewSecret(codeAt(secret, now.Add(tc.offset))))
			switch {
			case tc.ok && err != nil:
				t.Errorf("a code %s off = %v, want a sign-in", tc.offset, err)
			case !tc.ok && codeReason(err) != account.ReasonCodeInvalid:
				t.Errorf("a code %s off = %v, want code_invalid", tc.offset, err)
			}
		})
	}
	t.Run("wrong_code_keeps_the_ticket", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, account.Rules{}, pwOptions{})
		_, ticket, secret := codeTicket(t, f, clientAt(1))
		wrong := codeAt(secret, time.Now().Add(-10*totp.Period))
		if _, err := f.svc.SignInWithCode(t.Context(), clientAt(1), ticket, access.NewSecret(wrong)); codeReason(err) != account.ReasonCodeInvalid {
			t.Fatalf("a wrong code = %v, want code_invalid", err)
		}
		if !live(f, ticket) {
			t.Fatal("a wrong code ended the ticket (a wrong code leaves it usable)")
		}
		if rec, _ := totpFailures(t, f.mem, f.svc, "alice", false); rec.Count != 1 {
			t.Errorf("TOTP failure count = %d, want 1", rec.Count)
		}
		if _, err := f.svc.SignInWithCode(t.Context(), clientAt(1), ticket, access.NewSecret(codeNow(secret))); err != nil {
			t.Fatalf("the right code after a wrong one = %v", err)
		}
		if _, found := totpFailures(t, f.mem, f.svc, "alice", false); found {
			t.Error("the success left the failure record")
		}
	})
	// NIST SP 800-63B-4 §3.2.2 counts failed attempts against the
	// subscriber's own authenticator: a ticket whose step 1 no longer holds
	// is ended at the count, so its wrong codes never reach the user's lock.
	for _, tc := range []struct {
		name   string
		change func(t *testing.T, f *sfFixture, u *access.User)
	}{
		{name: "mode_made_dormant", change: func(t *testing.T, f *sfFixture, _ *access.User) { storeMode(t, f.mem, account.SSOOnly) }},
		{name: "password_changed", change: func(t *testing.T, f *sfFixture, u *access.User) {
			hash, err := f.hasher.Hash(t.Context(), goodPassword)
			if err != nil {
				t.Fatalf("Hash: %v", err)
			}
			u.PasswordHash = hash
			if err := f.mem.UpdateUser(t.Context(), u); err != nil {
				t.Fatalf("UpdateUser: %v", err)
			}
		}},
		{name: "disabled", change: func(t *testing.T, f *sfFixture, u *access.User) {
			u.Enabled = false
			if err := f.mem.UpdateUser(t.Context(), u); err != nil {
				t.Fatalf("UpdateUser: %v", err)
			}
		}},
	} {
		t.Run("wrong_code_after_"+tc.name, func(t *testing.T) {
			t.Parallel()
			f := newSF(t, account.Rules{}, pwOptions{})
			u, ticket, secret := codeTicket(t, f, clientAt(1))
			tc.change(t, f, storedUser(t, f.mem, u.ID))
			wrong := codeAt(secret, time.Now().Add(-10*totp.Period))
			if _, err := f.svc.SignInWithCode(t.Context(), clientAt(1), ticket, access.NewSecret(wrong)); !errors.Is(err, access.ErrTokenInvalid) {
				t.Errorf("a wrong code on the stale ticket = %v, want access.ErrTokenInvalid", err)
			}
			if live(f, ticket) {
				t.Error("the stale ticket outlived its refused step")
			}
			if rec, found := totpFailures(t, f.mem, f.svc, "alice", false); found {
				t.Errorf("the stale ticket's wrong code wrote a failure record %+v", rec)
			}
		})
	}
	// logto GHSA-6wj7-c66m-6c82: a used code was accepted again in its window.
	t.Run("replay_refused", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, account.Rules{}, pwOptions{})
		_, ticket, secret := codeTicket(t, f, clientAt(1))
		code := codeNow(secret)
		if _, err := f.svc.SignInWithCode(t.Context(), clientAt(1), ticket, access.NewSecret(code)); err != nil {
			t.Fatalf("first use = %v", err)
		}
		if _, err := f.svc.SignInWithCode(t.Context(), clientAt(1), again(t, f, clientAt(1)), access.NewSecret(code)); codeReason(err) != account.ReasonCodeReused {
			t.Errorf("the replay = %v, want code_reused", err)
		}
	})
	// OpenBao GHSA-rxp7-9q75-vj3p: a spaced code is the same code for the
	// replay check and the count.
	t.Run("spaced_code_is_the_same_code", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, account.Rules{}, pwOptions{})
		_, ticket, secret := codeTicket(t, f, clientAt(1))
		code := codeNow(secret)
		if _, err := f.svc.SignInWithCode(t.Context(), clientAt(1), ticket, access.NewSecret(code[:3]+" "+code[3:])); err != nil {
			t.Fatalf("a spaced code = %v, want a sign-in", err)
		}
		if _, err := f.svc.SignInWithCode(t.Context(), clientAt(1), again(t, f, clientAt(1)), access.NewSecret(code)); codeReason(err) != account.ReasonCodeReused {
			t.Errorf("the unspaced replay = %v, want code_reused", err)
		}
	})
	// A malformed code is refused before anything counts.
	t.Run("malformed", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, account.Rules{}, pwOptions{limiter: ipLimit(2)})
		_, ticket, _ := codeTicket(t, f, clientAt(1))
		for _, raw := range []string{"", "12345", "1234567", "١٢٣٤٥٦", "123-456", "12345\t6", "abcdef"} {
			_, err := f.svc.SignInWithCode(t.Context(), clientAt(1), ticket, access.NewSecret(raw))
			if me, ok := errors.AsType[*account.MalformedError](err); !ok || me.Field != "code" {
				t.Errorf("SignInWithCode(%q) = %v, want a MalformedError for code", raw, err)
			}
		}
		if _, found := totpFailures(t, f.mem, f.svc, "alice", false); found {
			t.Error("a malformed code was counted")
		}
		if !live(f, ticket) {
			t.Error("a malformed code ended the ticket")
		}
	})
	// RFC 6238 §5.2 accepts a code against the prover's secret: a step
	// matched from a record replaced between the count and the success
	// Update (an enrolment elsewhere, or a reset and a new one) is refused.
	t.Run("record_replaced_since_the_count", func(t *testing.T) {
		t.Parallel()
		var (
			f *sfFixture
			u *access.User
		)
		o := pwOptions{}
		o.hooks.CodeCounted = func(context.Context) { replaceTOTP(t, f.mem, f.sealer, u) }
		f = newSF(t, account.Rules{}, o)
		var ticket access.Secret
		var secret []byte
		u, ticket, secret = codeTicket(t, f, clientAt(1))
		if _, err := f.svc.SignInWithCode(t.Context(), clientAt(1), ticket, access.NewSecret(codeNow(secret))); !errors.Is(err, access.ErrTokenInvalid) {
			t.Errorf("the old secret's code = %v, want access.ErrTokenInvalid", err)
		}
		if ss := sessionsOf(t, f.mem, u.ID); len(ss) != 0 {
			t.Errorf("sessions = %d, want none", len(ss))
		}
		if rec, _ := totpRecord(t, f.mem, u.ID); rec.LastStep != 0 {
			t.Errorf("the new record's LastStep = %d, want 0 (no step of the old secret spent on it)", rec.LastStep)
		}
	})
	// The switch refuses the code step and keeps the ticket.
	t.Run("disable_totp_keeps_the_ticket", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, account.Rules{}, pwOptions{})
		_, ticket, secret := codeTicket(t, f, clientAt(1))
		f.set(account.Rules{DisableTOTP: true})
		if _, err := f.svc.SignInWithCode(t.Context(), clientAt(1), ticket, access.NewSecret(codeNow(secret))); !errors.Is(err, account.ErrTOTPDisabled) {
			t.Fatalf("SignInWithCode under DisableTOTP = %v, want ErrTOTPDisabled", err)
		}
		if _, err := f.svc.SignInWithCode(t.Context(), clientAt(1), access.NewSecret("unknown"), access.NewSecret("123456")); !errors.Is(err, account.ErrTOTPDisabled) {
			t.Errorf("an unknown ticket under DisableTOTP = %v, want ErrTOTPDisabled before the ticket is read", err)
		}
		f.set(account.Rules{})
		if _, err := f.svc.SignInWithCode(t.Context(), clientAt(1), ticket, access.NewSecret(codeNow(secret))); err != nil {
			t.Errorf("the kept ticket once TOTP is back = %v", err)
		}
	})
	t.Run("unknown_ticket", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, account.Rules{}, pwOptions{})
		if _, err := f.svc.SignInWithCode(t.Context(), clientAt(1), access.NewSecret("unknown"), access.NewSecret("123456")); !errors.Is(err, access.ErrTokenInvalid) {
			t.Errorf("an unknown ticket = %v, want access.ErrTokenInvalid", err)
		}
	})
	// A record deleted between the steps, and step 1's re-check (cal.com
	// GHSA-9r3w-4j8q-pw98).
	for _, tc := range []struct {
		name   string
		change func(t *testing.T, f *sfFixture, u *access.User)
	}{
		{name: "record_gone", change: func(t *testing.T, f *sfFixture, u *access.User) {
			if err := f.mem.Update(t.Context(), func(tx account.Tx) error { return tx.DeleteTOTP(t.Context(), u.ID) }); err != nil {
				t.Fatalf("DeleteTOTP: %v", err)
			}
		}},
		{name: "password_changed", change: func(t *testing.T, f *sfFixture, u *access.User) {
			cur := storedUser(t, f.mem, u.ID)
			h, err := f.hasher.Hash(t.Context(), "another-long-password")
			if err != nil {
				t.Fatalf("Hash: %v", err)
			}
			cur.PasswordHash = h
			if err := f.mem.UpdateUser(t.Context(), cur); err != nil {
				t.Fatalf("UpdateUser: %v", err)
			}
		}},
		{name: "user_disabled", change: func(t *testing.T, f *sfFixture, u *access.User) {
			cur := storedUser(t, f.mem, u.ID)
			cur.Enabled = false
			if err := f.mem.UpdateUser(t.Context(), cur); err != nil {
				t.Fatalf("UpdateUser: %v", err)
			}
		}},
	} {
		t.Run(tc.name+"_ends_the_ticket", func(t *testing.T) {
			t.Parallel()
			f := newSF(t, account.Rules{}, pwOptions{})
			u, ticket, secret := codeTicket(t, f, clientAt(1))
			tc.change(t, f, u)
			if _, err := f.svc.SignInWithCode(t.Context(), clientAt(1), ticket, access.NewSecret(codeNow(secret))); !errors.Is(err, access.ErrTokenInvalid) {
				t.Fatalf("SignInWithCode = %v, want access.ErrTokenInvalid", err)
			}
			if live(f, ticket) {
				t.Error("the refused ticket is still live")
			}
			if n := len(sessionsOf(t, f.mem, u.ID)); n != 0 {
				t.Errorf("sessions = %d, want none", n)
			}
		})
	}
	// A record no key opens answers 503 and is never a wrong code.
	t.Run("unopenable", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, account.Rules{}, pwOptions{})
		u := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
		secret := sealTOTP(t, f.mem, access.NewEphemeralSealer(), u)
		ticket := again(t, f, clientAt(1))
		if _, err := f.svc.SignInWithCode(t.Context(), clientAt(1), ticket, access.NewSecret(codeNow(secret))); !errors.Is(err, account.ErrSecondFactorUnavailable) {
			t.Fatalf("SignInWithCode on an unopenable record = %v, want ErrSecondFactorUnavailable", err)
		}
		if _, found := totpFailures(t, f.mem, f.svc, "alice", false); found {
			t.Error("an unopenable record counted the code")
		}
		if !live(f, ticket) {
			t.Error("an unopenable record ended the ticket")
		}
		if errorLogs(f.logs) == 0 {
			t.Error("an unopenable record logged nothing at ERROR")
		}
	})
	// The first refused step journals once.
	t.Run("first_refusal_journals_once", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, account.Rules{}, pwOptions{})
		u, ticket, secret := codeTicket(t, f, clientAt(1))
		wrong := codeAt(secret, time.Now().Add(-10*totp.Period))
		for range 2 {
			if _, err := f.svc.SignInWithCode(t.Context(), clientAt(1), ticket, access.NewSecret(wrong)); codeReason(err) != account.ReasonCodeInvalid {
				t.Fatalf("a wrong code = %v", err)
			}
		}
		evs := eventsOf(f.events, account.EventSecondFactorFailed)
		if len(evs) != 1 || evs[0].UserID != u.ID || evs[0].Method != access.MethodTOTP {
			t.Fatalf("second_factor_failed events = %+v, want one for alice's totp", evs)
		}
		var entry *account.LogEntry
		for _, e := range logOf(t, f.mem) {
			if e.Event.Kind == account.EventSecondFactorFailed {
				entry = &e
			}
		}
		if entry == nil || entry.Class != account.LogClassSession || entry.Detail != account.ReasonCodeInvalid || entry.ActorUserAgent != clientAt(1).UserAgent || !entry.IP.IsValid() {
			t.Errorf("log entry = %+v, want a session entry with the reason, the user agent and the IP", entry)
		}
	})
	// A plain request is refused before the ticket is read.
	t.Run("plain", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, account.Rules{}, pwOptions{})
		_, ticket, secret := codeTicket(t, f, clientAt(1))
		plain := clientAt(1)
		plain.Secure = false
		if _, err := f.svc.SignInWithCode(t.Context(), plain, ticket, access.NewSecret(codeNow(secret))); !errors.Is(err, access.ErrHTTPSRequired) {
			t.Fatalf("a code step over plain HTTP = %v, want access.ErrHTTPSRequired", err)
		}
		if !live(f, ticket) {
			t.Error("the plain refusal read and dropped the ticket")
		}
	})
	// snipe-it GHSA-mr8g-2mj4-pcq2 and runtipi GHSA-v6gf-frxm-567w: the code
	// step meets FailureCap.
	t.Run("locks_at_the_cap", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, account.Rules{}, pwOptions{})
		_, ticket, secret := codeTicket(t, f, clientAt(1))
		ref := account.FailureRef{Name: account.FailureName(f.svc, "alice"), Method: access.MethodTOTP}
		if err := f.mem.PutAuthFailure(t.Context(), account.FailureCount{FailureRef: ref, Count: account.FailureCap - 1}); err != nil {
			t.Fatalf("PutAuthFailure: %v", err)
		}
		wrong := codeAt(secret, time.Now().Add(-10*totp.Period))
		if _, err := f.svc.SignInWithCode(t.Context(), clientAt(1), ticket, access.NewSecret(wrong)); codeReason(err) != account.ReasonCodeInvalid {
			t.Fatalf("the hundredth wrong code = %v", err)
		}
		if rec, _ := totpFailures(t, f.mem, f.svc, "alice", false); !rec.Locked || !rec.Unreported {
			t.Fatalf("record after the hundredth wrong code = %+v, want an unreported lock", rec)
		}
		if _, err := f.svc.SignInWithCode(t.Context(), clientAt(1), ticket, access.NewSecret(codeNow(secret))); codeReason(err) != account.ReasonMethodLocked {
			t.Errorf("the right code on a locked method = %v, want method_locked", err)
		}
	})
	t.Run("limited", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, account.Rules{}, pwOptions{limiter: ipLimit(3)})
		_, ticket, secret := codeTicket(t, f, clientAt(1))
		wrong := codeAt(secret, time.Now().Add(-10*totp.Period))
		var err error
		for range 4 {
			_, err = f.svc.SignInWithCode(t.Context(), clientAt(1), ticket, access.NewSecret(wrong))
		}
		if _, limited := errors.AsType[*ratelimit.RefusedError](err); !limited {
			t.Errorf("the fourth wrong code from one IP under a limit of three = %v, want a *ratelimit.RefusedError", err)
		}
	})
	// Listmonk GHSA-p42g-4rv2-xg2f: each new password step 1 reset the code
	// step's count, so every sign-in bought fresh guesses.
	t.Run("count_survives_a_new_step_one", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, account.Rules{}, pwOptions{})
		_, ticket, secret := codeTicket(t, f, clientAt(1))
		wrong := codeAt(secret, time.Now().Add(-10*totp.Period))
		for i := range 2 {
			if _, err := f.svc.SignInWithCode(t.Context(), clientAt(1), ticket, access.NewSecret(wrong)); codeReason(err) != account.ReasonCodeInvalid {
				t.Fatalf("wrong code %d = %v, want code_invalid", i+1, err)
			}
			ticket = again(t, f, clientAt(1))
		}
		if rec, found := totpFailures(t, f.mem, f.svc, "alice", false); !found || rec.Count != 2 {
			t.Errorf("the code step's record after two wrong codes, each followed by a new step 1 = %+v, want a count of 2", rec)
		}
	})
	// Vault GHSA-w8f3-r2q9-xr6w: a pending sign-in completed past its
	// lifetime. A ticket lives ten minutes on the Service clock.
	for name, tc := range map[string]struct {
		after time.Duration
		live  bool
	}{
		"ticket_within_its_lifetime": {10*time.Minute - time.Second, true},
		"ticket_past_its_lifetime":   {10 * time.Minute, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newSF(t, account.Rules{}, pwOptions{})
			start := time.Now()
			f.at.Store(&start)
			_, ticket, secret := codeTicket(t, f, clientAt(1))
			late := start.Add(tc.after)
			f.at.Store(&late)
			_, err := f.svc.SignInWithCode(t.Context(), clientAt(1), ticket, access.NewSecret(codeAt(secret, late)))
			if tc.live && err != nil {
				t.Errorf("the right code %v after step 1 = %v, want a sign-in", tc.after, err)
			}
			if !tc.live && !errors.Is(err, access.ErrTokenInvalid) {
				t.Errorf("the right code %v after step 1 = %v, want access.ErrTokenInvalid", tc.after, err)
			}
		})
	}
	// Gitea GHSA-gx3v-q759-g323: two parallel submissions of one code. The
	// steps of one ticket run one at a time, so the two meet through two
	// tickets: the first step holds the ticket a second step 1 replaces.
	// Both counts commit while the code's step is unspent, and the replay
	// check then signs in exactly one (RFC 6238 section 5.2).
	t.Run("parallel_steps_pass_once", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			counted, release := make(chan struct{}, 2), make(chan struct{})
			free := sync.OnceFunc(func() { close(release) })
			defer free()
			f := newSF(t, account.Rules{}, pwOptions{hooks: account.Hooks{CodeCounted: func(context.Context) {
				counted <- struct{}{}
				<-release
			}}})
			at := time.Now()
			f.at.Store(&at)
			u, first, secret := codeTicket(t, f, clientAt(1))
			before, found, err := f.mem.TOTPByUserID(t.Context(), u.ID)
			if err != nil || !found {
				t.Fatalf("TOTPByUserID = %t, %v; want alice's record", found, err)
			}
			code := codeAt(secret, at)
			errs := make([]error, 2)
			var wg sync.WaitGroup
			step := func(i int, ticket access.Secret) {
				done := make(chan struct{})
				wg.Go(func() {
					defer close(done)
					_, errs[i] = f.svc.SignInWithCode(t.Context(), clientAt(1), ticket, access.NewSecret(code))
				})
				select {
				case <-counted:
				case <-done:
					t.Fatalf("step %d = %v before it counted the code", i+1, errs[i])
				case <-time.After(time.Minute):
					t.Fatalf("step %d never counted the code while the other step held its count", i+1)
				}
			}
			step(0, first)
			step(1, again(t, f, clientAt(1)))
			if rec, found := totpFailures(t, f.mem, f.svc, "alice", false); !found || rec.Count != 2 {
				t.Errorf("TOTP failure count with both steps counted = %d, %t; want 2 committed", rec.Count, found)
			}
			if rec, found, err := f.mem.TOTPByUserID(t.Context(), u.ID); err != nil || !found || rec.LastStep != before.LastStep {
				t.Errorf("TOTP LastStep with both steps counted = %d, %t, %v; want %d, unspent", rec.LastStep, found, err, before.LastStep)
			}
			free()
			wg.Wait()
			ok := 0
			for _, err := range errs {
				if err == nil {
					ok++
				} else if codeReason(err) != account.ReasonCodeReused {
					t.Errorf("the losing step = %v, want code_reused", err)
				}
			}
			if ok != 1 {
				t.Errorf("parallel code steps that signed in = %d, want exactly 1 (errors %v)", ok, errs)
			}
		})
	})
	// Vikunja GHSA-fgfv-pv97-6cmj: the count commits before the match, so a
	// success Update that rolls back leaves it.
	t.Run("count_survives_a_rolled_back_success", func(t *testing.T) {
		t.Parallel()
		fs := newFaultStore()
		f := newSF(t, account.Rules{}, pwOptions{store: fs})
		_, ticket, secret := codeTicket(t, f, clientAt(1))
		fs.failCall("CreateSession")
		if _, err := f.svc.SignInWithCode(t.Context(), clientAt(1), ticket, access.NewSecret(codeNow(secret))); !errors.Is(err, access.ErrAuthBackend) {
			t.Fatalf("SignInWithCode with a failing session write = %v, want access.ErrAuthBackend", err)
		}
		if rec, _ := totpFailures(t, f.mem, f.svc, "alice", false); rec.Count != 1 {
			t.Errorf("TOTP failure count after the rolled-back success = %d, want the committed 1", rec.Count)
		}
	})
	// Step 1 of a two-step sign-in rewrites an old-parameter password hash.
	t.Run("rehashed_at_step_one", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, account.Rules{}, pwOptions{previous: true})
		u := passwordUser(t, f.mem, nil, "alice", "")
		u.PasswordHash = olderProfileHash(t, goodPassword)
		if err := f.mem.UpdateUser(t.Context(), u); err != nil {
			t.Fatalf("UpdateUser: %v", err)
		}
		secret := sealTOTP(t, f.mem, f.sealer, u)
		if _, err := f.svc.SignInWithCode(t.Context(), clientAt(1), again(t, f, clientAt(1)), access.NewSecret(codeNow(secret))); err != nil {
			t.Fatalf("the code step after a rehashing step 1 = %v", err)
		}
		if f.hasher.NeedsRehash(storedUser(t, f.mem, u.ID).PasswordHash) {
			t.Error("the stored hash is still at the old parameters")
		}
	})
}

// TestCodeStepNeverLocksGoodSignIns: good two-step sign-ins never lock, and
// typos around a success do not add up to a lock.
func TestCodeStepNeverLocksGoodSignIns(t *testing.T) {
	t.Parallel()
	t.Run("101_good_sign_ins", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, account.Rules{}, pwOptions{})
		u := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
		secret := sealTOTP(t, f.mem, f.sealer, u)
		for i := range 101 {
			at := f.nextStep()
			if _, err := f.svc.SignInWithCode(t.Context(), clientAt(1), again(t, f, clientAt(1)), access.NewSecret(codeAt(secret, at))); err != nil {
				t.Fatalf("good two-step sign-in %d = %v", i+1, err)
			}
		}
		if rec, found := totpFailures(t, f.mem, f.svc, "alice", false); found {
			t.Errorf("TOTP record after 101 good sign-ins = %+v, want none", rec)
		}
	})
	t.Run("typo_success_then_99_typos", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, account.Rules{}, pwOptions{})
		u := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
		secret := sealTOTP(t, f.mem, f.sealer, u)
		wrong := func(at time.Time) string { return codeAt(secret, at.Add(-10*totp.Period)) }
		at := f.nextStep()
		ticket := again(t, f, clientAt(1))
		if _, err := f.svc.SignInWithCode(t.Context(), clientAt(1), ticket, access.NewSecret(wrong(at))); codeReason(err) != account.ReasonCodeInvalid {
			t.Fatalf("the typo = %v", err)
		}
		if _, err := f.svc.SignInWithCode(t.Context(), clientAt(1), ticket, access.NewSecret(codeAt(secret, at))); err != nil {
			t.Fatalf("the success = %v", err)
		}
		ticket = again(t, f, clientAt(1))
		for range 99 {
			if _, err := f.svc.SignInWithCode(t.Context(), clientAt(1), ticket, access.NewSecret(wrong(at))); codeReason(err) != account.ReasonCodeInvalid {
				t.Fatalf("a typo = %v, want code_invalid", err)
			}
		}
		if rec, _ := totpFailures(t, f.mem, f.svc, "alice", false); rec.Locked || rec.Count != 99 {
			t.Errorf("record = %+v, want 99 and no lock", rec)
		}
	})
}

// TestSecondFactorPasskey checks the passkey second step.
func TestSecondFactorPasskey(t *testing.T) {
	t.Parallel()
	setup := func(t *testing.T) (*sfFixture, *access.User, *accesstest.PasskeyDevice, access.Secret) {
		t.Helper()
		f := newSF(t, account.Rules{RequireSecondFactor: true, HTTPSOrigin: testHTTPSOrigin}, pwOptions{})
		u := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
		dev := accesstest.NewPasskeyDevice(t)
		f.enrol(t, u, dev)
		out, err := f.step1(t.Context(), clientAt(1), "alice", goodPassword)
		return f, u, dev, pending(t, out, err, account.NextSecondFactor, access.MethodPasskey, access.MethodRecoveryCode).Ticket
	}
	finish := func(t *testing.T, f *sfFixture, ticket access.Secret, dev *accesstest.PasskeyDevice) (account.LoginResult, error) {
		t.Helper()
		pc, err := f.svc.SecondFactorPasskeyBegin(t.Context(), clientAt(1), ticket)
		if err != nil {
			t.Fatalf("SecondFactorPasskeyBegin = %v", err)
		}
		return f.svc.SecondFactorPasskeyFinish(t.Context(), clientAt(1), pc.ID, bytes.NewReader(dev.Assert(pc.Options)))
	}
	t.Run("signs_in", func(t *testing.T) {
		t.Parallel()
		f, u, dev, ticket := setup(t)
		out, err := finish(t, f, ticket, dev)
		if err != nil || out.SignedIn.User == nil || out.SignedIn.User.ID != u.ID {
			t.Fatalf("SecondFactorPasskeyFinish = %v, want alice signed in", err)
		}
		if sess := storedSession(t, f.mem, u.ID, out.SignedIn.Session.ID); sess.AuthMethod != access.MethodPassword {
			t.Errorf("session method = %s, want password", sess.AuthMethod)
		}
		if live(f, ticket) {
			t.Error("the ticket outlived its sign-in")
		}
	})
	t.Run("other_device_keeps_the_ticket", func(t *testing.T) {
		t.Parallel()
		f, u, _, ticket := setup(t)
		if _, err := finish(t, f, ticket, accesstest.NewPasskeyDevice(t)); err == nil {
			t.Fatal("an assertion by a device alice never registered signed in")
		}
		if !live(f, ticket) {
			t.Error("a refused assertion ended the ticket")
		}
		if evs := eventsOf(f.events, account.EventSecondFactorFailed); len(evs) != 1 || evs[0].Method != access.MethodPasskey || evs[0].UserID != u.ID {
			t.Errorf("second_factor_failed events = %+v, want one passkey entry for alice", evs)
		}
	})
	t.Run("ceremony_once", func(t *testing.T) {
		t.Parallel()
		f, _, dev, ticket := setup(t)
		pc, err := f.svc.SecondFactorPasskeyBegin(t.Context(), clientAt(1), ticket)
		if err != nil {
			t.Fatalf("SecondFactorPasskeyBegin = %v", err)
		}
		body := dev.Assert(pc.Options)
		if _, err := f.svc.SecondFactorPasskeyFinish(t.Context(), clientAt(1), pc.ID, bytes.NewReader(body)); err != nil {
			t.Fatalf("first finish = %v", err)
		}
		if _, err := f.svc.SecondFactorPasskeyFinish(t.Context(), clientAt(1), pc.ID, bytes.NewReader(body)); !errors.Is(err, access.ErrCeremonyInvalid) {
			t.Errorf("the finish replayed = %v, want ErrCeremonyInvalid", err)
		}
	})
	// Logto GHSA-f78f-ghjf-hrx2: a passkey verified for another account
	// completed the sign-in. Bob's registered passkey on alice's step signs
	// no one in.
	t.Run("another_users_passkey", func(t *testing.T) {
		t.Parallel()
		f, alice, _, ticket := setup(t)
		bob := passwordUser(t, f.mem, f.hasher, "bob", goodPassword)
		bobs := accesstest.NewPasskeyDevice(t)
		f.enrol(t, bob, bobs)
		before := len(sessionsOf(t, f.mem, alice.ID)) + len(sessionsOf(t, f.mem, bob.ID))
		if out, err := finish(t, f, ticket, bobs); err == nil || out.SignedIn.User != nil {
			t.Fatalf("bob's passkey on alice's second step = %v, signed in %t, want a refusal", err, out.SignedIn.User != nil)
		}
		if after := len(sessionsOf(t, f.mem, alice.ID)) + len(sessionsOf(t, f.mem, bob.ID)); after != before {
			t.Errorf("sessions of alice and bob = %d after the refusal, want the %d before it", after, before)
		}
	})
	// A plain request is refused before the ticket is read.
	t.Run("plain_refused", func(t *testing.T) {
		t.Parallel()
		f, _, _, ticket := setup(t)
		plain := clientAt(1)
		plain.Secure = false
		if _, err := f.svc.SecondFactorPasskeyBegin(t.Context(), plain, ticket); !errors.Is(err, access.ErrHTTPSRequired) {
			t.Fatalf("a plain passkey step = %v, want access.ErrHTTPSRequired", err)
		}
		if !live(f, ticket) {
			t.Error("the plain refusal read and dropped the ticket")
		}
	})
	t.Run("ticket_not_listing_passkey", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, account.Rules{}, pwOptions{})
		_, ticket, _ := codeTicket(t, f, clientAt(1))
		if _, err := f.svc.SecondFactorPasskeyBegin(t.Context(), clientAt(1), ticket); !errors.Is(err, access.ErrTokenInvalid) {
			t.Errorf("a passkey step on a totp-only ticket = %v, want access.ErrTokenInvalid", err)
		}
	})
	// The begin re-checks the ticket's user as every step does: a password
	// changed or a mode made dormant since step 1 ends the ticket before a
	// ceremony starts.
	for _, tc := range []struct {
		name   string
		change func(t *testing.T, f *sfFixture, u *access.User)
	}{
		{name: "password_changed", change: func(t *testing.T, f *sfFixture, u *access.User) {
			hash, err := f.hasher.Hash(t.Context(), goodPassword)
			if err != nil {
				t.Fatalf("Hash: %v", err)
			}
			u.PasswordHash = hash
			if err := f.mem.UpdateUser(t.Context(), u); err != nil {
				t.Fatalf("UpdateUser: %v", err)
			}
		}},
		{name: "mode_made_dormant", change: func(t *testing.T, f *sfFixture, _ *access.User) { storeMode(t, f.mem, account.SSOOnly) }},
	} {
		t.Run("begin_after_"+tc.name, func(t *testing.T) {
			t.Parallel()
			f, u, _, ticket := setup(t)
			tc.change(t, f, storedUser(t, f.mem, u.ID))
			if _, err := f.svc.SecondFactorPasskeyBegin(t.Context(), clientAt(1), ticket); !errors.Is(err, access.ErrTokenInvalid) {
				t.Errorf("SecondFactorPasskeyBegin on the stale ticket = %v, want access.ErrTokenInvalid", err)
			}
			if live(f, ticket) {
				t.Error("the stale ticket outlived its refused begin")
			}
		})
	}
}

// TestOIDCSignInNeverAskedForTheCode is Vikunja GHSA-8jvc-mcx6-r4cg's
// regression by decision: an SSO sign-in of a TOTP user that carries the
// provider's multi-factor evidence signs in, the provider owning its
// factors.
func TestOIDCSignInNeverAskedForTheCode(t *testing.T) {
	t.Parallel()
	sealer := access.NewEphemeralSealer()
	f := newOIDCFixture(t, newOIDCRig(t, claimIdP("amr", `["pwd","mfa"]`)), pwOptions{
		edit:  func(c *account.Config) { c.TOTP = account.TOTPConfig{Sealer: sealer, Issuer: testIssuer} },
		rules: mfaRules("amr", "mfa"),
	})
	u := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
	sealTOTP(t, f.mem, sealer, u)
	linkIdentity(t, f.mem, u, f.rig.identity())
	cb := f.signInFlow(t)
	out, err := f.complete(t, localClient, cb)
	if err != nil || out.Kind != account.OutcomeSignedIn {
		t.Fatalf("OIDCFinish for a TOTP user = %+v, %v; want a session", out, err)
	}
}
