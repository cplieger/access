package account_test

import (
	"errors"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/internal/failreason"
)

// fullSignInRefused fails unless err is the refusal of a session whose
// last full sign-in is not recent: ErrRecentAuthRequired with the reason
// full_sign_in.
func fullSignInRefused(t *testing.T, what string, err error) {
	t.Helper()
	if !errors.Is(err, access.ErrRecentAuthRequired) || failreason.Of(err) != failreason.FullSignIn {
		t.Errorf("%s = %v (reason %q), want ErrRecentAuthRequired with reason full_sign_in", what, err, failreason.Of(err))
	}
}

// codeSteppedUp is alice holding a password and a TOTP, signed in an hour
// ago and stepped up now by a code: a session whose only recent proof is
// one factor.
func codeSteppedUp(t *testing.T, f *sfFixture) (*access.User, access.Principal) {
	t.Helper()
	u := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
	secret := sealTOTP(t, f.mem, f.sealer, u)
	is, err := f.svc.StepUpCode(t.Context(), clientAt(1), f.sessionPrincipal(t, u, time.Now().Add(-time.Hour)), codeNow(secret))
	if err != nil {
		t.Fatalf("StepUpCode = %v", err)
	}
	return u, f.principal(t, is.Token)
}

// TestTOTPStepUpIsNotFullSignIn: the standard's rule 4.2, NIST
// SP 800-63B-4 sec. 2.2.3 (at AAL2 one factor reauthenticates only as a
// password or biometric). A step-up by code sets StepUpTime and keeps AuthTime,
// the last full sign-in; a step-up by passkey, password or single sign-on
// sets both.
func TestTOTPStepUpIsNotFullSignIn(t *testing.T) {
	t.Parallel()
	recent := func(t *testing.T, svc *account.Service, p access.Principal, full bool) {
		t.Helper()
		if err := svc.RequireRecentAuth(p); err != nil {
			t.Errorf("RequireRecentAuth after the step-up = %v, want nil", err)
		}
		err := svc.RequireRecentFullAuth(p)
		switch {
		case full && err != nil:
			t.Errorf("RequireRecentFullAuth after the step-up = %v, want nil", err)
		case !full:
			fullSignInRefused(t, "RequireRecentFullAuth after a code's step-up", err)
		}
	}
	t.Run("code", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, account.Rules{SecondFactorOptional: true}, pwOptions{})
		u := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
		secret := sealTOTP(t, f.mem, f.sealer, u)
		signedIn := time.Now().Add(-time.Hour)
		pr := f.sessionPrincipal(t, u, signedIn)
		before := time.Now()
		is, err := f.svc.StepUpCode(t.Context(), clientAt(1), pr, codeNow(secret))
		if err != nil {
			t.Fatalf("StepUpCode = %v", err)
		}
		stored := storedSession(t, f.mem, u.ID, pr.SessionID)
		for name, s := range map[string]access.Session{"answered": is.Session, "stored": stored} {
			if !s.AuthTime.Equal(signedIn) || s.StepUpTime.Before(before) || s.StepUpTime.After(time.Now()) {
				t.Errorf("%s session AuthTime %v StepUpTime %v, want AuthTime kept at %v and StepUpTime now", name, s.AuthTime, s.StepUpTime, signedIn)
			}
		}
		recent(t, f.svc, f.principal(t, is.Token), false)
	})
	t.Run("passkey", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, account.Rules{SecondFactorOptional: true}, pwOptions{})
		u := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
		dev := accesstest.NewPasskeyDevice(t)
		f.enrol(t, u, dev)
		pr := f.sessionPrincipal(t, u, time.Now().Add(-time.Hour))
		before := time.Now()
		is, err := f.stepUpPasskey(t, clientAt(1), pr, dev)
		if err != nil {
			t.Fatalf("StepUpPasskeyFinish = %v", err)
		}
		if s := is.Session; s.AuthTime.Before(before.Add(-time.Second)) || !s.StepUpTime.Equal(s.AuthTime) {
			t.Errorf("session AuthTime %v StepUpTime %v, want both the challenge's issuance", s.AuthTime, s.StepUpTime)
		}
		recent(t, f.svc, f.principal(t, is.Token), true)
	})
	t.Run("password", func(t *testing.T) {
		t.Parallel()
		p := newPW(t, pwOptions{})
		u := passwordUser(t, p.mem, p.hasher, "alice", goodPassword)
		pr := p.sessionPrincipal(t, u, time.Now().Add(-time.Hour))
		before := time.Now()
		is, err := p.stepUp(t.Context(), localClient, pr, goodPassword)
		if err != nil {
			t.Fatalf("StepUpPassword = %v", err)
		}
		if s := is.Session; s.AuthTime.Before(before) || !s.StepUpTime.Equal(s.AuthTime) {
			t.Errorf("session AuthTime %v StepUpTime %v, want both now", s.AuthTime, s.StepUpTime)
		}
		pa, err := p.authenticate(t.Context(), is.Token)
		if err != nil {
			t.Fatalf("Authenticate: %v", err)
		}
		recent(t, p.svc, pa, true)
	})
	t.Run("single_sign_on", func(t *testing.T) {
		t.Parallel()
		f, alice := linkFixture(t, pwOptions{})
		linkIdentity(t, f.mem, alice, f.rig.identity())
		p := f.sessionPrincipal(t, alice, time.Now().Add(-time.Hour))
		out, err := f.complete(t, clientAt(2), f.sessionFlow(t, startStepUp, p))
		if err != nil || out.Kind != account.OutcomeSteppedUp {
			t.Fatalf("callback = %+v, %v; want stepped up", out, err)
		}
		if s := out.Issued.Session; s.AuthTime.Before(time.Now().Add(-time.Minute)) || !s.StepUpTime.Equal(s.AuthTime) {
			t.Errorf("session AuthTime %v StepUpTime %v, want both the provider's sign-in", s.AuthTime, s.StepUpTime)
		}
		recent(t, f.svc, f.principal(t, out.Issued.Token), true)
	})
	// A code's step-up renews what a recent sign-in admits, so a link from
	// that session commits.
	t.Run("code_admits_a_link", func(t *testing.T) {
		t.Parallel()
		f, alice := linkFixture(t, pwOptions{})
		stepped, _ := f.principalOf(t, &access.Session{
			ID: newSessionID(t), UserID: alice.ID, AuthMethod: access.MethodTOTP,
			CreatedAt: time.Now(), LastActivity: time.Now(), AuthTime: time.Now().Add(-time.Hour), StepUpTime: time.Now(),
		})
		out, err := f.complete(t, clientAt(2), f.sessionFlow(t, startLink, stepped))
		if err != nil || out.Kind != account.OutcomeLinked {
			t.Fatalf("link from a session stepped up by code = %+v, %v; want linked", out, err)
		}
	})
}

// TestKeyMintNeedsFullSignIn: the standard's rules 3.4 (minting and
// rotation need a person's full sign-in within the window) and 4.2 (the
// sign-on mode and the second-factor rule need a recent full sign-in). A
// session whose only recent proof is a code's step-up is refused with
// reason full_sign_in before any write; a recent full sign-in passes.
func TestKeyMintNeedsFullSignIn(t *testing.T) {
	t.Parallel()
	t.Run("create_and_rotate", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, account.Rules{SecondFactorOptional: true}, pwOptions{})
		u, stepped := codeSteppedUp(t, f)
		kept, err := f.svc.CreateAPIKey(t.Context(), socket, u.ID, account.NewKey{Label: "kept"})
		if err != nil {
			t.Fatalf("CreateAPIKey out of band = %v", err)
		}
		events := len(f.events.all())
		_, err = f.svc.CreateAPIKey(t.Context(), account.As(stepped), u.ID, account.NewKey{Label: "ci"})
		fullSignInRefused(t, "CreateAPIKey", err)
		_, err = f.svc.RotateAPIKey(t.Context(), account.As(stepped), kept.Key.ID)
		fullSignInRefused(t, "RotateAPIKey", err)
		if keys, listErr := f.mem.ListAPIKeysByUserID(t.Context(), u.ID); listErr != nil || len(keys) != 1 || !keys[0].KeyHash.Equal(kept.Key.KeyHash) {
			t.Errorf("keys after the refusals = %+v, %v; want the one key unchanged", keys, listErr)
		}
		if n := len(f.events.all()) - events; n != 0 {
			t.Errorf("%d events after the refusals, want none", n)
		}
		full, _ := f.signedInVia(t, u, access.MethodPassword)
		created, err := f.svc.CreateAPIKey(t.Context(), account.As(full), u.ID, account.NewKey{Label: "ci"})
		if err != nil {
			t.Fatalf("CreateAPIKey after a full sign-in = %v, want minted", err)
		}
		if _, err := f.svc.RotateAPIKey(t.Context(), account.As(f.principal(t, created.Issued.Token)), kept.Key.ID); err != nil {
			t.Errorf("RotateAPIKey after a full sign-in = %v, want rotated", err)
		}
	})
	t.Run("second_factor_ready", func(t *testing.T) {
		t.Parallel()
		f := newSF(t, account.Rules{SecondFactorOptional: true}, pwOptions{})
		u, stepped := codeSteppedUp(t, f)
		fullSignInRefused(t, "CheckSecondFactorReady", f.svc.CheckSecondFactorReady(t.Context(), clientAt(1), stepped))
		full, _ := f.signedInVia(t, u, access.MethodPassword)
		if err := f.svc.CheckSecondFactorReady(t.Context(), clientAt(1), full); err != nil {
			t.Errorf("CheckSecondFactorReady after a full sign-in = %v, want nil", err)
		}
	})
	t.Run("apply_sso", func(t *testing.T) {
		t.Parallel()
		f, root := modeFixture(t, pwOptions{})
		stepped, _ := f.principalOf(t, &access.Session{
			ID: newSessionID(t), UserID: root.ID, AuthMethod: access.MethodTOTP,
			CreatedAt: time.Now(), LastActivity: time.Now(), AuthTime: time.Now().Add(-time.Hour), StepUpTime: time.Now(),
		})
		fullSignInRefused(t, "ApplySSO", f.svc.ApplySSO(t.Context(), account.As(stepped), account.SSOAlongside))
		if _, set := modeOf(t, f.mem); set {
			t.Error("the mode is stored after the refusal, want none")
		}
		full, _ := f.signedInVia(t, root, access.MethodPassword)
		if err := f.svc.ApplySSO(t.Context(), account.As(full), account.SSOAlongside); err != nil {
			t.Errorf("ApplySSO after a full sign-in = %v, want stored", err)
		}
	})
}
