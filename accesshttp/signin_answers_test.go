package accesshttp

import (
	"context"
	"io"
	"net/http"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
)

// clonedPasskey answers every passkey second step with a sign-in of user
// whose passkey may have been copied.
type clonedPasskey struct {
	accountAPI
	user *access.User
}

func (s clonedPasskey) SecondFactorPasskeyFinish(context.Context, account.Client, string, io.Reader) (account.LoginResult, error) {
	return account.LoginResult{SignedIn: account.SignedIn{User: s.user, Session: access.Session{ID: "s1"}, CloneWarning: true}}, nil
}

// An enrolment shows its recovery code once, so an answer that drops it
// locks the person out later.
func TestAnEnrolmentAnswersItsRecoveryCode(t *testing.T) {
	t.Parallel()
	e := newEnv(t, totpOn)
	w := do(e.route(t, "authPendingTOTPFinish"), e.pendingTOTPFinish(t, e.recoveredTicket(t, "alice@home")))
	out := decoded[EnrolmentOutcome](t, e, w, http.StatusOK)
	if out.SignedIn == nil || out.SignedIn.RecoveryCode == "" {
		t.Errorf("the enrolment answered %+v, want signed_in with a recovery_code", out)
	}
}

func TestAPasskeySecondStepAnswersItsCloneWarning(t *testing.T) {
	t.Parallel()
	alice := &access.User{ID: 7, Username: "alice@home", Enabled: true}
	e := newEnv(t, envOptions{passkeys: true, wrap: func(_ *env, s *account.Service) accountAPI { return clonedPasskey{accountAPI: s, user: alice} }})
	r := e.post(t, "authLoginSecondPasskeyFinish", "{}")
	r.Header.Set(CeremonyHeader, "c1")
	w := do(e.route(t, "authLoginSecondPasskeyFinish"), r)
	if out := decoded[PasskeyStepOutcome](t, e, w, http.StatusOK); out.SignedIn == nil || !out.SignedIn.CloneWarning {
		t.Errorf("the second step answered %+v, want signed_in with the clone_warning", out)
	}
}
