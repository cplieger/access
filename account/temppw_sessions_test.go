package account_test

import (
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
	"github.com/cplieger/go/core/masked"
)

// TestAUsedTemporaryPasswordEndsTheSessionsSinceItsIssue goes further than ASVS
// 5.0 V7.4.3, which asks for the choice. The issue ends the sessions before it,
// and whoever still has a passkey or a linked account at the provider signs in
// after it, so each way to use the temporary password ends those too, and
// nobody else's.
func TestAUsedTemporaryPasswordEndsTheSessionsSinceItsIssue(t *testing.T) {
	t.Parallel()
	rule := account.Rules{RequireSecondFactor: true, HTTPSOrigin: testHTTPSOrigin}
	for name, tc := range map[string]struct {
		use func(t *testing.T, f *sfFixture, ticket masked.Secret) error
		r   account.Rules
	}{
		"password": {use: func(t *testing.T, f *sfFixture, ticket masked.Secret) error {
			_, err := f.svc.SetCredentialPassword(t.Context(), localClient, ticket, masked.NewSecret(chosenPassword), false)
			return err
		}},
		"passkey": {use: func(t *testing.T, f *sfFixture, ticket masked.Secret) error {
			_, err := setPasskey(t, f, localClient, ticket, accesstest.NewPasskeyDevice(t))
			return err
		}},
		"password_and_totp": {r: rule, use: func(t *testing.T, f *sfFixture, ticket masked.Secret) error {
			next := staged(t, f, ticket)
			e, err := f.svc.PendingTOTPBegin(t.Context(), localClient, next)
			if err != nil {
				t.Fatalf("PendingTOTPBegin = %v", err)
			}
			_, err = f.svc.PendingTOTPFinish(t.Context(), localClient, next, codeNow(secretOf(t, account.TOTPEnrolment{URI: e.URI, Text: e.Text})))
			return err
		}},
		"password_and_passkey": {r: rule, use: func(t *testing.T, f *sfFixture, ticket masked.Secret) error {
			_, err := pendingEnrolPasskeyRaw(t, f, localClient, staged(t, f, ticket), accesstest.NewPasskeyDevice(t))
			return err
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newSF(t, tc.r, pwOptions{})
			alice, _, ticket := setCredentialTicket(t, f, localClient, access.MethodPassword, access.MethodPasskey)
			bob := mustUser(t, f.mem, "bob@home", userRights)
			since := f.sessionPrincipal(t, alice, time.Now())
			f.sessionPrincipal(t, bob, time.Now())
			if err := tc.use(t, f, ticket); err != nil {
				t.Fatalf("the finish = %v, want the credential set", err)
			}
			if got := sessionsOf(t, f.mem, alice.ID); len(got) != 0 {
				t.Errorf("%d sessions of the account are left, want none", len(got))
			}
			if got := sessionsOf(t, f.mem, bob.ID); len(got) != 1 {
				t.Errorf("%d sessions of somebody else are left, want theirs", len(got))
			}
			evs := eventsOf(f.events, account.EventUserSessionsRevoked)
			if len(evs) != 1 || evs[0].UserID != alice.ID || evs[0].Actor.UserID != alice.ID || len(evs[0].SessionIDs) != 1 || evs[0].SessionIDs[0] != since.SessionID {
				t.Errorf("user_sessions_revoked = %+v, want one by the person with the session %s", evs, since.SessionID)
			}
		})
	}
}
