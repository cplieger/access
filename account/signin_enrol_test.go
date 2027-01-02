package account_test

import (
	"slices"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
	"github.com/cplieger/go/core/masked"
)

// TestRecoveryEndsOtherSessions pins ASVS 5.0 V7.4.3 and the standard's
// rule 2.8: the enrolment that completes a recovery-code sign-in ends every
// other session of the user, committed with the sign-in ahead of its
// signed_in entry, in one user_sessions_revoked naming them, and keeps the
// session it creates and every other account's.
func TestRecoveryEndsOtherSessions(t *testing.T) {
	t.Parallel()
	for name, finish := range map[string]func(t *testing.T, f *sfFixture, next masked.Secret) account.SignedIn{
		"by_totp": func(t *testing.T, f *sfFixture, next masked.Secret) account.SignedIn {
			in, _, err := pendingEnrolTOTP(t, f, clientAt(1), next)
			if err != nil {
				t.Fatalf("PendingTOTPFinish = %v", err)
			}
			return in
		},
		"by_passkey": func(t *testing.T, f *sfFixture, next masked.Secret) account.SignedIn {
			in, err := pendingEnrolPasskey(t, f, clientAt(1), next, accesstest.NewPasskeyDevice(t))
			if err != nil {
				t.Fatalf("PendingPasskeyFinish = %v", err)
			}
			return in
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newSF(t, account.Rules{}, pwOptions{})
			u, ticket, _ := recoveryTicket(t, f, clientAt(1))
			phone := sessionOf(t, f.mem, u, time.Minute)
			laptop := sessionOf(t, f.mem, u, 2*time.Minute)
			bob := passwordUser(t, f.mem, f.hasher, "bob@home", goodPassword)
			bobs := sessionOf(t, f.mem, bob, time.Minute)
			out, err := f.svc.SignInWithRecoveryCode(t.Context(), clientAt(1), ticket, knownRecoveryShown)
			next := recovered(t, out, err, access.MethodTOTP, access.MethodPasskey).Ticket
			if n := len(sessionIDsOf(t, f.fixture, u.ID)); n != 2 {
				t.Fatalf("sessions after the recovery-code step = %d, want both kept until the enrolment", n)
			}
			in := finish(t, f, next)
			if got := sessionIDsOf(t, f.fixture, u.ID); !slices.Equal(got, []string{in.Session.ID}) {
				t.Errorf("alice's sessions = %v, want only the new %s", got, in.Session.ID)
			}
			if got := sessionIDsOf(t, f.fixture, bob.ID); !slices.Equal(got, []string{bobs.ID}) {
				t.Errorf("bob's sessions = %v, want his %s kept", got, bobs.ID)
			}
			want := []string{phone.ID, laptop.ID}
			slices.Sort(want)
			revoked := eventsOf(f.events, account.EventUserSessionsRevoked)
			if len(revoked) != 1 || revoked[0].UserID != u.ID || !slices.Equal(revoked[0].SessionIDs, want) || revoked[0].Actor.SessionID != in.Session.ID {
				t.Errorf("EventUserSessionsRevoked = %+v, want one naming %v by the new session", revoked, want)
			}
			var kinds []account.EventKind
			for _, e := range logOf(t, f.mem) {
				if k := e.Event.Kind; k == account.EventUserSessionsRevoked || k == account.EventSignedIn {
					kinds = append(kinds, k)
				}
			}
			if !slices.Equal(kinds, []account.EventKind{account.EventUserSessionsRevoked, account.EventSignedIn}) {
				t.Errorf("log order = %v, want user_sessions_revoked then signed_in", kinds)
			}
		})
	}
}
