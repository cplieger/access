package account_test

import (
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
)

// recoveryTarget is a user holding what a recovery can end: two live
// sessions, three API keys, two passkeys under the current relying party
// and one under an old one.
func recoveryTarget(t *testing.T, f *pkFixture, u *access.User) {
	t.Helper()
	storeTOTP(t, f.mem, u)
	storeRecoveryCode(t, f.mem, u)
	for range 2 {
		putSession(t, f.mem, liveSession(t, u))
	}
	for range 3 {
		f.keyPrincipalFor(t, nil, u, time.Time{}, nil)
	}
	addPasskey(t, f.mem, u, f.rp.ID())
	addPasskey(t, f.mem, u, f.rp.ID())
	addPasskey(t, f.mem, u, "old.example")
}

// journalled counts what the events after mark ended for userID: the
// session IDs of its user_sessions_revoked entries, its key_revoked and its
// passkey_removed entries.
func journalled(evs []account.Event, userID int64) account.RecoveryCounts {
	var c account.RecoveryCounts
	for i := range evs {
		if evs[i].UserID != userID {
			continue
		}
		switch evs[i].Kind {
		case account.EventUserSessionsRevoked:
			c.Sessions += len(evs[i].SessionIDs)
		case account.EventKeyRevoked:
			c.Keys++
		case account.EventPasskeyRemoved:
			c.Passkeys++
		}
	}
	return c
}

// TestRecoveryCountsReportWhatEnded checks that each admin-channel
// recovery answers the sessions it ended, the keys it revoked and the
// passkeys it removed, zero for what it keeps, each equal to what the log
// records of that change.
func TestRecoveryCountsReportWhatEnded(t *testing.T) {
	t.Parallel()
	cli := account.OutOfBand("cli")
	issue := func(in account.TemporaryPasswordOptions) func(*testing.T, *sfFixture, *access.User) (account.RecoveryCounts, error) {
		return func(t *testing.T, f *sfFixture, u *access.User) (account.RecoveryCounts, error) {
			issued, err := f.svc.SetTemporaryPassword(t.Context(), cli, u.ID, in)
			return issued.Counts, err
		}
	}
	for _, tc := range []struct {
		run  func(*testing.T, *sfFixture, *access.User) (account.RecoveryCounts, error)
		name string
		want account.RecoveryCounts
	}{
		{
			name: "reset_second_factor",
			run: func(t *testing.T, f *sfFixture, u *access.User) (account.RecoveryCounts, error) {
				return f.svc.ResetSecondFactor(t.Context(), cli, u.ID)
			},
			want: account.RecoveryCounts{Sessions: 2},
		},
		{name: "temporary_password", run: issue(account.TemporaryPasswordOptions{}), want: account.RecoveryCounts{Sessions: 2, Keys: 3}},
		{name: "temporary_password_keep_keys", run: issue(account.TemporaryPasswordOptions{KeepKeys: true}), want: account.RecoveryCounts{Sessions: 2}},
		{name: "temporary_password_revoke_passkeys", run: issue(account.TemporaryPasswordOptions{RevokePasskeys: true}), want: account.RecoveryCounts{Sessions: 2, Keys: 3, Passkeys: 3}},
		{
			name: "temporary_password_revoke_passkeys_keep_keys",
			run:  issue(account.TemporaryPasswordOptions{RevokePasskeys: true, KeepKeys: true}),
			want: account.RecoveryCounts{Sessions: 2, Passkeys: 3},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := issueFixture(t, account.Rules{SecondFactorOptional: true}, nil)
			mustOwner(t, f.mem, "root")
			u := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
			recoveryTarget(t, f.pkFixture, u)
			mark := len(f.events.all())
			got, err := tc.run(t, f, u)
			if err != nil {
				t.Fatalf("recovery = %v", err)
			}
			if got != tc.want {
				t.Errorf("counts = %+v, want %+v", got, tc.want)
			}
			if logged := journalled(f.events.all()[mark:], u.ID); got != logged {
				t.Errorf("counts = %+v, the log records %+v", got, logged)
			}
		})
	}
	// A relink counts the sessions its unlink ended with the issue's
	// keys and passkeys.
	for _, tc := range []struct {
		name string
		in   account.TemporaryPasswordOptions
		want account.RecoveryCounts
	}{
		{name: "relink", want: account.RecoveryCounts{Sessions: 2, Keys: 3}},
		{name: "relink_revoke_passkeys", in: account.TemporaryPasswordOptions{RevokePasskeys: true}, want: account.RecoveryCounts{Sessions: 2, Keys: 3, Passkeys: 3}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f, _, alice := adminLinkFixture(t, pwOptions{}, nil)
			linkIdentity(t, f.mem, alice, access.OIDCIdentity{Issuer: oidcIssuer, Subject: "alice-old"})
			recoveryTarget(t, f.pkFixture, alice)
			mark := len(f.events.all())
			issued, err := f.svc.AdminRelinkOIDC(t.Context(), cli, alice.ID, tc.in)
			if err != nil {
				t.Fatalf("AdminRelinkOIDC = %v", err)
			}
			if issued.Counts != tc.want {
				t.Errorf("counts = %+v, want %+v", issued.Counts, tc.want)
			}
			if logged := journalled(f.events.all()[mark:], alice.ID); issued.Counts != logged {
				t.Errorf("counts = %+v, the log records %+v", issued.Counts, logged)
			}
		})
	}
	// With nothing left to end, every count is zero.
	t.Run("nothing_held", func(t *testing.T) {
		t.Parallel()
		f := issueFixture(t, account.Rules{SecondFactorOptional: true}, nil)
		mustOwner(t, f.mem, "root")
		u := passwordUser(t, f.mem, f.hasher, "alice", goodPassword)
		storeTOTP(t, f.mem, u)
		got, err := f.svc.ResetSecondFactor(t.Context(), cli, u.ID)
		if err != nil || got != (account.RecoveryCounts{}) {
			t.Errorf("ResetSecondFactor = %+v, %v; want zero counts", got, err)
		}
		issued, err := f.svc.SetTemporaryPassword(t.Context(), cli, u.ID, account.TemporaryPasswordOptions{RevokePasskeys: true})
		if err != nil || issued.Counts != (account.RecoveryCounts{}) {
			t.Errorf("SetTemporaryPassword = %+v, %v; want zero counts", issued.Counts, err)
		}
	})
}
