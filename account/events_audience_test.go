package account_test

import (
	"testing"

	"github.com/cplieger/access/account"
)

// eventAudiences is who reads each kind's entries. accounts: admins, for a
// change an admin or the host made to an account, a mode or a token, a
// lock and a refused step included. own: the subject user too, for their
// own sign-ins, step-ups and credential, key and session changes.
var eventAudiences = map[account.EventKind]account.Audience{
	account.EventSignedIn: account.AudienceOwn, account.EventSessionRevoked: account.AudienceOwn,
	account.EventUserSessionsRevoked: account.AudienceOwn, account.EventSessionsExpired: account.AudienceOwn,
	account.EventPasswordSet: account.AudienceOwn, account.EventPasswordChanged: account.AudienceOwn,
	account.EventPasswordRemoved: account.AudienceOwn, account.EventPasskeyAdded: account.AudienceOwn,
	account.EventPasskeyRemoved: account.AudienceOwn, account.EventOIDCLinked: account.AudienceOwn,
	account.EventOIDCUnlinked: account.AudienceOwn, account.EventSetupTokenIssued: account.AudienceAccounts,
	account.EventKeyMinted: account.AudienceOwn, account.EventKeyRevoked: account.AudienceOwn,
	account.EventKeyRotated: account.AudienceOwn, account.EventKeyRightsChanged: account.AudienceOwn,
	account.EventKeyPaused: account.AudienceOwn, account.EventKeyResumed: account.AudienceOwn, account.EventSteppedUp: account.AudienceOwn,
	account.EventUserDisabled: account.AudienceAccounts, account.EventUserEnabled: account.AudienceAccounts,
	account.EventUserDeleted: account.AudienceAccounts, account.EventRightsChanged: account.AudienceAccounts, account.EventUserRenamed: account.AudienceAccounts,
	account.EventUserCreated: account.AudienceAccounts, account.EventInviteIssued: account.AudienceAccounts, account.EventInviteRevoked: account.AudienceAccounts,
	account.EventBrowserForgotten: account.AudienceOwn, account.EventPasswordAttacked: account.AudienceOwn, account.EventMethodLocked: account.AudienceAccounts, account.EventMethodReenabled: account.AudienceAccounts,
	account.EventProviderWithdrew: account.AudienceOwn,
	account.EventOwnerSet:         account.AudienceAccounts, account.EventOwnerRemoved: account.AudienceAccounts,
	account.EventSSOModeChanged: account.AudienceAccounts, account.EventTemporaryPasswordWithdrawn: account.AudienceAccounts,
	account.EventTemporaryPasswordSet: account.AudienceAccounts, account.EventTemporaryPasswordUsed: account.AudienceOwn,
	account.EventOIDCNotAdmitted: account.AudienceAccounts, account.EventRightsSynced: account.AudienceAccounts,
	account.EventTOTPAdded: account.AudienceOwn, account.EventTOTPReplaced: account.AudienceOwn,
	account.EventTOTPRemoved: account.AudienceOwn, account.EventRecoveryCodeIssued: account.AudienceOwn,
	account.EventRecoveryCodeUsed: account.AudienceOwn, account.EventRecoveryCodeReplaced: account.AudienceOwn,
	account.EventSecondFactorFailed: account.AudienceAccounts, account.EventSecondFactorReset: account.AudienceAccounts,
	account.EventAddressConfirmed: account.AudienceOwn, account.EventPasswordLinkSent: account.AudienceOwn, account.EventPasswordLinkUsed: account.AudienceOwn,
	account.EventUserApproved: account.AudienceAccounts, account.EventRegistrationExpired: account.AudienceAccounts, account.EventAccountsRestored: account.AudienceAccounts, account.EventAccountsReset: account.AudienceAccounts,
}

// TestEveryEventKindHasAudience: every kind EventKinds lists has the
// audience the table above gives it, and a kind outside the list has none.
func TestEveryEventKindHasAudience(t *testing.T) {
	kinds := account.EventKinds()
	if len(kinds) != len(eventAudiences) {
		t.Errorf("EventKinds lists %d kinds, the table %d", len(kinds), len(eventAudiences))
	}
	for _, k := range kinds {
		want, ok := eventAudiences[k]
		if !ok {
			t.Errorf("%s has no audience in the table", k)
		}
		if got := account.EventAudience(k); got != want {
			t.Errorf("EventAudience(%s) = %q, want %q", k, got, want)
		}
	}
	if got := account.EventAudience("myapp.thing"); got != "" {
		t.Errorf("EventAudience of an app kind = %q, want none", got)
	}
}
