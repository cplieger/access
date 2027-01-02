package account

import (
	"cmp"
	"context"
	"log/slog"
	"slices"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/go/core/slogx"
)

// EventKind names what an Event reports.
type EventKind string

// The event kinds.
const (
	EventSignedIn            EventKind = "signed_in"
	EventSessionRevoked      EventKind = "session_revoked"
	EventUserSessionsRevoked EventKind = "user_sessions_revoked"
	EventSessionsExpired     EventKind = "sessions_expired" // the sweep deleted expired sessions; after a call that returns nil
	EventPasswordSet         EventKind = "password_set"
	EventPasswordChanged     EventKind = "password_changed"
	EventPasswordRemoved     EventKind = "password_removed"
	EventPasskeyAdded        EventKind = "passkey_added"
	EventPasskeyRemoved      EventKind = "passkey_removed"
	EventOIDCLinked          EventKind = "oidc_linked"
	EventOIDCUnlinked        EventKind = "oidc_unlinked"
	EventSetupTokenIssued    EventKind = "setup_token_issued" //nolint:gosec // G101: an event name, not a credential
	EventKeyMinted           EventKind = "key_minted"
	EventKeyRevoked          EventKind = "key_revoked"
	EventKeyRotated          EventKind = "key_rotated"
	EventKeyRightsChanged    EventKind = "key_rights_changed" // Added and Removed hold the rights
	EventKeyPaused           EventKind = "key_paused"
	EventKeyResumed          EventKind = "key_resumed"
	EventSteppedUp           EventKind = "stepped_up"
	EventUserDisabled        EventKind = "user_disabled"
	EventUserEnabled         EventKind = "user_enabled"
	EventUserDeleted         EventKind = "user_deleted"
	EventRightsChanged       EventKind = "rights_changed"
	EventUserRenamed         EventKind = "user_renamed"
	EventAddressConfirmed    EventKind = "address_confirmed" // mail to the user's name reached them
	EventUserCreated         EventKind = "user_created"
	EventInviteIssued        EventKind = "invite_issued"
	EventInviteRevoked       EventKind = "invite_revoked"
	EventMethodLocked        EventKind = "method_locked" // a failure counter reached the cap; reported by the sweep, or by the Update that clears an unreported lock
	// EventPasswordAttacked is ten wrong passwords in a row from browsers the account does
	// not know, reported by the sweep: once, until a right one or a new one ends the row.
	EventPasswordAttacked EventKind = "password_attacked"
	EventMethodReenabled  EventKind = "method_reenabled" // a binding of the method ended a lock, or a correct secret its own reported one, after its commit
	// EventBrowserForgotten is a browser an account no longer knows: its person
	// forgot it, which ended the sessions in SessionIDs, or ten failed tries in
	// a row did (LogDetailBrowserFailures), which ended none.
	EventBrowserForgotten EventKind = "browser_forgotten"
	// EventProviderWithdrew is a user the single sign-on provider lets in no more,
	// why in the log entry's Detail (an access.Away). It ended the sessions in
	// SessionIDs, and of an account managed there alone the API keys and
	// invitations rest.
	EventProviderWithdrew EventKind = "provider_withdrew"
	EventOwnerSet         EventKind = "owner_set"
	EventOwnerRemoved     EventKind = "owner_removed"
	EventSSOModeChanged   EventKind = "sso_mode_changed"
	// EventTemporaryPasswordWithdrawn is a temporary password a change
	// deleted: a dormant one as the user's methods came back, or one an admin
	// gave as the user was disabled.
	EventTemporaryPasswordWithdrawn EventKind = "temporary_password_withdrawn"
	// EventTemporaryPasswordSet is the issue of one: by GiveTemporaryPassword,
	// SetTemporaryPassword or AdminRelinkOIDC.
	EventTemporaryPasswordSet EventKind = "temporary_password_set"
	// EventTemporaryPasswordUsed is a temporary password a password sign-in
	// matched and deleted, spent into a pending sign-in.
	EventTemporaryPasswordUsed EventKind = "temporary_password_used"
	// EventPasswordLinkSent is a link for a new password on its way to the user's
	// address, for whoever asked: nobody knows who.
	EventPasswordLinkSent EventKind = "password_link_sent"
	// EventPasswordLinkUsed is such a link that ended in a new password or passkey.
	EventPasswordLinkUsed EventKind = "password_link_used"
	// EventOIDCNotAdmitted is a token, or a pending link's carried claims,
	// Rules.OIDCAdmission refused; its UserID is zero at an invite
	// acceptance, a pending creation or admin link, and for an identity no
	// account is linked to.
	EventOIDCNotAdmitted EventKind = "oidc_not_admitted"
	// EventRightsSynced is a change of rights by SyncRights at an OIDC sign-in or
	// step-up, naming the user's sessions the change ended.
	EventRightsSynced EventKind = "rights_synced"
	EventTOTPAdded    EventKind = "totp_added"
	EventTOTPReplaced EventKind = "totp_replaced"
	EventTOTPRemoved  EventKind = "totp_removed"
	// EventRecoveryCodeIssued is a recovery code a binding issued,
	// EventRecoveryCodeUsed one a pending enrolment's finish spent, and
	// EventRecoveryCodeReplaced one RegenerateRecoveryCode drew in place of
	// the user's last.
	EventRecoveryCodeIssued   EventKind = "recovery_code_issued"
	EventRecoveryCodeUsed     EventKind = "recovery_code_used"
	EventRecoveryCodeReplaced EventKind = "recovery_code_replaced"
	// EventSecondFactorFailed is a pending sign-in's first refused second
	// step; later refusals on the same ticket add nothing, since the
	// failure record counts them. A refused code's entry carries the
	// CodeError Reason as its Detail.
	EventSecondFactorFailed EventKind = "second_factor_failed"
	// EventSecondFactorReset is ResetSecondFactor's deletion of a user's
	// TOTP record and recovery code.
	EventSecondFactorReset EventKind = "second_factor_reset"
	// EventUserApproved is the enable of an account waiting for approval,
	// in place of EventUserEnabled.
	EventUserApproved EventKind = "user_approved"
	// EventRegistrationExpired is the sweep's deletion of an account that
	// waited for approval longer than WaitingRegistrationLifetime.
	EventRegistrationExpired EventKind = "registration_expired"
	// EventAccountsRestored is an older state of the accounts taking the
	// place of a newer one, which a store writes itself, about nobody.
	// Whoever follows the log reads LogHead.History.
	EventAccountsRestored EventKind = "accounts_restored"
	// EventAccountsReset is a reset of the accounts on the server, the first
	// entry of the new store ([Service.AccountsReset]).
	EventAccountsReset EventKind = "accounts_reset"
)

// Audience is who a live event of an EventKind may be sent to. In the log an
// admin reads every entry (SecurityLog), and a person every entry about their own
// account (Activity).
type Audience string

// The audiences.
const (
	AudienceAccounts Audience = "accounts"
	AudienceOwn      Audience = "own"
)

// EventAudience is who k's events may be sent to: AudienceAccounts for a change
// an admin or the host made to an account, a mode or a token, a lock and a
// refused step included; AudienceOwn for the subject's own sign-ins,
// step-ups and credential, key and session changes, which that user reads
// too. A kind outside EventKinds, an app's included, has none.
func EventAudience(k EventKind) Audience {
	for i := range eventKinds {
		if eventKinds[i].kind == k {
			return eventKinds[i].audience
		}
	}
	return ""
}

// holdEnd is which held requests a committed event of a kind ends.
type holdEnd uint8

const (
	holdsUnclassified holdEnd = iota // a row not yet decided
	holdsKept
	holdsOfSessions // the holds of Event.SessionIDs
	holdsOfKey      // the holds of Event.KeyID, both secrets
	holdsButKeys    // every hold acting as Event.UserID but those of their API keys, which a way to sign in says nothing about
	holdsOfUser     // every hold acting as Event.UserID, whatever its credential
)

// eventKinds is every EventKind in declaration order, with the class its
// log entries take, their audience and the holds a committed event of it ends.
// The zero class marks the kind the log never holds: an entry of it fails its
// change.
var eventKinds = [...]struct {
	kind     EventKind
	class    LogClass
	audience Audience
	ends     holdEnd
	line     eventLine // nil for the kind a store writes while the app is stopped
}{
	{EventSignedIn, LogClassSession, AudienceOwn, holdsKept, told("auth.sign_in.succeeded")},
	{EventSessionRevoked, LogClassSession, AudienceOwn, holdsOfSessions, told("auth.session.revoked")},
	{EventUserSessionsRevoked, LogClassChange, AudienceOwn, holdsOfSessions, told("auth.session.all_revoked")},
	{EventSessionsExpired, "", AudienceOwn, holdsOfSessions, told("auth.session.expired")},
	{EventPasswordSet, LogClassChange, AudienceOwn, holdsButKeys, told("auth.password.set")},
	{EventPasswordChanged, LogClassChange, AudienceOwn, holdsButKeys, told("auth.password.changed")},
	{EventPasswordRemoved, LogClassChange, AudienceOwn, holdsButKeys, told("auth.password.removed")},
	{EventPasskeyAdded, LogClassChange, AudienceOwn, holdsButKeys, told("auth.passkey.added")},
	{EventPasskeyRemoved, LogClassChange, AudienceOwn, holdsButKeys, told("auth.passkey.removed")},
	{EventOIDCLinked, LogClassChange, AudienceOwn, holdsButKeys, told("auth.oidc.linked")},
	{EventOIDCUnlinked, LogClassChange, AudienceOwn, holdsButKeys, told("auth.oidc.unlinked")},
	{EventSetupTokenIssued, LogClassChange, AudienceAccounts, holdsKept, told("auth.setup_token.issued")},
	{EventKeyMinted, LogClassChange, AudienceOwn, holdsOfUser, told("auth.api_key.created")},
	{EventKeyRevoked, LogClassChange, AudienceOwn, holdsOfKey, told("auth.api_key.revoked")},
	{EventKeyRotated, LogClassChange, AudienceOwn, holdsOfUser, told("auth.api_key.rotated")},
	{EventKeyRightsChanged, LogClassChange, AudienceOwn, holdsOfKey, told("auth.api_key.rights_changed")},
	{EventKeyPaused, LogClassChange, AudienceOwn, holdsOfKey, told("auth.api_key.paused")},
	{EventKeyResumed, LogClassChange, AudienceOwn, holdsKept, told("auth.api_key.resumed")},
	{EventSteppedUp, LogClassSession, AudienceOwn, holdsOfSessions, told("auth.step_up.succeeded")},
	{EventUserDisabled, LogClassChange, AudienceAccounts, holdsOfUser, told("auth.user.disabled")},
	{EventUserEnabled, LogClassChange, AudienceAccounts, holdsKept, told("auth.user.enabled")},
	{EventUserDeleted, LogClassChange, AudienceAccounts, holdsOfUser, told("auth.user.deleted")},
	{EventRightsChanged, LogClassChange, AudienceAccounts, holdsOfUser, told("auth.user.rights_changed")},
	{EventUserRenamed, LogClassChange, AudienceAccounts, holdsKept, told("auth.user.renamed")},
	{EventAddressConfirmed, LogClassChange, AudienceOwn, holdsKept, told("auth.address.confirmed")},
	{EventUserCreated, LogClassChange, AudienceAccounts, holdsKept, told("auth.user.created")},
	{EventInviteIssued, LogClassChange, AudienceAccounts, holdsKept, told("auth.invite.issued")},
	{EventInviteRevoked, LogClassChange, AudienceAccounts, holdsKept, told("auth.invite.revoked")},
	{EventMethodLocked, LogClassChange, AudienceAccounts, holdsKept, warned("auth.method.locked")},
	{EventPasswordAttacked, LogClassSession, AudienceOwn, holdsKept, warned("auth.password.attacked")},
	{EventMethodReenabled, LogClassChange, AudienceAccounts, holdsKept, told("auth.method.unlocked")},
	{EventBrowserForgotten, LogClassSession, AudienceOwn, holdsOfSessions, told("auth.browser.forgotten")},
	{EventProviderWithdrew, LogClassChange, AudienceOwn, holdsOfUser, told("auth.oidc.withdrawn")},
	{EventOwnerSet, LogClassChange, AudienceAccounts, holdsOfUser, told("auth.owner.set")},
	{EventOwnerRemoved, LogClassChange, AudienceAccounts, holdsOfUser, told("auth.owner.removed")},
	{EventSSOModeChanged, LogClassChange, AudienceAccounts, holdsKept, told("auth.oidc.mode_changed")},
	{EventTemporaryPasswordWithdrawn, LogClassChange, AudienceAccounts, holdsButKeys, told("auth.temporary_password.withdrawn")},
	{EventTemporaryPasswordSet, LogClassChange, AudienceAccounts, holdsButKeys, told("auth.temporary_password.issued")},
	{EventTemporaryPasswordUsed, LogClassSession, AudienceOwn, holdsKept, told("auth.temporary_password.used")},
	{EventPasswordLinkSent, LogClassSession, AudienceOwn, holdsKept, told("auth.password_link.sent")},
	{EventPasswordLinkUsed, LogClassChange, AudienceOwn, holdsButKeys, told("auth.password_link.used")},
	{EventOIDCNotAdmitted, LogClassSession, AudienceAccounts, holdsKept, told("auth.oidc.not_admitted")},
	{EventRightsSynced, LogClassChange, AudienceAccounts, holdsOfUser, told("auth.user.rights_synced")},
	{EventTOTPAdded, LogClassChange, AudienceOwn, holdsButKeys, told("auth.totp.added")},
	{EventTOTPReplaced, LogClassChange, AudienceOwn, holdsButKeys, told("auth.totp.replaced")},
	{EventTOTPRemoved, LogClassChange, AudienceOwn, holdsButKeys, told("auth.totp.removed")},
	{EventRecoveryCodeIssued, LogClassChange, AudienceOwn, holdsButKeys, told("auth.recovery_code.issued")},
	{EventRecoveryCodeUsed, LogClassChange, AudienceOwn, holdsButKeys, told("auth.recovery_code.used")},
	{EventRecoveryCodeReplaced, LogClassChange, AudienceOwn, holdsButKeys, told("auth.recovery_code.replaced")},
	{EventSecondFactorFailed, LogClassSession, AudienceAccounts, holdsKept, told("auth.second_factor.failed")},
	{EventSecondFactorReset, LogClassChange, AudienceAccounts, holdsButKeys, told("auth.second_factor.reset")},
	{EventUserApproved, LogClassChange, AudienceAccounts, holdsKept, told("auth.user.approved")},
	{EventRegistrationExpired, LogClassChange, AudienceAccounts, holdsOfUser, told("auth.registration.expired")},
	{EventAccountsRestored, LogClassChange, AudienceAccounts, holdsKept, nil},
	{EventAccountsReset, LogClassChange, AudienceAccounts, holdsKept, told("auth.accounts.reset")},
}

// EventKinds returns every EventKind, in declaration order.
func EventKinds() []EventKind {
	kinds := make([]EventKind, len(eventKinds))
	for i := range eventKinds {
		kinds[i] = eventKinds[i].kind
	}
	return kinds
}

// EndsStreams reports whether a committed event of kind k ends the held
// requests ([access.Authenticator.Hold]) of the sessions, key or user it is
// about. A kind this package does not declare, such as an app's own, ends
// them.
func (k EventKind) EndsStreams() bool { return holdScopeOf(k) != holdsKept }

// holdScopeOf is which holds an event of kind k ends: its user's for a
// kind with no row or an unclassified one.
func holdScopeOf(k EventKind) holdEnd {
	for i := range eventKinds {
		if eventKinds[i].kind == k && eventKinds[i].ends != holdsUnclassified {
			return eventKinds[i].ends
		}
	}
	return holdsOfUser
}

// classOf is k's retention class; empty for a kind the log never holds.
func classOf(k EventKind) LogClass {
	for i := range eventKinds {
		if eventKinds[i].kind == k {
			return eventKinds[i].class
		}
	}
	return ""
}

// Event is one committed change, delivered to Config.OnEvent after the
// Update that made it returns nil. Delivery is at most once: a crash
// between the commit and the dispatch loses the event, never its log entry.
type Event struct {
	At     time.Time
	Kind   EventKind
	Method access.Method // sign-in, step-up, lock, re-enable and a refused second step
	// Added and Removed are the rights an EventRightsChanged or
	// EventRightsSynced gave and took. Added is also what an EventUserCreated
	// or EventInviteIssued gives, and Removed what an EventInviteRevoked no
	// longer does.
	Added, Removed []string
	SessionIDs     []string // sessions ended or rotated
	Actor          EventActor
	UserID         int64 // the account the event is about (target)
	// KeyID is the key of a key event, and the issuing key of an
	// invite-accepting EventUserCreated whose token a key issued.
	KeyID     int64
	PasskeyID int64 // passkey events
	// BrowserID is the known browser ([access.Browser]) of an EventSignedIn or
	// EventSteppedUp, of an EventPasswordSet or EventPasskeyAdded in place of a temporary
	// password, and of an EventBrowserForgotten that is about one.
	// NewBrowser is whether the account did not know it before.
	BrowserID  string
	NewBrowser bool
	// SSOMode and PreviousSSOMode are an EventSSOModeChanged's new and old
	// stored mode.
	SSOMode, PreviousSSOMode SSOMode
	// Seq is the Seq of the log entry this event's commit appended; 0 for
	// EventSessionsExpired, which the log does not hold.
	Seq uint64
}

// EventActor is who caused an Event; the zero value is no actor (the
// sweep, an anonymous caller).
type EventActor struct {
	SessionID string
	OutOfBand string // the channel; empty for a principal
	UserID    int64
	KeyID     int64
}

// deliver hands ev to Config.OnEvent in the calling goroutine. A panic in
// the hook is recovered and logged at ERROR (slogx.PanicAttrs): the write has
// committed, and the operation must not fail after the fact.
func (s *Service) deliver(ev Event) {
	if s.onEvent == nil {
		return
	}
	defer func() {
		if r := recover(); r != nil {
			s.logger().LogAttrs(context.Background(), slog.LevelError, "access.hook.panicked", append(slogx.PanicAttrs(r), slog.String("detail", "Config.OnEvent panicked; the change it was told of is saved"), slog.String("kind", string(ev.Kind)))...)
		}
	}()
	s.onEvent(ev)
}

// sessionsExpired groups one cleanup call's refs into one
// EventSessionsExpired per user, in ascending UserID, each with its IDs
// sorted, from the refs alone.
func sessionsExpired(refs []access.SessionRef, at time.Time) []Event {
	byUser := make(map[int64][]string)
	for _, r := range refs {
		byUser[r.UserID] = append(byUser[r.UserID], r.ID)
	}
	events := make([]Event, 0, len(byUser))
	for userID, ids := range byUser {
		slices.Sort(ids)
		events = append(events, Event{Kind: EventSessionsExpired, At: at, UserID: userID, SessionIDs: ids})
	}
	slices.SortFunc(events, func(a, b Event) int { return cmp.Compare(a.UserID, b.UserID) })
	return events
}
