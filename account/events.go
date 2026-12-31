package account

import (
	"cmp"
	"slices"
	"time"

	"github.com/cplieger/access"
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
	EventUserCreated         EventKind = "user_created"
	EventInviteIssued        EventKind = "invite_issued"
	EventInviteRevoked       EventKind = "invite_revoked"
	EventMethodLocked        EventKind = "method_locked"    // a failure counter reached the cap; reported by the sweep, or by the Update that clears an unreported lock
	EventMethodReenabled     EventKind = "method_reenabled" // a binding of the method ended a lock, or a correct secret its own reported one, after its commit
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
}{
	{EventSignedIn, LogClassSession, AudienceOwn, holdsKept},
	{EventSessionRevoked, LogClassSession, AudienceOwn, holdsOfSessions},
	{EventUserSessionsRevoked, LogClassChange, AudienceOwn, holdsOfSessions},
	{EventSessionsExpired, "", AudienceOwn, holdsOfSessions},
	{EventPasswordSet, LogClassChange, AudienceOwn, holdsOfUser},
	{EventPasswordChanged, LogClassChange, AudienceOwn, holdsOfUser},
	{EventPasswordRemoved, LogClassChange, AudienceOwn, holdsOfUser},
	{EventPasskeyAdded, LogClassChange, AudienceOwn, holdsOfUser},
	{EventPasskeyRemoved, LogClassChange, AudienceOwn, holdsOfUser},
	{EventOIDCLinked, LogClassChange, AudienceOwn, holdsOfUser},
	{EventOIDCUnlinked, LogClassChange, AudienceOwn, holdsOfUser},
	{EventSetupTokenIssued, LogClassChange, AudienceAccounts, holdsKept},
	{EventKeyMinted, LogClassChange, AudienceOwn, holdsOfUser},
	{EventKeyRevoked, LogClassChange, AudienceOwn, holdsOfKey},
	{EventKeyRotated, LogClassChange, AudienceOwn, holdsOfUser},
	{EventKeyRightsChanged, LogClassChange, AudienceOwn, holdsOfKey},
	{EventKeyPaused, LogClassChange, AudienceOwn, holdsOfKey},
	{EventKeyResumed, LogClassChange, AudienceOwn, holdsKept},
	{EventSteppedUp, LogClassSession, AudienceOwn, holdsOfSessions},
	{EventUserDisabled, LogClassChange, AudienceAccounts, holdsOfUser},
	{EventUserEnabled, LogClassChange, AudienceAccounts, holdsKept},
	{EventUserDeleted, LogClassChange, AudienceAccounts, holdsOfUser},
	{EventRightsChanged, LogClassChange, AudienceAccounts, holdsOfUser},
	{EventUserRenamed, LogClassChange, AudienceAccounts, holdsKept},
	{EventUserCreated, LogClassChange, AudienceAccounts, holdsKept},
	{EventInviteIssued, LogClassChange, AudienceAccounts, holdsKept},
	{EventInviteRevoked, LogClassChange, AudienceAccounts, holdsKept},
	{EventMethodLocked, LogClassChange, AudienceAccounts, holdsKept},
	{EventMethodReenabled, LogClassChange, AudienceAccounts, holdsKept},
	{EventBrowserForgotten, LogClassSession, AudienceOwn, holdsOfSessions},
	{EventProviderWithdrew, LogClassChange, AudienceOwn, holdsOfUser},
	{EventOwnerSet, LogClassChange, AudienceAccounts, holdsOfUser},
	{EventOwnerRemoved, LogClassChange, AudienceAccounts, holdsOfUser},
	{EventSSOModeChanged, LogClassChange, AudienceAccounts, holdsKept},
	{EventTemporaryPasswordWithdrawn, LogClassChange, AudienceAccounts, holdsOfUser},
	{EventTemporaryPasswordSet, LogClassChange, AudienceAccounts, holdsOfUser},
	{EventTemporaryPasswordUsed, LogClassSession, AudienceOwn, holdsKept},
	{EventOIDCNotAdmitted, LogClassSession, AudienceAccounts, holdsKept},
	{EventRightsSynced, LogClassChange, AudienceAccounts, holdsOfUser},
	{EventTOTPAdded, LogClassChange, AudienceOwn, holdsOfUser},
	{EventTOTPReplaced, LogClassChange, AudienceOwn, holdsOfUser},
	{EventTOTPRemoved, LogClassChange, AudienceOwn, holdsOfUser},
	{EventRecoveryCodeIssued, LogClassChange, AudienceOwn, holdsOfUser},
	{EventRecoveryCodeUsed, LogClassChange, AudienceOwn, holdsOfUser},
	{EventRecoveryCodeReplaced, LogClassChange, AudienceOwn, holdsOfUser},
	{EventSecondFactorFailed, LogClassSession, AudienceAccounts, holdsKept},
	{EventSecondFactorReset, LogClassChange, AudienceAccounts, holdsOfUser},
	{EventUserApproved, LogClassChange, AudienceAccounts, holdsKept},
	{EventRegistrationExpired, LogClassChange, AudienceAccounts, holdsOfUser},
	{EventAccountsRestored, LogClassChange, AudienceAccounts, holdsKept},
	{EventAccountsReset, LogClassChange, AudienceAccounts, holdsKept},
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
	// EventSteppedUp, and of an EventBrowserForgotten that is about one.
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
// the hook is recovered and logged at ERROR (panicAttrs): the write has
// committed, and the operation must not fail after the fact.
func (s *Service) deliver(ev Event) {
	if s.onEvent == nil {
		return
	}
	defer func() {
		if r := recover(); r != nil {
			s.logger().Error("account: OnEvent panicked", append([]any{"kind", string(ev.Kind)}, panicAttrs(r)...)...)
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
