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
	EventSteppedUp           EventKind = "stepped_up"
	EventUserDisabled        EventKind = "user_disabled"
	EventUserEnabled         EventKind = "user_enabled"
	EventUserDeleted         EventKind = "user_deleted"
	EventRoleChanged         EventKind = "role_changed"
	EventUserCreated         EventKind = "user_created"
	EventInviteIssued        EventKind = "invite_issued"
	EventMethodLocked        EventKind = "method_locked"    // a failure counter reached the cap; reported by the sweep, or by the Update that clears an unreported lock
	EventMethodReenabled     EventKind = "method_reenabled" // ReenableMethod, or a correct secret, cleared a reported lock, after its commit
	EventOwnerSet            EventKind = "owner_set"
	EventOwnerRemoved        EventKind = "owner_removed"
	EventSSOModeChanged      EventKind = "sso_mode_changed"
	// EventTemporaryPasswordWithdrawn is a dormant temporary password a
	// change that brings the user's methods back deleted.
	EventTemporaryPasswordWithdrawn EventKind = "temporary_password_withdrawn"
	// EventTemporaryPasswordSet is SetTemporaryPassword's issue.
	EventTemporaryPasswordSet EventKind = "temporary_password_set"
	// EventTemporaryPasswordUsed is a temporary password a password sign-in
	// matched and deleted, spent or, over plain HTTP where it cannot finish,
	// cancelled; or such a cancellation whose first write failed, written
	// later. Event.Plain names the transport it crossed; a plain entry's
	// At, IP and user agent are the verifying request's.
	EventTemporaryPasswordUsed EventKind = "temporary_password_used"
	// EventTemporaryPasswordReconciled is an owed cancellation a later write
	// settled with no record of that secret left to delete, whose use entry
	// an earlier write already stored, or whose record a new issue replaced
	// or whose user is gone; its commit makes that earlier state durable.
	EventTemporaryPasswordReconciled EventKind = "temporary_password_reconciled"
	// EventOIDCNotAdmitted is a token, or a pending link's carried claims,
	// Rules.OIDCAdmission refused; its UserID is zero at an invite
	// acceptance, a pending creation or admin link, and for an identity no
	// account is linked to.
	EventOIDCNotAdmitted EventKind = "oidc_not_admitted"
	// EventRoleSynced is a role an OIDC sign-in's SyncRole changed, naming
	// the user's sessions the change ended, and EventRoleSyncSkipped one it
	// left because the claim was unreadable.
	EventRoleSynced      EventKind = "role_synced"
	EventRoleSyncSkipped EventKind = "role_sync_skipped"
	EventTOTPAdded       EventKind = "totp_added"
	EventTOTPReplaced    EventKind = "totp_replaced"
	EventTOTPRemoved     EventKind = "totp_removed"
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
)

// eventKinds is every EventKind in declaration order, with the class its
// log entries take. The zero class marks the kind the log never holds: an
// entry of it fails its change.
var eventKinds = [...]struct {
	kind  EventKind
	class LogClass
}{
	{EventSignedIn, LogClassSession},
	{EventSessionRevoked, LogClassSession},
	{EventUserSessionsRevoked, LogClassChange},
	{EventSessionsExpired, ""},
	{EventPasswordSet, LogClassChange},
	{EventPasswordChanged, LogClassChange},
	{EventPasswordRemoved, LogClassChange},
	{EventPasskeyAdded, LogClassChange},
	{EventPasskeyRemoved, LogClassChange},
	{EventOIDCLinked, LogClassChange},
	{EventOIDCUnlinked, LogClassChange},
	{EventSetupTokenIssued, LogClassChange},
	{EventKeyMinted, LogClassChange},
	{EventKeyRevoked, LogClassChange},
	{EventKeyRotated, LogClassChange},
	{EventSteppedUp, LogClassSession},
	{EventUserDisabled, LogClassChange},
	{EventUserEnabled, LogClassChange},
	{EventUserDeleted, LogClassChange},
	{EventRoleChanged, LogClassChange},
	{EventUserCreated, LogClassChange},
	{EventInviteIssued, LogClassChange},
	{EventMethodLocked, LogClassChange},
	{EventMethodReenabled, LogClassChange},
	{EventOwnerSet, LogClassChange},
	{EventOwnerRemoved, LogClassChange},
	{EventSSOModeChanged, LogClassChange},
	{EventTemporaryPasswordWithdrawn, LogClassChange},
	{EventTemporaryPasswordSet, LogClassChange},
	{EventTemporaryPasswordUsed, LogClassSession},
	{EventTemporaryPasswordReconciled, LogClassSession},
	{EventOIDCNotAdmitted, LogClassSession},
	{EventRoleSynced, LogClassChange},
	{EventRoleSyncSkipped, LogClassChange},
	{EventTOTPAdded, LogClassChange},
	{EventTOTPReplaced, LogClassChange},
	{EventTOTPRemoved, LogClassChange},
	{EventRecoveryCodeIssued, LogClassChange},
	{EventRecoveryCodeUsed, LogClassChange},
	{EventRecoveryCodeReplaced, LogClassChange},
	{EventSecondFactorFailed, LogClassSession},
	{EventSecondFactorReset, LogClassChange},
	{EventUserApproved, LogClassChange},
	{EventRegistrationExpired, LogClassChange},
}

// EventKinds returns every EventKind, in declaration order.
func EventKinds() []EventKind {
	kinds := make([]EventKind, len(eventKinds))
	for i := range eventKinds {
		kinds[i] = eventKinds[i].kind
	}
	return kinds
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
	// Role is the new role of an EventRoleChanged or EventRoleSynced, the
	// kept one of an EventRoleSyncSkipped, the created user's of an
	// EventUserCreated and the invite's of an EventInviteIssued.
	Role       access.Role
	SessionIDs []string // sessions ended or rotated
	Actor      EventActor
	UserID     int64 // the account the event is about (target)
	// KeyID is the key of a key event, the issuing key of an
	// invite-accepting EventUserCreated whose token a key issued, and of a
	// temporary password an EventTemporaryPasswordWithdrawn withdrew or an
	// admin link's EventOIDCLinked spent.
	KeyID     int64
	PasskeyID int64 // passkey events
	// IssuerUserID is the user whose session issued the temporary password
	// of an EventTemporaryPasswordWithdrawn or an admin link's
	// EventOIDCLinked; it and KeyID are zero for one issued out of band.
	IssuerUserID int64
	// SSOMode and PreviousSSOMode are an EventSSOModeChanged's new and old
	// stored mode.
	SSOMode, PreviousSSOMode SSOMode
	// Seq is the Seq of the log entry this event's commit appended; 0 for
	// EventSessionsExpired, which the log does not hold.
	Seq     uint64
	Trusted bool // EventMethodLocked: which context locked
	// Plain is an EventTemporaryPasswordUsed or
	// EventTemporaryPasswordReconciled whose secret crossed plain HTTP, so a
	// reader of that network may hold it.
	Plain bool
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
func (s *Service) deliver(ev Event) { //nolint:gocritic // hugeParam: each event is built for this one call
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
