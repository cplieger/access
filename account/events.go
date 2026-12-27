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
	EventMethodReenabled     EventKind = "method_reenabled" // a binding of the method ended a lock, or a correct secret its own reported one, after its commit
	EventOwnerSet            EventKind = "owner_set"
	EventOwnerRemoved        EventKind = "owner_removed"
	EventSSOModeChanged      EventKind = "sso_mode_changed"
	// EventTemporaryPasswordWithdrawn is a dormant temporary password a
	// change that brings the user's methods back deleted.
	EventTemporaryPasswordWithdrawn EventKind = "temporary_password_withdrawn"
	// EventTemporaryPasswordSet is SetTemporaryPassword's issue.
	EventTemporaryPasswordSet EventKind = "temporary_password_set"
	// EventTemporaryPasswordUsed is a temporary password a password sign-in
	// matched and deleted, spent into a pending sign-in.
	EventTemporaryPasswordUsed EventKind = "temporary_password_used"
	// EventOIDCNotAdmitted is a token, or a pending link's carried claims,
	// Rules.OIDCAdmission refused; its UserID is zero at an invite
	// acceptance, a pending creation or admin link, and for an identity no
	// account is linked to.
	EventOIDCNotAdmitted EventKind = "oidc_not_admitted"
	// EventRoleSynced is a role SyncRole changed at an OIDC sign-in or
	// step-up, naming the user's sessions the change ended.
	EventRoleSynced   EventKind = "role_synced"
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
)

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
// log entries take and the holds a committed event of it ends. The zero
// class marks the kind the log never holds: an entry of it fails its
// change.
var eventKinds = [...]struct {
	kind  EventKind
	class LogClass
	ends  holdEnd
}{
	{EventSignedIn, LogClassSession, holdsKept},
	{EventSessionRevoked, LogClassSession, holdsOfSessions},
	{EventUserSessionsRevoked, LogClassChange, holdsOfSessions},
	{EventSessionsExpired, "", holdsOfSessions},
	{EventPasswordSet, LogClassChange, holdsOfUser},
	{EventPasswordChanged, LogClassChange, holdsOfUser},
	{EventPasswordRemoved, LogClassChange, holdsOfUser},
	{EventPasskeyAdded, LogClassChange, holdsOfUser},
	{EventPasskeyRemoved, LogClassChange, holdsOfUser},
	{EventOIDCLinked, LogClassChange, holdsOfUser},
	{EventOIDCUnlinked, LogClassChange, holdsOfUser},
	{EventSetupTokenIssued, LogClassChange, holdsKept},
	{EventKeyMinted, LogClassChange, holdsOfUser},
	{EventKeyRevoked, LogClassChange, holdsOfKey},
	{EventKeyRotated, LogClassChange, holdsOfUser},
	{EventSteppedUp, LogClassSession, holdsOfSessions},
	{EventUserDisabled, LogClassChange, holdsOfUser},
	{EventUserEnabled, LogClassChange, holdsKept},
	{EventUserDeleted, LogClassChange, holdsOfUser},
	{EventRoleChanged, LogClassChange, holdsOfUser},
	{EventUserCreated, LogClassChange, holdsKept},
	{EventInviteIssued, LogClassChange, holdsKept},
	{EventMethodLocked, LogClassChange, holdsKept},
	{EventMethodReenabled, LogClassChange, holdsKept},
	{EventOwnerSet, LogClassChange, holdsOfUser},
	{EventOwnerRemoved, LogClassChange, holdsOfUser},
	{EventSSOModeChanged, LogClassChange, holdsKept},
	{EventTemporaryPasswordWithdrawn, LogClassChange, holdsOfUser},
	{EventTemporaryPasswordSet, LogClassChange, holdsOfUser},
	{EventTemporaryPasswordUsed, LogClassSession, holdsKept},
	{EventOIDCNotAdmitted, LogClassSession, holdsKept},
	{EventRoleSynced, LogClassChange, holdsOfUser},
	{EventTOTPAdded, LogClassChange, holdsOfUser},
	{EventTOTPReplaced, LogClassChange, holdsOfUser},
	{EventTOTPRemoved, LogClassChange, holdsOfUser},
	{EventRecoveryCodeIssued, LogClassChange, holdsOfUser},
	{EventRecoveryCodeUsed, LogClassChange, holdsOfUser},
	{EventRecoveryCodeReplaced, LogClassChange, holdsOfUser},
	{EventSecondFactorFailed, LogClassSession, holdsKept},
	{EventSecondFactorReset, LogClassChange, holdsOfUser},
	{EventUserApproved, LogClassChange, holdsKept},
	{EventRegistrationExpired, LogClassChange, holdsOfUser},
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
	// Role is the new role of an EventRoleChanged or EventRoleSynced, the
	// created user's of an EventUserCreated and the invite's of an
	// EventInviteIssued.
	Role       access.Role
	SessionIDs []string // sessions ended or rotated
	Actor      EventActor
	UserID     int64 // the account the event is about (target)
	// KeyID is the key of a key event, and the issuing key of an
	// invite-accepting EventUserCreated whose token a key issued.
	KeyID     int64
	PasskeyID int64 // passkey events
	// SSOMode and PreviousSSOMode are an EventSSOModeChanged's new and old
	// stored mode.
	SSOMode, PreviousSSOMode SSOMode
	// Seq is the Seq of the log entry this event's commit appended; 0 for
	// EventSessionsExpired, which the log does not hold.
	Seq     uint64
	Trusted bool // EventMethodLocked: which context locked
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
