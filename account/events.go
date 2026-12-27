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
	EventUserRenamed         EventKind = "user_renamed"
	EventUserCreated         EventKind = "user_created"
	EventInviteIssued        EventKind = "invite_issued"
	EventInviteRevoked       EventKind = "invite_revoked"
	EventMethodLocked        EventKind = "method_locked"    // a failure counter reached the cap; reported by the sweep, or by the Update that clears an unreported lock
	EventMethodReenabled     EventKind = "method_reenabled" // a binding of the method ended a lock, or a correct secret its own reported one, after its commit
	EventOwnerSet            EventKind = "owner_set"
	EventOwnerRemoved        EventKind = "owner_removed"
	EventSSOModeChanged      EventKind = "sso_mode_changed"
	// EventOIDCNotAdmitted is a token, or a pending link's carried claims,
	// Rules.OIDCAdmission refused; its UserID is zero at an invite
	// acceptance or a pending creation, and for an identity no account is
	// linked to.
	EventOIDCNotAdmitted EventKind = "oidc_not_admitted"
	// EventRoleSynced is a role SyncRole changed at an OIDC sign-in, a
	// step-up or a link code's recovery, naming the user's sessions the
	// change ended.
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
	// EventAdminCodeIssued is IssueAdminCode's issue; its entry's Detail is
	// the code's Lost answer.
	EventAdminCodeIssued EventKind = "admin_code_issued"
	// EventAdminCodeRedeemed is RedeemAdminCode's redemption of a sign-in
	// code, or a link code's single sign-on recovery; its entry's Detail is
	// the code's Lost answer.
	EventAdminCodeRedeemed EventKind = "admin_code_redeemed"
	// EventUserApproved is the enable of an account waiting for approval,
	// in place of EventUserEnabled.
	EventUserApproved EventKind = "user_approved"
	// EventRegistrationExpired is the sweep's deletion of an account that
	// waited for approval longer than WaitingRegistrationLifetime.
	EventRegistrationExpired EventKind = "registration_expired"
)

// Audience is who reads an EventKind's log entries.
type Audience string

// The audiences.
const (
	AudienceAccounts Audience = "accounts"
	AudienceOwn      Audience = "own"
)

// EventAudience is who reads k's log entries: AudienceAccounts for a change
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

// eventKinds is every EventKind in declaration order, with the class its
// log entries take and their audience. The zero class marks the kind the
// log never holds: an entry of it fails its change.
var eventKinds = [...]struct {
	kind     EventKind
	class    LogClass
	audience Audience
}{
	{EventSignedIn, LogClassSession, AudienceOwn},
	{EventSessionRevoked, LogClassSession, AudienceOwn},
	{EventUserSessionsRevoked, LogClassChange, AudienceOwn},
	{EventSessionsExpired, "", AudienceOwn},
	{EventPasswordSet, LogClassChange, AudienceOwn},
	{EventPasswordChanged, LogClassChange, AudienceOwn},
	{EventPasswordRemoved, LogClassChange, AudienceOwn},
	{EventPasskeyAdded, LogClassChange, AudienceOwn},
	{EventPasskeyRemoved, LogClassChange, AudienceOwn},
	{EventOIDCLinked, LogClassChange, AudienceOwn},
	{EventOIDCUnlinked, LogClassChange, AudienceOwn},
	{EventSetupTokenIssued, LogClassChange, AudienceAccounts},
	{EventKeyMinted, LogClassChange, AudienceOwn},
	{EventKeyRevoked, LogClassChange, AudienceOwn},
	{EventKeyRotated, LogClassChange, AudienceOwn},
	{EventSteppedUp, LogClassSession, AudienceOwn},
	{EventUserDisabled, LogClassChange, AudienceAccounts},
	{EventUserEnabled, LogClassChange, AudienceAccounts},
	{EventUserDeleted, LogClassChange, AudienceAccounts},
	{EventRoleChanged, LogClassChange, AudienceAccounts},
	{EventUserRenamed, LogClassChange, AudienceAccounts},
	{EventUserCreated, LogClassChange, AudienceAccounts},
	{EventInviteIssued, LogClassChange, AudienceAccounts},
	{EventInviteRevoked, LogClassChange, AudienceAccounts},
	{EventMethodLocked, LogClassChange, AudienceAccounts},
	{EventMethodReenabled, LogClassChange, AudienceAccounts},
	{EventOwnerSet, LogClassChange, AudienceAccounts},
	{EventOwnerRemoved, LogClassChange, AudienceAccounts},
	{EventSSOModeChanged, LogClassChange, AudienceAccounts},
	{EventOIDCNotAdmitted, LogClassSession, AudienceAccounts},
	{EventRoleSynced, LogClassChange, AudienceAccounts},
	{EventTOTPAdded, LogClassChange, AudienceOwn},
	{EventTOTPReplaced, LogClassChange, AudienceOwn},
	{EventTOTPRemoved, LogClassChange, AudienceOwn},
	{EventRecoveryCodeIssued, LogClassChange, AudienceOwn},
	{EventRecoveryCodeUsed, LogClassChange, AudienceOwn},
	{EventRecoveryCodeReplaced, LogClassChange, AudienceOwn},
	{EventSecondFactorFailed, LogClassSession, AudienceAccounts},
	{EventAdminCodeIssued, LogClassChange, AudienceAccounts},
	{EventAdminCodeRedeemed, LogClassSession, AudienceOwn},
	{EventUserApproved, LogClassChange, AudienceAccounts},
	{EventRegistrationExpired, LogClassChange, AudienceAccounts},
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
// between the commit and the delivery loses the event, never its log entry.
type Event struct {
	At     time.Time
	Kind   EventKind
	Method access.Method // sign-in, step-up, lock, re-enable and a refused second step
	// Role is the new role of an EventRoleChanged or EventRoleSynced, the
	// created user's of an EventUserCreated and the invite's of an
	// EventInviteIssued or EventInviteRevoked.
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

// outbox is one operation's committed events in commit order: each
// commit's entries in Seq order, then the EventSessionsExpired it made. The
// operation defers send before it takes its first lock, so Config.OnEvent
// runs once every lock is released, on a panic's unwinding too, and a hook
// may call back into the Service. A helper that commits under an
// operation's lock adds to the operation's outbox, never sends its own.
type outbox []Event

// committed adds entries' events in Seq order.
func (b *outbox) committed(entries []LogEntry) {
	slices.SortFunc(entries, func(a, b LogEntry) int { return cmp.Compare(a.Event.Seq, b.Event.Seq) })
	for i := range entries {
		*b = append(*b, entries[i].Event)
	}
}

// send delivers b's events and empties it.
func (s *Service) send(b *outbox) {
	for i := range *b {
		s.deliver((*b)[i])
	}
	*b = nil
}

// expired adds one EventSessionsExpired per user of refs, the sessions one
// commit or cleanup call expired, in ascending UserID, each with its IDs
// sorted, from the refs alone.
func (b *outbox) expired(refs []access.SessionRef, at time.Time) {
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
	*b = append(*b, events...)
}
