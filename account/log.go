package account

import (
	"net/netip"
	"time"

	"github.com/cplieger/access"
)

// LogClass separates the entries retention counts apart, so session churn
// never evicts an account change.
type LogClass string

// The log classes.
const (
	LogClassChange  LogClass = "change"  // account, credential, key, policy and app changes
	LogClassSession LogClass = "session" // sign-ins, step-ups, session revocations, refused second steps and admissions, spent temporary passwords
)

// The library's LogEntry.Detail values: two on a session_revoked entry, one
// on an owner_set entry.
const (
	// LogDetailTransportChanged is a session revoked for being presented on
	// the other transport (see [access.Session.Secure]).
	LogDetailTransportChanged = access.ReasonTransportChanged
	// LogDetailSignedInAgain is the session a fresh sign-in replaced: the
	// one its request presented (Client.Presented).
	LogDetailSignedInAgain = "signed_in_again"
	// LogDetailOwnerNeedsLocalMethod is an owner New marked that holds no
	// password or passkey it signs in with.
	LogDetailOwnerNeedsLocalMethod = ReasonOwnerNeedsLocalMethod
)

// LogClasses returns every class, in this order.
func LogClasses() []LogClass { return []LogClass{LogClassChange, LogClassSession} }

// LogEntry is one committed change. The store assigns Event.Seq; account
// fills every other field inside the Update that made the change.
type LogEntry struct {
	// At is when the Update appended the entry, from Config.Now at
	// millisecond precision (rule 11); Seq order is append order.
	At    time.Time
	IP    netip.Addr // the acting request's client address; zero for none
	Class LogClass
	// The actor's display data, from the run's snapshot cache, resolved
	// when the operation's callback returns; empty when it does not apply.
	ActorLabel     string // the acting session's Label, or the acting key's Label
	ActorUserAgent string // the acting session's UserAgent
	ActorKeySuffix string // the acting key's Suffix
	// Detail is an app entry's own detail, or one of the library's LogDetail
	// values; empty on every other library entry.
	Detail string
	// Operation is the stable, non-secret ID of the owed cancellation of a
	// temporary password that a temporary_password_used or
	// temporary_password_reconciled entry records; empty on every other
	// entry. It is stored, never shown on the wire.
	Operation string
	Event     Event // Kind, the subject, the actor's IDs, the kind's fields, and Seq
}
