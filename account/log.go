package account

import (
	"net/netip"
	"time"
)

// LogClass separates the entries retention counts apart, so session churn
// never evicts an account change.
type LogClass string

// The log classes.
const (
	LogClassChange  LogClass = "change"  // account, credential, key, policy and app changes
	LogClassSession LogClass = "session" // sign-ins, step-ups, session revocations, spent temporary passwords
	LogClassRefusal LogClass = "refusal" // refused attempts and rate limits, refused second steps and admissions
)

// The library's LogEntry.Detail values: one on a session_revoked entry, one
// on a user_sessions_revoked entry, one on a refused entry.
const (
	// LogDetailSignedInAgain is the session a fresh sign-in replaced: the
	// one its request presented (Client.Presented).
	LogDetailSignedInAgain = "signed_in_again"
	// LogDetailSecondFactorRule is the sessions the write applying
	// the second-factor rule turned on ended because their sign-in
	// proved no second factor.
	LogDetailSecondFactorRule = "second_factor_rule"
	// LogDetailRefusalsLimited is the refused entry of the first refusal
	// past its address's recording window (ratelimit.Config.Refusal);
	// that window's later refusals are not recorded.
	LogDetailRefusalsLimited = "refusals_limited"
)

// LogClasses returns every class, in this order.
func LogClasses() []LogClass { return []LogClass{LogClassChange, LogClassSession, LogClassRefusal} }

// LogEntry is one entry of a committed change. The store assigns
// Event.Seq, and Event.Change on a change's first entry; account fills every
// other field inside the Update that made the change.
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
	// Tag is the tag TrackChange gave the change, on its first entry only;
	// empty elsewhere and for an untagged change.
	Tag   string
	Event Event // Kind, the subject, the actor's IDs, the kind's fields, Seq and Change
}
