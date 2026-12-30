package ratelimit

// Binding is what an admitted Reservation fixed for the rest of its sign-in:
// whether it runs on a browser the account knows, and on which. The zero
// Binding is no earlier step: a first step or a step-up. A bound one is a new
// browser's, or the known one's its step named.
type Binding struct {
	state   bindState
	userID  int64
	browser string
}

type bindState uint8

const (
	unbound bindState = iota
	boundNew
	boundKnown
)

// Known reports whether b is of a known browser.
func (b Binding) Known() bool { return b.state == boundKnown }

// Browser is the known browser's ID, empty for a new one's.
func (b Binding) Browser() string { return b.browser }

// admits reports whether b lets an attempt on acct count as the known browser
// id's: any for the zero Binding, none for a new browser's, and only b's user
// and browser for a known one's.
func (b Binding) admits(acct Account, id string) bool {
	switch b.state {
	case unbound:
		return true
	case boundKnown:
		return acct.id == b.userID && id == b.browser
	}
	return false
}
