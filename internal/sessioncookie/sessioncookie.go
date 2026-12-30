// Package sessioncookie is what package access and package account share about
// the value of a session cookie that changes for its age.
//
// The first cookie is the token of the sign-in. A changed one is the same token
// with an addition behind it, so every cookie a session ever had finds it, and
// only the newest addition is good. A copy that was left behind is therefore
// known as one, however often the cookie changed since.
package sessioncookie

import (
	"strings"
	"time"
)

const (
	// RenewAge is how old a cookie gets before the page may have another.
	RenewAge = time.Hour
	// Overlap is how long the cookie before works once the new one is in use:
	// a request may be under way with it.
	Overlap = time.Minute
	// pause is how long after a change nobody gets one more: the answer may be
	// on its way still. The page gives a question up well before.
	pause = time.Minute
)

// separator is in no token (hex) and no addition (base64url).
const separator = "."

// Split is a cookie's value as the sign-in's token and the addition, "" in the
// first cookie.
func Split(value string) (token, addition string) {
	token, addition, _ = strings.Cut(value, separator)
	return token, addition
}

// Join is the cookie of token with addition behind it.
func Join(token, addition string) string { return token + separator + addition }

// State is what an addition is to its session.
type State uint8

const (
	// Old is one from before the last change, or one no change gave.
	Old State = iota
	// Previous is the one before the newest, while it works.
	Previous
	// Current is the newest.
	Current
)

// Additions is what a session keeps of its additions; H is a hash's type, and
// its zero value the hash of none.
type Additions[H interface{ Equal(o H) bool }] struct {
	Renewed, PreviousUntil time.Time
	Current, Previous      H
}

// StateOf is what the addition hashed to h is at now.
func (a Additions[H]) StateOf(h H, now time.Time) State {
	switch {
	case h.Equal(a.Current):
		return Current
	case !a.Renewed.IsZero() && h.Equal(a.Previous) && (a.PreviousUntil.IsZero() || now.Before(a.PreviousUntil)):
		return Previous
	default:
		return Old
	}
}

// Unused reports whether the newest addition was given and not used yet.
func (a Additions[H]) Unused() bool { return !a.Renewed.IsZero() && a.PreviousUntil.IsZero() }

// Next is what a request with an addition in state gets at now: another one, or
// nothing and how long until it can.
//
// Whoever asks with the one before, while nobody used the newest, gets one that
// was never given: the answer with the newest was lost, or somebody else has
// it, and then its use gives them away.
func (a Additions[H]) Next(state State, created, now time.Time) (due bool, wait time.Duration) {
	at := created.Add(RenewAge)
	if !a.Renewed.IsZero() {
		at = a.Renewed.Add(RenewAge)
	}
	switch {
	case state == Previous && a.Unused():
		at = a.Renewed.Add(pause)
	case at.Before(a.PreviousUntil): // the one before still works
		at = a.PreviousUntil
	}
	if state == Previous && !a.Unused() || now.Before(at) {
		return false, max(at.Sub(now), time.Second)
	}
	return true, 0
}
