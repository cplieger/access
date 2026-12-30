package access

import "slices"

// The rights that mean the same in every app. An app names the rest itself,
// each after what a person does in it, and offers of these only what it has a
// use for (account.Config.Rights).
const (
	RightView        = "view"        // see what the app shows, never a stored password or key
	RightSettings    = "settings"    // how the app behaves
	RightConnections = "connections" // addresses and keys of other services
	RightCommands    = "commands"    // have programs run on the machine
	RightUsers       = "users"       // invite, change and remove people who do not have this right
	RightAPIKeys     = "api_keys"    // make API keys with at most one's own rights
)

// RightOwner is what only an owner has, in a session of their own. It is no
// right anybody is given: no list of an app names it, no form shows it, and no
// API key has it. A row asks for it for a change that only an owner makes, such
// as the app's address.
const RightOwner = "owner"

// May reports whether u has right: an owner has every one, anybody else those
// in Rights but never [RightOwner]. A nil user has none, and nobody has the
// empty right.
func (u *User) May(right string) bool {
	switch {
	case u == nil || right == "":
		return false
	case u.Owner:
		return true
	}
	return right != RightOwner && slices.Contains(u.Rights, right)
}

// May reports whether p may do what right names, by p as Authenticate read it
// for this request: a session as its user does, and an API key when both the
// key and its user have the right. A bypassed request has every right
// (Config.Bypass), and a custom verifier's principal none. Only a session has
// [RightOwner].
func (p Principal) May(right string) bool {
	if right == RightOwner && p.source != sourceSession {
		return false
	}
	switch p.source {
	case sourceSession, sourceBypass:
		return p.User.May(right)
	case sourceAPIKey:
		return slices.Contains(p.Rights, right) && p.User.May(right)
	default:
		return false
	}
}

// sameRights reports whether a and b hold the same rights in any order.
func sameRights(a, b []string) bool { return slices.Equal(rightSet(a), rightSet(b)) }

func rightSet(rights []string) []string { return slices.Compact(slices.Sorted(slices.Values(rights))) }
