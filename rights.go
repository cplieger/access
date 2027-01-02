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

// The rights that are ticked on an API key alone, for what the app leaves to
// certain people. A person is given neither: an owner has both, and whoever has
// [RightUsers] has RightBackups. A key has them as it has any other, when it is
// ticked and its person could do it too. A row names one in place of taking
// sessions alone.
const (
	RightSignIn  = "sign_in" // how people sign in and how the app is reached, and where a stored secret goes
	RightBackups = "backups" // bring a backup back, delete one, keep fewer or none
)

// RightOwner is what only an owner has, in a session of their own. It is no
// right anybody is given: no list of an app names it, no form shows it, and no
// API key has it. A row asks for it for a change that only an owner makes, such
// as the app's address.
const RightOwner = "owner"

// May reports whether u has right: an owner has every one, and anybody else those
// in Rights, but never [RightOwner] or [RightSignIn], and [RightBackups] with
// [RightUsers]. A nil user has none, and nobody has the empty right.
func (u *User) May(right string) bool {
	switch {
	case u == nil || right == "":
		return false
	case u.Owner:
		return true
	case right == RightOwner, right == RightSignIn:
		return false
	case right == RightBackups:
		right = RightUsers
	}
	return slices.Contains(u.Rights, right)
}

// May reports whether p may do what right names, by p as Authenticate read it
// for this request: a session as its user does, and an API key when both the
// key and its user have the right. A bypassed request has every right of a list
// (Config.Bypass), and a custom verifier's principal none. Only a session has
// [RightOwner], and only a session or a key [RightSignIn] and [RightBackups], a key
// with its current secret alone: one that was replaced may be in the wrong hands.
func (p Principal) May(right string) bool {
	switch p.source {
	case sourceSession:
		return p.User.May(right)
	case sourceBypass:
		return right != RightOwner && right != RightSignIn && right != RightBackups && p.User.May(right)
	case sourceAPIKey:
		if p.viaPrevious && (right == RightSignIn || right == RightBackups) {
			return false
		}
		return right != RightOwner && slices.Contains(p.Rights, right) && p.User.May(right)
	default:
		return false
	}
}

// sameRights reports whether a and b hold the same rights in any order.
func sameRights(a, b []string) bool { return slices.Equal(rightSet(a), rightSet(b)) }

func rightSet(rights []string) []string { return slices.Compact(slices.Sorted(slices.Values(rights))) }
