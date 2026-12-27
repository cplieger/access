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

// May reports whether u has right: an owner has every one, anybody else those
// in Rights. A nil user has none, and nobody has the empty right.
func (u *User) May(right string) bool {
	return u != nil && right != "" && (u.Owner || slices.Contains(u.Rights, right))
}

// May reports whether p may do what right names, by p as Authenticate read it
// for this request: a session as its user does, and an API key when both the
// key and its user have the right. A bypassed request has every right
// (Config.Bypass), and a custom verifier's principal none.
func (p Principal) May(right string) bool {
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
