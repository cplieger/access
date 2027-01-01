package accesswire

import (
	"github.com/cplieger/access"
	"github.com/cplieger/access/accesswire/internal/policy"
	"github.com/cplieger/go/httpwire"
)

// SignInAccess is the Access of a row that changes how people sign in, how the app is
// reached or where a stored secret goes, such as the app's trusted proxies. It admits an
// owner who has just signed in in full, and an API key an owner ticked
// access.RightSignIn on. Without that right in account.Config.Rights no key has it, and
// the row is an owner's alone.
func SignInAccess() httpwire.Access { return theirs(access.RightSignIn) }

// BackupsAccess is the Access of a row that can end a backup or bring one back. It admits
// whoever manages users, or is an owner, after a full sign-in just now, and an API key
// with access.RightBackups.
func BackupsAccess() httpwire.Access { return theirs(access.RightBackups) }

func theirs(right string) httpwire.Access {
	return httpwire.Access{Class: httpwire.Scoped, Schemes: []string{policy.SchemeSession, policy.SchemeKey}, Scope: right, RecentAuth: httpwire.RecentFullSignIn}
}
