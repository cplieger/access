// Package scoperule is the scope decision of a guard whose app gave none,
// shared by gate and access/fleet.
package scoperule

import "github.com/cplieger/access"

// Default admits an admin's session, and an admin's API key holding scope.
// A user without the admin role passes no scope, and neither does a bypass
// or custom verifier's principal, whatever its role.
func Default(p access.Principal, scope string) bool { //nolint:gocritic // hugeParam: Config.Allow's signature
	if p.User == nil || p.User.Role != access.RoleAdmin {
		return false
	}
	return p.IsSession() || (p.IsAPIKey() && p.HasScope(scope))
}
