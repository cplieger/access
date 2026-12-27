package scoperule_test

import (
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/internal/scoperule"
)

// TestDefaultNeedsProvenance: a principal no built-in verifier produced
// passes no scope, without a user or posing as an admin that holds it. The
// tests of gate and access/accesswire cover the sessions and keys.
func TestDefaultNeedsProvenance(t *testing.T) {
	t.Parallel()
	for name, p := range map[string]access.Principal{
		"no_user":      {Scopes: []string{"read"}},
		"posing_admin": {User: &access.User{ID: 1, Role: access.RoleAdmin, Enabled: true}, Scopes: []string{"read"}},
	} {
		if scoperule.Default(p, "read") {
			t.Errorf("Default(%s) = true, want false", name)
		}
	}
}
