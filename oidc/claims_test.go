package oidc

import (
	"slices"
	"testing"

	"github.com/cplieger/access/internal/wiring"
)

// TestClaims_OIDCCore5_1_name checks that name, an optional profile claim
// (OpenID Connect Core 1.0 §5.1) that no validation step reads
// (OpenID Connect Core 1.0 §3.1.3.7), is never type-checked: a token whose
// name is an object or a boolean verifies.
func TestClaims_OIDCCore5_1_name(t *testing.T) {
	t.Parallel()
	for name, value := range map[string]any{"an_object": map[string]string{"given": "Ana"}, "a_boolean": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			mustAccept(t, idToken(t, map[string]any{"name": value}), rulesFor(wiring.OIDCSignIn))
		})
	}
}

// TestClaims_OIDCCore5_1_strings checks Strings, which holds every claim
// whose value is a JSON string, as one element, or an array of strings, as
// given, the two shapes providers send a groups claim in (OpenID Connect
// Core 1.0 §5.1, §5.1.2 additional claims; RFC 8259 §7 and §5), and omits
// every other shape.
func TestClaims_OIDCCore5_1_strings(t *testing.T) {
	t.Parallel()
	c := mustAccept(t, idToken(t, map[string]any{
		"groups": "a", "roles": []string{"a", "b"}, "empty": []string{},
		"number": 3, "object": map[string]string{"a": "b"}, "boolean": true, "null": raw(`null`),
		"mixed": raw(`["a",1]`), "null_element": raw(`["a",null]`), "nested": raw(`[["a"]]`),
	}), rulesFor(wiring.OIDCSignIn))
	for name, want := range map[string][]string{
		"groups": {"a"}, "roles": {"a", "b"}, "empty": {},
		"iss": {testIssuer}, "sub": {testSubject}, "aud": {testClient}, "nonce": {testNonce},
	} {
		if got, ok := c.Strings[name]; !ok || !slices.Equal(got, want) {
			t.Errorf("Strings[%s] = %q, %t; want %q, true", name, got, ok, want)
		}
	}
	for _, name := range []string{"number", "object", "boolean", "null", "mixed", "null_element", "nested", "iat", "exp"} {
		if got, ok := c.Strings[name]; ok {
			t.Errorf("Strings[%s] = %q, want absent", name, got)
		}
	}
}
