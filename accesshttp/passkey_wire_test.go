package accesshttp

import (
	"encoding/base64"
	"encoding/json"
	"maps"
	"slices"
	"testing"

	"github.com/cplieger/access/account"
)

// optionMembers decodes a begin's public_key as a JSON object.
func optionMembers(t *testing.T, options []byte) map[string]json.RawMessage {
	t.Helper()
	var m map[string]json.RawMessage
	if err := json.Unmarshal(options, &m); err != nil {
		t.Fatalf("public_key %s is not a JSON object: %v", options, err)
	}
	return m
}

// unpadded decodes a Base64URLString member, which WebAuthn L3 §5.1 defines
// as base64url without padding (RFC 4648 §5): RawURLEncoding refuses '=',
// '+' and '/'.
func unpadded(t *testing.T, member string, raw json.RawMessage) []byte {
	t.Helper()
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		t.Fatalf("%s = %s, want a string", member, raw)
	}
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		t.Fatalf("%s = %q is not unpadded base64url: %v", member, s, err)
	}
	return b
}

// TestPasskeyBeginWire checks public_key against WebAuthn L3 §5.1.8 and
// WebAuthn L3 §5.1.9: a begin answers the bare
// PublicKeyCredentialCreationOptionsJSON or
// PublicKeyCredentialRequestOptionsJSON, and the page, not the server, sets
// the mediation (Credential Management Level 1 §2.3.1).
func TestPasskeyBeginWire(t *testing.T) {
	e := newEnv(t, with(passkeys, registration(account.RegistrationOpen)))
	t.Run("login", func(t *testing.T) {
		var sets [][]string
		for _, query := range []string{"", "mediation=conditional"} {
			_, options := e.begin(t, "authLoginPasskeyBegin", query, "")
			m := optionMembers(t, options)
			if _, ok := m["challenge"]; !ok {
				t.Errorf("query %q: public_key %s has no challenge", query, options)
			}
			for _, wrapper := range []string{"publicKey", "mediation"} {
				if _, ok := m[wrapper]; ok {
					t.Errorf("query %q: public_key %s has a %s member", query, options, wrapper)
				}
			}
			sets = append(sets, slices.Sorted(maps.Keys(m)))
		}
		if !slices.Equal(sets[0], sets[1]) {
			t.Errorf("members %v without a query and %v with mediation=conditional, want the same set", sets[0], sets[1])
		}
	})
	t.Run("registration", func(t *testing.T) {
		_, options := e.begin(t, "authRegisterPasskeyBegin", "", jsonBody(t, RegisterPasskeyBeginRequest{Username: "bob@home"}))
		m := optionMembers(t, options)
		// WebAuthn L3 §13.4.3: a challenge of at least 16 random bytes.
		if challenge := unpadded(t, "challenge", m["challenge"]); len(challenge) < 16 {
			t.Errorf("challenge is %d bytes, want at least 16", len(challenge))
		}
		var user struct {
			ID json.RawMessage `json:"id"`
		}
		if err := json.Unmarshal(m["user"], &user); err != nil {
			t.Fatalf("user = %s: %v", m["user"], err)
		}
		if id := unpadded(t, "user.id", user.ID); len(id) == 0 {
			t.Error("user.id is empty")
		}
	})
}
