package account_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
)

// TestUsernameIsAnAddress checks the shape a new account's name has: the
// addr-spec of RFC 5322 §3.4.1 without its quoted and bracketed forms, with a
// host whose labels keep to RFC 1123 §2.1. The host needs no dot.
func TestUsernameIsAnAddress(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct{ in, stored, reason string }{
		"plain":            {in: "alice@example.com", stored: "alice@example.com"},
		"no_dot":           {in: "me@home", stored: "me@home"},
		"capitals":         {in: "Alice@Example.COM", stored: "alice@example.com"},
		"plus":             {in: "alice+films@example.com", stored: "alice+films@example.com"},
		"apostrophe":       {in: "o'neil@example.com", stored: "o'neil@example.com"},
		"not_ascii":        {in: "éva@example.com", reason: account.ReasonNotAnAddress},
		"cyrillic_o":       {in: "b\u043ess@example.com", reason: account.ReasonNotAnAddress},
		"ascii_form_host":  {in: "a@xn--bcher-kva.example", stored: "a@xn--bcher-kva.example"},
		"no_at":            {in: "alice", reason: account.ReasonNotAnAddress},
		"nothing_before":   {in: "@example.com", reason: account.ReasonNotAnAddress},
		"nothing_behind":   {in: "alice@", reason: account.ReasonNotAnAddress},
		"dots":             {in: "a.b.c@example.com", stored: "a.b.c@example.com"},
		"dot_first":        {in: ".alice@example.com", reason: account.ReasonNotAnAddress},
		"dot_last":         {in: "alice.@example.com", reason: account.ReasonNotAnAddress},
		"two_dots":         {in: "alice..smith@example.com", reason: account.ReasonNotAnAddress},
		"label_of_63":      {in: "a@" + strings.Repeat("b", 63), stored: "a@" + strings.Repeat("b", 63)},
		"label_of_64":      {in: "a@" + strings.Repeat("b", 64), reason: account.ReasonNotAnAddress},
		"two_ats":          {in: "alice@home@example.com", reason: account.ReasonNotAnAddress},
		"list_of_two":      {in: "alice,bob@example.com", reason: account.ReasonNotAnAddress},
		"angle_brackets":   {in: "<alice@example.com>", reason: account.ReasonNotAnAddress},
		"quoted":           {in: `"alice"@example.com`, reason: account.ReasonNotAnAddress},
		"address_literal":  {in: "alice@[192.0.2.1]", reason: account.ReasonNotAnAddress},
		"host_dot_at_end":  {in: "alice@example.com.", reason: account.ReasonNotAnAddress},
		"host_two_dots":    {in: "alice@example..com", reason: account.ReasonNotAnAddress},
		"host_hyphen_edge": {in: "alice@-example.com", reason: account.ReasonNotAnAddress},
		"host_not_ascii":   {in: "alice@bücher.example", reason: account.ReasonNotAnAddress},
		"line_break":       {in: "alice@example.com\r\nBcc:bob@example.com", reason: account.ReasonDisallowedCharacter},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t, options{})
			mustOwner(t, f.mem, "root@home")
			u, err := f.svc.CreateUser(t.Context(), account.OutOfBand("test"), account.NewUser{Username: tc.in, Rights: plainRights})
			if tc.reason != "" {
				if ue, ok := errors.AsType[*account.UsernameError](err); !ok || ue.Reason != tc.reason {
					t.Fatalf("CreateUser(%q) = %v, want the %s refusal", tc.in, err, tc.reason)
				}
				return
			}
			if err != nil || u.Username != tc.stored {
				t.Fatalf("CreateUser(%q) = %+v, %v; want it stored as %q", tc.in, u, err, tc.stored)
			}
		})
	}
}

// TestPasswordAgainstTheAddressBeforeTheAt checks that a password built from
// what stands before the "@" counts as built from the name (NIST SP 800-63B-4
// §3.1.1.2, context-specific words).
func TestPasswordAgainstTheAddressBeforeTheAt(t *testing.T) {
	t.Parallel()
	for pw, refused := range map[string]bool{
		"alicealicealice": true,
		goodPassword:      false,
	} {
		err := access.ValidatePasswordContext(pw, access.PasswordContext{Username: "alice@example.com"})
		pe, ok := errors.AsType[*access.PasswordError](err)
		if got := ok && pe.Reason == access.PasswordContainsUsername; got != refused {
			t.Errorf("ValidatePasswordContext(%q) = %v, want refused %t", pw, err, refused)
		}
	}
}
