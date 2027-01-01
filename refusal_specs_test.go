package access_test

import (
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesshttp"
	"github.com/cplieger/go/core/errcode"
)

// afterCount is every code a counted attempt can answer once its count is
// committed, so a resend counts again: the standard's rule 1.17 counts a
// password, a TOTP code and a recovery code before the compare, successes
// included, and the success write that clears the count can still refuse.
// A refused single sign-on identity is journalled before its answer too.
// It is written from the counted operations' documented refusals, not from
// the code table; errcode's Spec.NoEffect is false for exactly these.
var afterCount = []errcode.Code{
	"auth_invalid_credentials",       // the password compare
	"auth_code_invalid",              // the code compare
	"auth_busy",                      // the hash permit refusing the verify after the count
	"accounts_unavailable",           // the store failing the success write
	"auth_forbidden",                 // no_usable_method after the factor; not_admitted after its journalled entry
	"auth_session_expired",           // session_gone, a step-up or change re-reading its session
	"auth_second_factor_required",    // a password sign-in's or step-up's second-factor rule
	"auth_second_factor_unavailable", // the record no key opens at the code's commit
	"auth_token_invalid",             // the sign-in ticket gone at the code step's commit
	"auth_last_method",               // a removal's guards re-run after its proof
	"auth_sso_only",                  // the SSO mode re-read in a step-up's or change's write
	"internal_error",                 // the server broke after a write, or before
	"not_found",                      // a removal's credential gone after its proof
	"auth_ceremony_invalid",          // a relying party moved mid-ceremony, after the refused proof's log entry
	"auth_unknown_credential",        // a second step's refused passkey, after its log entry
	"auth_assertion_failed",          // the same
}

// TestCodeSpecs holds access.CodeSpecs to errcode's Spec: one spec per code
// access answers, each code in errcode's grammar, the status of the spec's table, a remediation
// that says more than the message, and NoEffect ("the refused request changed nothing, so
// a resend is safe") false only where a resend counts again.
func TestCodeSpecs(t *testing.T) {
	t.Parallel()
	specs := access.CodeSpecs()
	if len(specs) != len(specCodes) {
		t.Errorf("CodeSpecs() has %d codes, want the %d of the spec's table", len(specs), len(specCodes))
	}
	for _, s := range specCodes {
		t.Run(string(s.code), func(t *testing.T) {
			t.Parallel()
			got, ok := specs[s.code]
			if !ok {
				t.Fatalf("CodeSpecs() lacks %s", s.code)
			}
			if !s.code.Valid() {
				t.Errorf("%s is not in errcode's grammar", s.code)
			}
			if got.Status != s.status {
				t.Errorf("CodeSpecs()[%s].Status = %d, want %d", s.code, got.Status, s.status)
			}
			if r := got.Remediation; r == "" || r == s.detail || !strings.HasSuffix(r, ".") {
				t.Errorf("CodeSpecs()[%s].Remediation = %q beside the message %q; want a sentence on what to do next", s.code, r, s.detail)
			}
			if want := !slices.Contains(afterCount, s.code); got.NoEffect != want {
				t.Errorf("CodeSpecs()[%s].NoEffect = %v, want %v", s.code, got.NoEffect, want)
			}
		})
	}
	t.Run("callers_own_copy", func(t *testing.T) {
		t.Parallel()
		held, other := access.CodeSpecs(), access.CodeSpecs()
		clear(other)
		if len(held) != len(specCodes) {
			t.Errorf("a map CodeSpecs() returned holds %d codes after another caller cleared its own, want %d", len(held), len(specCodes))
		}
	})
}

// TestRemediesNameRoutes: a path a remediation names is one of accesshttp's.
func TestRemediesNameRoutes(t *testing.T) {
	t.Parallel()
	paths := map[string]bool{}
	for _, d := range accesshttp.Descriptors(accesshttp.DescriptorConfig{Prefix: "/auth", OIDCPrefix: "/auth/oidc"}) {
		paths[strings.TrimPrefix(d.Path, "/auth")] = true
	}
	named := 0
	for code, s := range access.CodeSpecs() {
		for _, path := range regexp.MustCompile(`(?:^| )(/[a-z/]+)`).FindAllStringSubmatch(s.Remediation, -1) {
			if named++; !paths[path[1]] && path[1] != "/api/auth" { // the example of a prefix
				t.Errorf("%s sends its reader to %s, which accesshttp does not serve", code, path[1])
			}
		}
	}
	if named == 0 {
		t.Error("no remediation names a path")
	}
}
