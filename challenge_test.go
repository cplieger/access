package access_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/go/core/errcode"
)

func newChallenger(t *testing.T, realm string) *access.Authenticator {
	t.Helper()
	a, err := access.New(accesstest.Direct(accesstest.NewMemStore()), access.Config{Realm: realm})
	if err != nil {
		t.Fatalf("New(Realm %q): %v", realm, err)
	}
	return a
}

func challengeOf(a *access.Authenticator, code errcode.Code, right string) []string {
	return reasonChallengeOf(a, code, "", right)
}

func reasonChallengeOf(a *access.Authenticator, code errcode.Code, reason, right string) []string {
	h := http.Header{}
	a.Challenge(h, access.Error{Code: code, Reason: reason, Right: right, Status: access.StatusOf(code)})
	return h.Values("WWW-Authenticate")
}

// TestChallenge holds Challenge to RFC 6750: §3.1's error codes go only on a
// refused Bearer token (invalid_token) and a token lacking the right
// (insufficient_scope), and every other 401 carries the bare RFC 6750 §3
// challenge, since RFC 9110 §15.5.2 requires one on every 401.
func TestChallenge(t *testing.T) {
	t.Parallel()
	a := newChallenger(t, "")
	const bare = `Bearer realm="access"`
	rows := []struct {
		name  string
		code  errcode.Code
		right string
		want  string
	}{
		{"rfc6750_3_1_invalid_token", "auth_key_invalid", "", `Bearer realm="access", error="invalid_token"`},
		{"rfc6750_3_1_insufficient_scope", "auth_right_required", "admin", `Bearer realm="access", error="insufficient_scope", scope="admin"`},
		{"rfc6750_3_1_insufficient_scope_unnamed", "auth_right_required", "", `Bearer realm="access", error="insufficient_scope"`},
		{"rfc6750_3_no_credential", "auth_required", "", bare},
		{"rfc6750_3_no_bearer_token", "auth_key_required", "", bare},
		{"rfc6750_3_session_cookie_expired", "auth_session_expired", "", bare},
		{"rfc6750_3_other_credential_refused", "auth_invalid_credentials", "", bare},
		{"rfc6750_3_setup_token", "auth_setup_token_required", "", bare},
		{"rfc6750_3_link_token", "auth_token_invalid", "", bare},
		{"rfc6750_3_ceremony", "auth_ceremony_invalid", "", bare},
		{"rfc6750_3_unknown_passkey", "auth_unknown_credential", "", bare},
		{"rfc6750_3_assertion", "auth_assertion_failed", "", bare},
		{"rfc6750_3_sso", "auth_oidc_failed", "", bare},
		{"rfc6750_3_second_factor_code", "auth_code_invalid", "", bare},
		{"rfc6750_3_1_invalid_request", "auth_mixed_credentials", "", `Bearer realm="access", error="invalid_request"`},
	}
	challenged := map[errcode.Code]bool{}
	for _, tc := range rows {
		challenged[tc.code] = true
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := challengeOf(a, tc.code, tc.right)
			if len(got) != 1 || got[0] != tc.want {
				t.Errorf("Challenge(%s, %q) = %q, want [%q]", tc.code, tc.right, got, tc.want)
			}
		})
	}
	t.Run("every_401_has_a_row", func(t *testing.T) {
		t.Parallel()
		for _, sc := range specCodes {
			if sc.status == http.StatusUnauthorized && !challenged[sc.code] {
				t.Errorf("401 %s has no challenge row", sc.code)
			}
		}
	})
	t.Run("no_challenge_otherwise", func(t *testing.T) {
		t.Parallel()
		for _, sc := range specCodes {
			if challenged[sc.code] {
				continue
			}
			if got := challengeOf(a, sc.code, ""); len(got) != 0 {
				t.Errorf("Challenge(%s) = %q, want none", sc.code, got)
			}
		}
		if got := challengeOf(a, "auth_x_unknown", ""); len(got) != 0 {
			t.Errorf("Challenge(an unlisted code) = %q, want none", got)
		}
	})
	// RFC 9110 §15.5.2: a 401 response MUST send a WWW-Authenticate field,
	// so an app's own code answered 401 gets the bare challenge, and the
	// same code answered 403 gets none.
	t.Run("rfc9110_15_5_2_app_code", func(t *testing.T) {
		t.Parallel()
		for status, want := range map[int][]string{http.StatusUnauthorized: {bare}, http.StatusForbidden: nil} {
			h := http.Header{}
			a.Challenge(h, access.Error{Code: "app_signin_paused", Status: status})
			if got := h.Values("WWW-Authenticate"); strings.Join(got, "|") != strings.Join(want, "|") {
				t.Errorf("Challenge(app_signin_paused, %d) = %q, want %q", status, got, want)
			}
		}
	})
	// RFC 6750 §3.1: a request that "uses more than one method for including
	// an access token" is invalid_request, answered 400; any other 400 is
	// no Bearer token's refusal and gets none.
	t.Run("rfc6750_3_1_invalid_request", func(t *testing.T) {
		t.Parallel()
		if got := reasonChallengeOf(a, "auth_mixed_credentials", "", ""); len(got) != 1 || got[0] != `Bearer realm="access", error="invalid_request"` {
			t.Errorf("Challenge(auth_mixed_credentials) = %q, want [%q]", got, `Bearer realm="access", error="invalid_request"`)
		}
		if got := reasonChallengeOf(a, access.CodeBadBody, "malformed_json", ""); len(got) != 0 {
			t.Errorf("Challenge(bad_body, malformed_json) = %q, want none", got)
		}
	})
	t.Run("sets_never_adds", func(t *testing.T) {
		t.Parallel()
		h := http.Header{"Www-Authenticate": {"Basic", "Bearer"}}
		a.Challenge(h, access.Error{Code: "auth_required", Status: http.StatusUnauthorized})
		if got := h.Values("WWW-Authenticate"); len(got) != 1 || got[0] != bare {
			t.Errorf("WWW-Authenticate = %q, want only [%q]", got, bare)
		}
	})
	t.Run("leaves_an_unchallenged_header", func(t *testing.T) {
		t.Parallel()
		h := http.Header{"Www-Authenticate": {"Basic"}}
		a.Challenge(h, access.Error{Code: "auth_forbidden"})
		if got := h.Values("WWW-Authenticate"); len(got) != 1 || got[0] != "Basic" {
			t.Errorf("WWW-Authenticate = %q, want [Basic] untouched", got)
		}
	})
	// RFC 6750 §3: scope = scope-token *( SP scope-token ), and a scope-token
	// is %x21 / %x23-5B / %x5D-7E, so one value never needs escaping.
	for _, right := range []string{"a b", `a"b`, `a\b`, "a\x7f", "café"} {
		t.Run("panics_on_right_"+strings.NewReplacer(" ", "SP", `"`, "DQUOTE", `\`, "BSLASH", "\x7f", "DEL").Replace(right), func(t *testing.T) {
			t.Parallel()
			defer func() {
				if recover() == nil {
					t.Errorf("Challenge(auth_right_required, %q) did not panic", right)
				}
			}()
			a.Challenge(http.Header{}, access.Error{Code: "auth_right_required", Right: right})
		})
	}
}

// TestRealmValidation: the realm is a quoted-string (RFC 9110 §5.6.4) that
// Challenge writes unescaped, so New refuses what would need escaping or
// is not text.
func TestRealmValidation(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, realm string }{
		{"dquote", `my"app`},
		{"backslash", `my\app`},
		{"nul", "my\x00app"},
		{"tab", "my\tapp"},
		{"newline", "my\napp"},
		{"del", "my\x7fapp"},
	} {
		t.Run("refuses_"+tc.name, func(t *testing.T) {
			t.Parallel()
			a, err := access.New(accesstest.Direct(accesstest.NewMemStore()), access.Config{Realm: tc.realm})
			if a != nil || err == nil || !strings.Contains(err.Error(), "realm") {
				t.Errorf("New(Realm %q) = (%p, %v), want a refusal naming the realm", tc.realm, a, err)
			}
		})
	}
	for _, tc := range []struct{ name, realm, want string }{
		{"empty_is_access", "", `Bearer realm="access"`},
		{"marotte", "marotte", `Bearer realm="marotte"`},
		{"spaces_and_punctuation", "My App: API", `Bearer realm="My App: API"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := challengeOf(newChallenger(t, tc.realm), "auth_required", "")
			if len(got) != 1 || got[0] != tc.want {
				t.Errorf("challenge = %q, want [%q]", got, tc.want)
			}
		})
	}
}
