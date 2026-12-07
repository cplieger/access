package access

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
)

func TestCookieConfig_Validate_RejectsControlChars(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		cfg  CookieConfig
	}{
		{"null in name", CookieConfig{Name: "bad\x00name"}},
		{"newline in name", CookieConfig{Name: "bad\nname"}},
		{"cr in name", CookieConfig{Name: "bad\rname"}},
		{"semicolon in name", CookieConfig{Name: "bad;name"}},
		{"space in name", CookieConfig{Name: "bad name"}},
		{"slash in name", CookieConfig{Name: "a/b"}},
		{"parenthesis in name", CookieConfig{Name: "a(b)"}},
		{"at sign in name", CookieConfig{Name: "a@b"}},
		{"non-ASCII name", CookieConfig{Name: "日本"}},
		{"__Secure-", CookieConfig{Name: "__Secure-sess"}},
		{"__host-", CookieConfig{Name: "__host-sess"}},
		{"__HOST-", CookieConfig{Name: "__HOST-x"}},
		{"__Http-", CookieConfig{Name: "__Http-sess"}},
		{"__hTTp-", CookieConfig{Name: "__hTTp-sess"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if err := tc.cfg.Validate(); err == nil {
				t.Fatal("expected Validate() to reject config with invalid characters")
			}
		})
	}
	for _, name := range []string{"__Secure-sess", "__Http-sess"} {
		t.Run("prefix_message_"+name, func(t *testing.T) {
			t.Parallel()
			err := (&CookieConfig{Name: name}).Validate()
			const want = "access: CookieConfig.Name must not carry a __Secure-, __Host- or __Http- prefix"
			if err == nil || err.Error() != want {
				t.Errorf("Validate(Name %q) = %v, want %q", name, err, want)
			}
		})
	}
}

func TestCookieConfig_Validate_AcceptsValid(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		cfg  CookieConfig
	}{
		{"default", DefaultCookieConfig()},
		{"custom name", CookieConfig{Name: "my_session"}},
		{"zero value", CookieConfig{}},
		{"strict", CookieConfig{SameSite: http.SameSiteStrictMode}},
		{"name of 64 bytes", CookieConfig{Name: strings.Repeat("a", 64)}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if err := tc.cfg.Validate(); err != nil {
				t.Fatalf("Validate() = %v, want nil", err)
			}
		})
	}
}

func TestValidateSameSiteNone(t *testing.T) {
	t.Parallel()
	for _, sameSite := range []http.SameSite{http.SameSiteNoneMode, http.SameSiteDefaultMode, http.SameSite(99)} {
		t.Run(fmt.Sprintf("samesite_%d", sameSite), func(t *testing.T) {
			t.Parallel()
			cfg := CookieConfig{Name: "sess", SameSite: sameSite}
			if err := cfg.Validate(); err == nil {
				t.Errorf("Validate(SameSite %d) = nil, want refused", sameSite)
			}
		})
	}
}
