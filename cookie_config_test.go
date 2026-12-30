package access

import (
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/cplieger/access/internal/capture"
)

// defaultSecureCookieName is the cookie name the default config emits:
// the __Host- prefix on the default base name.
const defaultSecureCookieName = "__Host-" + defaultCookieName

func TestCookieConfig_Defaults(t *testing.T) {
	t.Parallel()
	cfg := DefaultCookieConfig()
	if cfg.Name != "auth_session" {
		t.Errorf("default Name = %q, want %q", cfg.Name, "auth_session")
	}
	if cfg.SameSite != http.SameSiteLaxMode {
		t.Errorf("default SameSite = %d, want Lax", cfg.SameSite)
	}
}

// setCookie runs SetCookie and returns its one cookie and its Set-Cookie
// line.
func setCookie(t *testing.T, cfg CookieConfig, maxAge int) (*http.Cookie, string) {
	t.Helper()
	w := httptest.NewRecorder()
	cfg.SetCookie(w, "tok", maxAge)
	lines := w.Header().Values("Set-Cookie")
	if len(lines) != 1 {
		t.Fatalf("SetCookie wrote %d Set-Cookie lines, want 1: %q", len(lines), lines)
	}
	c, err := http.ParseSetCookie(lines[0])
	if err != nil {
		t.Fatalf("Set-Cookie %q: %v", lines[0], err)
	}
	return c, lines[0]
}

// TestCookieName pins one name and the Secure flag: every cookie is
// __Host-<base> with Secure, HttpOnly, Path=/ and no Domain (RFC 6265bis
// sec. 4.1.3.2), so a cookie set over plain HTTP can never shadow it.
func TestCookieName(t *testing.T) {
	t.Parallel()
	cfg := CookieConfig{Name: "sess"}
	if got := cfg.CookieName(); got != "__Host-sess" {
		t.Errorf("CookieName() = %q, want __Host-sess", got)
	}
	c, line := setCookie(t, cfg, 60)
	if c.Name != "__Host-sess" || !c.Secure {
		t.Errorf("SetCookie = %q, want name __Host-sess with Secure", line)
	}
	if c.Path != "/" || c.Domain != "" || !c.HttpOnly {
		t.Errorf("SetCookie = %q, want HttpOnly, Path=/ and no Domain", line)
	}
	t.Run("unset_base_name", func(t *testing.T) {
		t.Parallel()
		cfg := CookieConfig{}
		if got := cfg.CookieName(); got != defaultSecureCookieName {
			t.Errorf("zero config CookieName() = %q, want %q", got, defaultSecureCookieName)
		}
	})
}

// TestSetCookieMaxAge pins that every companion cookie keeps the lifetime
// it is set for, and a clear sends Max-Age=0 (RFC 6265bis sec. 5.6.2).
func TestSetCookieMaxAge(t *testing.T) {
	t.Parallel()
	session := CookieConfig{Name: "sess", SameSite: http.SameSiteStrictMode}
	configs := map[string]CookieConfig{
		"session":      session,
		"device":       session.Derive("device", http.SameSiteLaxMode),
		"oidc_pending": session.Derive("oidc_pending", http.SameSiteLaxMode),
		"oidc":         session.Derive("oidc", http.SameSiteLaxMode),
	}
	for name, cfg := range configs {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if c, line := setCookie(t, cfg, 3600); c.MaxAge != 3600 || !strings.Contains(line, "Max-Age=3600") {
				t.Errorf("Set-Cookie = %q, want Max-Age=3600", line)
			}
			w := httptest.NewRecorder()
			cfg.ClearCookie(w)
			if line := w.Header().Get("Set-Cookie"); !strings.Contains(line, "Max-Age=0") {
				t.Errorf("ClearCookie Set-Cookie = %q, want Max-Age=0", line)
			}
		})
	}
}

func TestCookieConfig_SetAndRead(t *testing.T) {
	t.Parallel()
	cfg := CookieConfig{Name: "test_sess"}
	c, _ := setCookie(t, cfg, 3600)
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.AddCookie(c)
	if got := cfg.ReadCookie(r); got != "tok" {
		t.Errorf("ReadCookie = %q, want the cookie SetCookie set", got)
	}
}

func TestCookieConfig_SameSite(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		set  http.SameSite
		want http.SameSite
	}{{0, http.SameSiteLaxMode}, {http.SameSiteLaxMode, http.SameSiteLaxMode}, {http.SameSiteStrictMode, http.SameSiteStrictMode}} {
		cfg := CookieConfig{Name: "s", SameSite: tc.set}
		if c, line := setCookie(t, cfg, 100); c.SameSite != tc.want {
			t.Errorf("SameSite %d: Set-Cookie = %q, want SameSite %d", tc.set, line, tc.want)
		}
	}
}

func TestCookieConfig_CacheControl(t *testing.T) {
	t.Parallel()
	cfg := DefaultCookieConfig()
	w := httptest.NewRecorder()
	cfg.SetCookie(w, "tok", 3600)
	if got := w.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("expected Cache-Control: no-store, got %q", got)
	}
}

// TestCookieConfig_ReadCookie_ignoresUnprefixedCookie pins the
// session-fixation defense: a bare (unprefixed) cookie an attacker can set
// over plain HTTP is never read as the session token.
func TestCookieConfig_ReadCookie_ignoresUnprefixedCookie(t *testing.T) {
	t.Parallel()
	cfg := CookieConfig{Name: "sess"}
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.AddCookie(&http.Cookie{Name: "sess", Value: "attacker-token"})
	if got := cfg.ReadCookie(r); got != "" {
		t.Errorf("ReadCookie read an unprefixed cookie %q, want \"\" (session fixation)", got)
	}
}

// TestCookieNames: Names answers the session cookie's name first, then the
// name of each companion access derives, each as the browser stores it,
// __Host-<base>_<suffix> (RFC 6265bis sec. 4.1.3.2).
func TestCookieNames(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		cfg  CookieConfig
		base string
	}{
		"named":   {cfg: CookieConfig{Name: "app_session", SameSite: http.SameSiteStrictMode}, base: "__Host-app_session"},
		"default": {base: "__Host-auth_session"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got := tc.cfg.Names()
			if len(got) == 0 || got[0] != tc.base {
				t.Fatalf("Names() = %q, want %q first", got, tc.base)
			}
			want := []string{tc.base, tc.base + "_device", tc.base + "_oidc", tc.base + "_oidc_pending", tc.base + "_oidc_plain", tc.base + "_setup"}
			if !slices.Equal(slices.Sorted(slices.Values(got)), slices.Sorted(slices.Values(want))) {
				t.Errorf("Names() = %q, want the set %q", got, want)
			}
		})
	}
}

func TestDeriveSuffix(t *testing.T) {
	t.Parallel()
	base := CookieConfig{
		Name:     "sess",
		SameSite: http.SameSiteStrictMode,
	}
	for _, suffix := range []string{"oidc", "oidc_pending", "oidc_plain", "device"} {
		t.Run("valid_"+suffix, func(t *testing.T) {
			t.Parallel()
			d := base.Derive(suffix, http.SameSiteLaxMode)
			if want := "sess_" + suffix; d.Name != want {
				t.Errorf("Derive(%q).Name = %q, want %q", suffix, d.Name, want)
			}
			if d.CookieName() == base.CookieName() {
				t.Errorf("Derive(%q) name %q equals the base name", suffix, d.CookieName())
			}
			if d.SameSite != http.SameSiteLaxMode {
				t.Errorf("Derive(%q).SameSite = %v, want Lax", suffix, d.SameSite)
			}
		})
	}
	t.Run("unset_samesite", func(t *testing.T) {
		t.Parallel()
		d := base.Derive("device", 0)
		if _, line := setCookie(t, d, 60); !strings.Contains(line, "; SameSite=Lax") {
			t.Errorf("Derive(device, unset) Set-Cookie %q lacks SameSite=Lax", line)
		}
	})
	t.Run("unset_base_name", func(t *testing.T) {
		t.Parallel()
		d := CookieConfig{}.Derive("device", http.SameSiteLaxMode)
		if got := d.CookieName(); got != "__Host-auth_session_device" {
			t.Errorf("zero config Derive(device) name = %q, want %q", got, "__Host-auth_session_device")
		}
	})
	// A well-formed suffix access does not set is refused too, so Names
	// lists every cookie Derive can name.
	for _, suffix := range []string{"", "_", "session", "csrf", strings.Repeat("z", 16), strings.Repeat("z", 17), "OIDC", "oidc-x", "oidc.x", "a b", "dévice", "oidc\x00", "oidc1"} {
		t.Run(fmt.Sprintf("invalid_%q", suffix), func(t *testing.T) {
			t.Parallel()
			defer func() {
				if recover() == nil {
					t.Errorf("Derive(%q) did not panic, want the suffix refused", suffix)
				}
			}()
			base.Derive(suffix, http.SameSiteLaxMode)
		})
	}
	for _, sameSite := range []http.SameSite{http.SameSiteNoneMode, http.SameSiteDefaultMode, http.SameSite(99)} {
		t.Run(fmt.Sprintf("invalid_samesite_%d", sameSite), func(t *testing.T) {
			t.Parallel()
			defer func() {
				if recover() == nil {
					t.Errorf("Derive(device, SameSite %d) did not panic, want it refused", sameSite)
				}
			}()
			base.Derive("device", sameSite)
		})
	}
}

func TestCookieConfig_ReadCookie_exactlyOne(t *testing.T) {
	t.Parallel()
	cfg := CookieConfig{Name: "s"}
	cases := []struct {
		name   string
		header []string
		want   string
	}{
		{"none", nil, ""},
		{"one", []string{"__Host-s=tok"}, "tok"},
		{"one_beside_others", []string{"a=1; __Host-s=tok; b=2"}, "tok"},
		{"two_in_one_line", []string{"__Host-s=tok; __Host-s=planted"}, ""},
		{"two_across_lines", []string{"__Host-s=tok", "__Host-s=planted"}, ""},
		{"two_equal_values", []string{"__Host-s=tok; __Host-s=tok"}, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := httptest.NewRequest(http.MethodGet, "/", nil)
			for _, h := range tc.header {
				r.Header.Add("Cookie", h)
			}
			if got := cfg.ReadCookie(r); got != tc.want {
				t.Errorf("ReadCookie(Cookie: %q) = %q, want %q", tc.header, got, tc.want)
			}
		})
	}
}

func TestCookieConfig_NameBound(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		ok   bool
	}{{strings.Repeat("a", 64), true}, {strings.Repeat("a", 65), false}} {
		cfg := DefaultCookieConfig()
		cfg.Name = tc.name
		if err := cfg.Validate(); (err == nil) != tc.ok {
			t.Errorf("Validate() of a %d-byte Name = %v, want ok %t", len(tc.name), err, tc.ok)
		}
	}
}

// defaultNameWarnMsg is the default-cookie-name WARN's message, matched by
// substring.
const defaultNameWarnMsg = "session cookie keeps the default name"

// RFC 6265 §8.5: cookies do not provide isolation by port, so two apps on
// one host under the default name overwrite and read each other's session.
// New WARNs once when the name is the default, set or left empty, and never
// for a name of the app's own.
func TestNewWarnsDefaultCookieName(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		cookie CookieConfig
		warns  int
	}{
		{"zero_config", CookieConfig{}, 1},
		{"default_config", DefaultCookieConfig(), 1},
		{"default_name_set", CookieConfig{Name: "auth_session"}, 1},
		{"own_name", CookieConfig{Name: "my_session"}, 0},
		{"a_name_holding_the_default", CookieConfig{Name: "auth_session_x"}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			logger, rec := capture.New()
			a := mustAuthenticator(t, newFakeSessionStore(), Config{Logger: logger, Cookie: tc.cookie})
			r := httptest.NewRequest(http.MethodGet, "https://app.example/", nil)
			for range 3 {
				_, _ = a.Authenticate(r)
			}
			recs := rec.Records(defaultNameWarnMsg)
			if len(recs) != tc.warns {
				t.Fatalf("%d default-name WARNs, want %d", len(recs), tc.warns)
			}
			for _, r := range recs {
				if r.Level != slog.LevelWarn {
					t.Errorf("logged at %v, want WARN", r.Level)
				}
			}
		})
	}
}
