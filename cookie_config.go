package access

import (
	"cmp"
	"errors"
	"fmt"
	"net/http"
	"strings"
)

// CookieConfig holds the session cookie's attributes. Each cookie method
// takes the request's transport, the [ClientAddr.Secure] the app's
// resolver answers for it. Every cookie is HttpOnly with Path "/" and no
// Domain, as the __Host- prefix requires.
type CookieConfig struct {
	// Name is the base cookie name (without __Host- prefix).
	// Default: "auth_session", which [New] warns about: two apps on one
	// host sharing the name overwrite each other's session.
	Name string

	// SameSite is the cookie SameSite attribute: unset (Lax), Lax or Strict.
	// Validate refuses every other value, None included.
	SameSite http.SameSite
}

// defaultCookieName is the base cookie name used when CookieConfig.Name is unset.
const defaultCookieName = "auth_session"

// DefaultCookieConfig returns a CookieConfig with secure defaults and the
// default Name, which [New] warns about; set a Name of the app's own.
func DefaultCookieConfig() CookieConfig {
	return CookieConfig{
		Name:     defaultCookieName,
		SameSite: http.SameSiteLaxMode,
	}
}

// baseName returns the configured base cookie name, falling back to the
// library default when unset.
func (c *CookieConfig) baseName() string {
	return cmp.Or(c.Name, defaultCookieName)
}

// effectiveSameSite returns the resolved SameSite mode.
func (c *CookieConfig) effectiveSameSite() http.SameSite {
	return cmp.Or(c.SameSite, http.SameSiteLaxMode)
}

// CookieName returns the cookie name, __Host-<base>, whatever the
// request's transport.
func (c *CookieConfig) CookieName(bool) string {
	return "__Host-" + c.baseName()
}

// SetCookie sets the cookie, __Host- and Secure on either transport, and
// sends Cache-Control: no-store. A plain request's cookie ends with the
// browser: a positive maxAge is dropped, so it carries neither Max-Age nor
// Expires. A negative maxAge (a clear) sends Max-Age=0.
func (c *CookieConfig) SetCookie(w http.ResponseWriter, secure bool, value string, maxAge int) {
	if !secure && maxAge > 0 {
		maxAge = 0
	}
	http.SetCookie(w, &http.Cookie{ //nolint:gosec // G124: SameSite is effectiveSameSite's Lax or Strict, which gosec cannot read
		Name:     c.CookieName(secure),
		Value:    value,
		Path:     "/",
		MaxAge:   maxAge,
		HttpOnly: true,
		Secure:   true,
		SameSite: c.effectiveSameSite(),
	})
	// Cache-Control: no-store on any response with Set-Cookie (OWASP Session Mgmt CS)
	w.Header().Set("Cache-Control", "no-store")
}

// ClearCookie clears the cookie named for a request whose transport is
// secure.
func (c *CookieConfig) ClearCookie(w http.ResponseWriter, secure bool) {
	c.SetCookie(w, secure, "", -1)
}

// ReadCookie reads the cookie named for a request whose transport is
// secure, never the other transport's name. It returns "" unless r carries
// exactly one cookie of that name, so a planted second cookie cannot choose
// the session.
func (c *CookieConfig) ReadCookie(r *http.Request, secure bool) string {
	cookies := r.CookiesNamed(c.CookieName(secure))
	if len(cookies) != 1 {
		return ""
	}
	return cookies[0].Value
}

const maxDeriveSuffix = 16

// Derive returns the config for a companion cookie: the name
// <base>_<suffix> and the given SameSite. The derived name always
// differs from the base name. Derive panics unless suffix matches
// ^[a-z_]{1,16}$ and sameSite is one Validate accepts (unset, Lax or Strict),
// because both are fixed by the calling code.
func (c CookieConfig) Derive(suffix string, sameSite http.SameSite) CookieConfig {
	if !validDeriveSuffix(suffix) {
		panic(fmt.Sprintf("access: CookieConfig.Derive: suffix %q must match ^[a-z_]{1,16}$", suffix))
	}
	if !validSameSite(sameSite) {
		panic(fmt.Sprintf("access: CookieConfig.Derive: SameSite %d must be unset, Lax or Strict", sameSite))
	}
	return CookieConfig{
		Name:     c.baseName() + "_" + suffix,
		SameSite: sameSite,
	}
}

func validDeriveSuffix(s string) bool {
	if s == "" || len(s) > maxDeriveSuffix {
		return false
	}
	for i := range len(s) {
		if (s[i] < 'a' || s[i] > 'z') && s[i] != '_' {
			return false
		}
	}
	return true
}

// validSameSite reports whether s is unset, Lax or Strict. SameSiteDefaultMode
// is refused because it emits no attribute, which some browsers read as None.
func validSameSite(s http.SameSite) bool {
	switch s {
	case 0, http.SameSiteLaxMode, http.SameSiteStrictMode:
		return true
	default:
		return false
	}
}

// MaxCookieNameBytes is the longest [CookieConfig.Name] Validate accepts:
// far above any real name, it leaves a derived cookie room for a sealed
// value in a browser's 4096 bytes (RFC 6265 §6.1).
const MaxCookieNameBytes = 64

// Validate refuses a configuration browsers would drop: a Name
// [http.Cookie.Valid] refuses, one over
// [MaxCookieNameBytes], or one with a __Secure-, __Host- or __Http- prefix
// in any letter case; and a SameSite other than unset, Lax or Strict. The
// 4096 bytes of name and value stay the caller's, since Validate never sees
// the value.
func (c *CookieConfig) Validate() error {
	probe := &http.Cookie{Name: c.CookieName(true), Value: "x", Path: "/"} //nolint:gosec // G124: a validation probe, never sent
	if err := probe.Valid(); err != nil {
		return fmt.Errorf("access: CookieConfig is not a valid cookie: %w", err)
	}
	if len(c.baseName()) > MaxCookieNameBytes {
		return fmt.Errorf("access: CookieConfig.Name must be at most %d bytes", MaxCookieNameBytes)
	}
	// Browsers match the prefixes in any case and drop such a cookie sent without
	// Secure (draft-ietf-httpbis-layered-cookies §5.4.3).
	if l := strings.ToLower(c.baseName()); strings.HasPrefix(l, "__secure-") || strings.HasPrefix(l, "__host-") || strings.HasPrefix(l, "__http-") {
		return errors.New("access: CookieConfig.Name must not carry a __Secure-, __Host- or __Http- prefix")
	}
	if !validSameSite(c.SameSite) {
		return errors.New("access: CookieConfig.SameSite must be unset, Lax or Strict")
	}
	return nil
}
