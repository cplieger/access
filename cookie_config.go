package access

import (
	"cmp"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
)

// CookieConfig holds the session cookie's attributes. Every cookie is
// __Host-, Secure and HttpOnly with Path "/" and no Domain, as the prefix
// requires.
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

// CookieName returns the cookie name, __Host-<base>.
func (c *CookieConfig) CookieName() string {
	return "__Host-" + c.baseName()
}

// SetCookie sets the cookie and sends Cache-Control: no-store. A negative
// maxAge (a clear) sends Max-Age=0.
func (c *CookieConfig) SetCookie(w http.ResponseWriter, value string, maxAge int) {
	http.SetCookie(w, c.Cookie(value, maxAge))
	// Cache-Control: no-store on any response with Set-Cookie (OWASP Session Mgmt CS)
	w.Header().Set("Cache-Control", "no-store")
}

// Cookie is the cookie SetCookie sends, for a caller that sends it itself.
func (c *CookieConfig) Cookie(value string, maxAge int) *http.Cookie {
	return &http.Cookie{ //nolint:gosec // G124: SameSite is effectiveSameSite's Lax or Strict, which gosec cannot read
		Name:     c.CookieName(),
		Value:    value,
		Path:     "/",
		MaxAge:   maxAge,
		HttpOnly: true,
		Secure:   true,
		SameSite: c.effectiveSameSite(),
	}
}

// ClearCookie clears the cookie.
func (c *CookieConfig) ClearCookie(w http.ResponseWriter) {
	c.SetCookie(w, "", -1)
}

// ReadCookie reads the cookie. It returns "" unless r carries exactly one
// cookie of that name, so a planted second cookie cannot choose the session.
func (c *CookieConfig) ReadCookie(r *http.Request) string {
	cookies := r.CookiesNamed(c.CookieName())
	if len(cookies) != 1 {
		return ""
	}
	return cookies[0].Value
}

// companions are the suffixes of the cookies access derives from the
// session cookie (the device cookie, and the single sign-on flow and
// pending-identity cookies), the only ones Derive accepts, so Names lists
// every cookie access sets.
var companions = []string{"device", "enrol", "oidc", "oidc_pending"}

// Names returns the name of every cookie access sets under c, the session
// cookie's first, then each companion's, as CookieName gives them: the
// names a listener that must see no access cookie, such as a plain one,
// refuses.
func (c CookieConfig) Names() []string {
	names := make([]string, 0, 1+len(companions))
	names = append(names, c.CookieName())
	for _, suffix := range companions {
		d := c.Derive(suffix, http.SameSiteLaxMode)
		names = append(names, d.CookieName())
	}
	return names
}

// Derive returns the config for a companion cookie: the name
// <base>_<suffix> and the given SameSite. The derived name always
// differs from the base name. Derive panics unless suffix is one of the
// companions access sets (device, oidc, oidc_pending) and sameSite is one
// Validate accepts (unset, Lax or Strict), because both are fixed by the
// calling code.
func (c CookieConfig) Derive(suffix string, sameSite http.SameSite) CookieConfig {
	if !slices.Contains(companions, suffix) {
		panic(fmt.Sprintf("access: CookieConfig.Derive: suffix %q is none of the companion cookies access sets (%s)", suffix, strings.Join(companions, ", ")))
	}
	if !validSameSite(sameSite) {
		panic(fmt.Sprintf("access: CookieConfig.Derive: SameSite %d must be unset, Lax or Strict", sameSite))
	}
	return CookieConfig{
		Name:     c.baseName() + "_" + suffix,
		SameSite: sameSite,
	}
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
	probe := &http.Cookie{Name: c.CookieName(), Value: "x", Path: "/"} //nolint:gosec // G124: a validation probe, never sent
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
