package accesshttp

import (
	"net/http"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
	"github.com/cplieger/go/core/masked"
)

// deviceCookieMaxAge is the device cookie's lifetime, in seconds.
const deviceCookieMaxAge = int(180 * 24 * time.Hour / time.Second)

func deviceCookie(session access.CookieConfig) access.CookieConfig {
	return session.Derive("device", http.SameSiteLaxMode)
}

// trustedCookieMaxAge is the longest a browser keeps a cookie, 400 days
// (RFC 6265bis §5.5), in seconds. The server decides when the session ends.
const trustedCookieMaxAge = int(400 * 24 * time.Hour / time.Second)

// setSession sets s's cookie, which the browser drops when it closes unless
// the device is trusted, and ends any pending single sign-on, its flow and
// identity (account.Service.EndPendingOIDC).
func (h *Handler) setSession(w http.ResponseWriter, token masked.Secret, s *access.Session) {
	h.setSessionCookie(w, token, s)
	h.acct.EndPendingOIDC(w)
}

func (h *Handler) setSessionCookie(w http.ResponseWriter, token masked.Secret, s *access.Session) {
	cfg := h.acct.Authenticator().Cookie()
	maxAge := 0
	if s.TrustedDevice {
		maxAge = trustedCookieMaxAge
	}
	cfg.SetCookie(w, token.Reveal(), maxAge)
}

// clearSession clears the session cookie and the set-up cookie, and ends any
// pending single sign-on. The set-up cookie goes too because a session that was
// gone already named nobody whose shown secret account could forget.
func (h *Handler) clearSession(w http.ResponseWriter) {
	cfg := h.acct.Authenticator().Cookie()
	cfg.ClearCookie(w)
	setup := setupCookie(cfg)
	setup.ClearCookie(w)
	h.acct.EndPendingOIDC(w)
}

// setDevice sets the device cookie when account issued one.
func (h *Handler) setDevice(w http.ResponseWriter, device masked.Secret) {
	if device.IsZero() {
		return
	}
	cfg := deviceCookie(h.acct.Authenticator().Cookie())
	cfg.SetCookie(w, device.Reveal(), deviceCookieMaxAge)
}

// setupCookieMaxAge is ten minutes, as long as account remembers the secret the
// set-up cookie names.
const setupCookieMaxAge = int(10 * time.Minute / time.Second)

func setupCookie(session access.CookieConfig) access.CookieConfig {
	return session.Derive("setup", http.SameSiteStrictMode)
}

// setSetup sets the set-up cookie when account answered one. A finish does not
// clear it: it names nothing then, and a clearing answer that comes late would
// take the next one's.
func (h *Handler) setSetup(w http.ResponseWriter, setup masked.Secret) {
	if setup.IsZero() {
		return
	}
	cfg := setupCookie(h.acct.Authenticator().Cookie())
	cfg.SetCookie(w, setup.Reveal(), setupCookieMaxAge)
}

// setIssued sets a rotated session's cookie and the device cookie it carries.
func (h *Handler) setIssued(w http.ResponseWriter, is account.Issued) {
	h.setSession(w, is.Token, &is.Session)
	h.setDevice(w, is.DeviceCookie)
}

// setSignedIn sets a sign-in's cookies, and names its person to Answering.
func (h *Handler) setSignedIn(c *call, s account.SignedIn) {
	h.speaksFor(c, s.User, true)
	h.setSession(c.w, s.Token, &s.Session)
	h.setDevice(c.w, s.DeviceCookie)
}
