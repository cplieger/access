package accesshttp

import (
	"net/http"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
	"github.com/cplieger/go/masked"
)

// deviceCookieMaxAge is the device cookie's lifetime, in seconds.
const deviceCookieMaxAge = int(180 * 24 * time.Hour / time.Second)

func deviceCookie(session access.CookieConfig) access.CookieConfig {
	return session.Derive("device", http.SameSiteLaxMode)
}

// setSession sets the session cookie for Timeouts.Absolute and ends any
// pending single sign-on, its flow and identity (account.Service.EndPendingOIDC).
func (h *Handler) setSession(w http.ResponseWriter, token masked.Secret) {
	authn := h.acct.Authenticator()
	cfg := authn.Cookie()
	cfg.SetCookie(w, token.Reveal(), int(authn.Timeouts().Absolute/time.Second))
	h.acct.EndPendingOIDC(w)
}

// clearSession clears the session cookie and ends any pending single
// sign-on.
func (h *Handler) clearSession(w http.ResponseWriter) {
	cfg := h.acct.Authenticator().Cookie()
	cfg.ClearCookie(w)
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

// setIssued sets a rotated session's cookie and the device cookie it carries.
func (h *Handler) setIssued(w http.ResponseWriter, is account.Issued) { //nolint:gocritic // hugeParam: account's own result, read once
	h.setSession(w, is.Token)
	h.setDevice(w, is.DeviceCookie)
}

func (h *Handler) setSignedIn(w http.ResponseWriter, s account.SignedIn) { //nolint:gocritic // hugeParam: as setIssued
	h.setSession(w, s.Token)
	h.setDevice(w, s.DeviceCookie)
}
