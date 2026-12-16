package accesshttp

import (
	"net/http"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
)

// client is what the request tells account about its caller, from the
// answer mount resolved for it, before any credential is read: the
// refusals ahead of admission read none, and presented adds them after.
func (h *Handler) client(r *http.Request) account.Client {
	return account.Client{Host: r.Host, UserAgent: r.UserAgent(), ClientAddr: h.acct.Authenticator().ClientAddr(r)}
}

// presented adds r's session and device cookies to c, once the
// mixed-credential check, Admit and the class guard have admitted r. A
// plain request's cookies are never read, so no route acts on a cookie
// sent in clear.
func (h *Handler) presented(c *account.Client, r *http.Request) {
	if !c.Secure {
		return
	}
	session := h.acct.Authenticator().Cookie()
	if token := session.ReadCookie(r); token != "" {
		c.Presented = access.SessionHash(token)
	}
	device := deviceCookie(session)
	c.Device = access.NewSecret(device.ReadCookie(r))
}

// CeremonyHeader is the request header a passkey finish requires: it
// carries the ceremony a begin route answered in CeremonyResponse.Ceremony.
const CeremonyHeader = "X-Auth-Ceremony"

// requestOrigin is the request's Origin header as a WebAuthn ceremony's
// origin; a missing or malformed one is its *access.OriginError.
func requestOrigin(r *http.Request) (access.Origin, error) {
	return access.ParseOrigin(r.Header.Get("Origin"))
}
