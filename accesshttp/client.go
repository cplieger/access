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
	ca := h.acct.Authenticator().ClientAddr(r)
	return account.Client{Host: r.Host, Origin: pageOrigin(r, ca), UserAgent: r.UserAgent(), ClientAddr: ca}
}

// pageOrigin is the origin of the page r came from, as its browser sends
// it: http on a direct request with no TLS, a loopback origin the resolver
// may mark secure (configuration.md), and https otherwise, since a secure
// request through a proxy came over TLS. A Host no origin has answers the
// zero Origin.
func pageOrigin(r *http.Request, ca access.ClientAddr) access.Origin {
	scheme := "https://"
	if ca.Direct && r.TLS == nil {
		scheme = "http://"
	}
	o, err := access.ParseOrigin(scheme + r.Host)
	if err != nil {
		return access.Origin{}
	}
	return o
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
