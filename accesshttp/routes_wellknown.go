package accesshttp

import (
	"errors"
	"strings"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
)

// errNoDocument answers a .well-known route with nothing to serve.
var errNoDocument = errors.New("accesshttp: no document at this well-known path")

// serveWellKnownChangePassword redirects to Pages.ChangePassword with a
// 302 (W3C Change Password URL §3), never serving the page itself
// (RFC 8615 §1.1).
func serveWellKnownChangePassword(h *Handler, c *call) error {
	states, err := h.acct.MethodReadiness(c.r.Context())
	if err != nil {
		return err
	}
	if h.pages.ChangePassword == "" || !ready(states, access.MethodPassword) {
		return errNoDocument
	}
	c.redirect(h.pages.ChangePassword)
	return nil
}

func ready(states []account.MethodReady, m access.Method) bool {
	for _, s := range states {
		if s.Method == m {
			return s.State == account.ReadyStateReady
		}
	}
	return false
}

// serveWellKnownPasskeyEndpoints answers the document only at the relying
// party ID's https URL (W3C Passkey Endpoints §3.2: its port is null), and
// only where the relying party accepts that page origin, so the pages' URLs
// built from the ID name pages where a passkey works, never Host.
func serveWellKnownPasskeyEndpoints(h *Handler, c *call) error {
	rp, ok, err := h.acct.RelyingParty(c.r.Context(), c.client)
	if err != nil {
		return err
	}
	if !ok || !atRelyingParty(c.r.Host, rp.ID) {
		return errNoDocument
	}
	var out PasskeyEndpointsResponse
	if len(rp.Algorithms) > 0 {
		out.Capabilities = &PasskeyCapabilities{PubKeyCredParams: make([]CredentialParameter, len(rp.Algorithms))}
		for i, alg := range rp.Algorithms {
			out.Capabilities.PubKeyCredParams[i] = CredentialParameter{Type: "public-key", Alg: int32(alg)} //nolint:gosec // G115: a COSE algorithm is a long, 32 bits (WebAuthn L3 §5.8.5)
		}
	}
	origin := "https://" + rp.ID
	if p := h.pages.PasskeyEnroll; p != "" {
		out.Enroll = origin + p
	}
	if p := h.pages.PasskeyManage; p != "" {
		out.Manage = origin + p
	}
	if out == (PasskeyEndpointsResponse{}) {
		return errNoDocument
	}
	c.answer(out)
	return nil
}

// atRelyingParty reports whether host, a Host header, names rpID on the
// https default port; DNS names compare case-insensitively (RFC 4343).
func atRelyingParty(host, rpID string) bool {
	return rpID != "" && strings.EqualFold(strings.TrimSuffix(host, ":443"), rpID)
}
