package gate

import (
	"cmp"
	"errors"
	"net/http"
	"strings"

	"github.com/cplieger/access"
	"github.com/cplieger/access/internal/failreason"
)

// The audit kinds.
const (
	kindFailure   = "gate.failure"
	kindForbidden = "gate.forbidden"
)

// reasonCrossOrigin is the gate.forbidden reason that is not a class
// refusal's code.
const reasonCrossOrigin = "cross_origin"

// auditUnauthenticated reports the Authenticate error err the gate answers
// with code: a refused credential is gate.failure with the verifier's
// reason. No credential, a 503
// and auth_https_required report nothing, so neither a store outage nor an
// unlisted TLS proxy counts as failed sign-ins.
func (g *Gate) auditUnauthenticated(r *http.Request, err error, code access.Code) {
	e := access.AuditEvent{Kind: kindFailure}
	switch code {
	case access.CodeAuthRequired, access.CodeUnavailable, access.CodeHTTPSRequired:
		return
	default:
		// Only a custom verifier's refusal carries no reason.
		e.Reason = cmp.Or(failreason.Of(err), failreason.CredentialInvalid)
		if ice, ok := errors.AsType[*access.InvalidCredentialError](err); ok {
			e.Method, e.KeyID = ice.Method, ice.KeyID
		}
	}
	g.audit(r, &e)
}

// auditForbidden reports the refusal of the principal p for reason.
func (g *Gate) auditForbidden(r *http.Request, reason string, p *access.Principal) {
	e := access.AuditEvent{Kind: kindForbidden, Reason: reason, KeyID: p.KeyID, SessionID: p.SessionID}
	if p.User != nil {
		e.UserID = p.User.ID
	}
	if !p.IsSession() {
		e.Method = p.Method
	}
	g.audit(r, &e)
}

// reasonOf is the gate.forbidden reason for a refusal with code c.
func reasonOf(c access.Code) string { return strings.TrimPrefix(string(c), "auth_") }

// audit hands e, with r's client address, to Config.Audit.
func (g *Gate) audit(r *http.Request, e *access.AuditEvent) {
	if g.cfg.Audit == nil {
		return
	}
	if ip := g.cfg.Authenticator.ClientAddr(r).IP(); ip.IsValid() {
		e.IP = ip.String()
	}
	g.cfg.Audit(r, *e)
}
