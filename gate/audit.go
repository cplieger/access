package gate

import (
	"net/http"
	"strings"

	"github.com/cplieger/access"
	"github.com/cplieger/go/core/errcode"
)

// The audit kinds Config.Audit receives.
const (
	KindFailure   = "gate.failure"   // a presented credential refused
	KindForbidden = "gate.forbidden" // a principal the row's class or the handler refused
)

// auditForbidden reports the refusal of the principal p for reason.
func (g *Gate) auditForbidden(r *http.Request, reason string, p *access.Principal) {
	e := access.AuditEvent{Kind: KindForbidden, Reason: reason, KeyID: p.KeyID, SessionID: p.SessionID}
	if p.User != nil {
		e.UserID = p.User.ID
	}
	if !p.IsSession() {
		e.Method = p.Method
	}
	g.audit(r, &e)
}

// reasonOf is the gate.forbidden reason for a refusal with code c.
func reasonOf(c errcode.Code) string { return strings.TrimPrefix(string(c), "auth_") }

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
