package gate

import (
	"cmp"
	"net/http"
	"strings"

	"github.com/cplieger/access"
	"github.com/cplieger/access/internal/authline"
	"github.com/cplieger/go/core/errcode"
)

// The audit kinds Config.Audit receives.
const (
	KindFailure   = "gate.failure"   // a presented credential refused
	KindForbidden = "gate.forbidden" // a principal the row's class or the handler refused
)

// auditForbidden reports the refusal of the principal p with code, for reason where the
// app's handler gives one. Its words go to Config.Audit, and the log has the code.
func (g *Gate) auditForbidden(r *http.Request, route string, code errcode.Code, reason string, p *access.Principal) {
	e := access.AuditEvent{Kind: KindForbidden, Reason: cmp.Or(reason, reasonOf(code)), KeyID: p.KeyID, SessionID: p.SessionID}
	if p.User != nil && p.User.ID != 0 { // the one of Config.Bypass is nobody
		e.UserID, e.Username = p.User.ID, p.User.Username
	}
	if !p.IsSession() {
		e.Method = p.Method
	}
	g.audit(r, route, &e, reasonOf(code))
}

// reasonOf is the gate.forbidden reason for a refusal with code c.
func reasonOf(c errcode.Code) string { return strings.TrimPrefix(string(c), "auth_") }

// audit logs e with the reason logged, and r's client address, and hands it to
// Config.Audit.
func (g *Gate) audit(r *http.Request, route string, e *access.AuditEvent, logged string) {
	if ip := g.cfg.Authenticator.ClientAddr(r).IP(); ip.IsValid() {
		e.IP = ip.String()
	}
	line := *e
	line.Reason = logged
	authline.Report(r.Context(), g.log(), route, &line)
	if g.cfg.Audit != nil {
		g.cfg.Audit(r, *e)
	}
}
