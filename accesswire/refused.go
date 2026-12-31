package accesswire

import (
	"net/http"
	"strings"

	"github.com/cplieger/access"
	"github.com/cplieger/access/gate"
	"github.com/cplieger/go/httpwire"
)

var _ httpwire.RefusalAuditor = (*Guard)(nil)

// publicKey carries Admit's request on a Public row's context, so Refused
// hands Config.Audit the request Admit was given there too.
type publicKey struct{}

// Refused records e, a 403 after admission that neither Admit nor Person
// returned, as gate.Refuse records a handler's: one gate.forbidden event
// for Config.Audit, its Reason e's code without auth_, naming the
// principal this Guard admitted, through the gate request that admitted
// it. A Public row's refusal, or one of a request no Guard admitted, names
// no principal; its address is the client the Authenticator resolves from
// the request Admit was given, else from r. It records the code alone,
// never e's reason or detail.
func (g *Guard) Refused(r *http.Request, row string, e *httpwire.Error) {
	if x, ok := httpwire.PrincipalOf(r.Context()).Ext().(ext); ok {
		refuseAdmitted(x, access.Error{Code: e.Code})
		return
	}
	if admitted, ok := r.Context().Value(publicKey{}).(*http.Request); ok {
		r = admitted
	}
	ev := access.AuditEvent{Kind: gate.KindForbidden, Reason: strings.TrimPrefix(string(e.Code), "auth_")}
	if ip := g.authn.ClientAddr(r).IP(); ip.IsValid() {
		ev.IP = ip.String()
	}
	g.log().InfoContext(r.Context(), "auth.request.refused", refusalAttrs(&ev, "route", row)...)
	if g.cfg.Audit != nil {
		g.cfg.Audit(r, ev)
	}
}

// refusalAttrs is the fields of the line of ev, which names nobody, with more.
func refusalAttrs(ev *access.AuditEvent, more ...any) []any {
	attrs := []any{"reason", ev.Reason}
	if ev.IP != "" {
		attrs = append(attrs, "client_ip", ev.IP)
	}
	return append(attrs, more...)
}
