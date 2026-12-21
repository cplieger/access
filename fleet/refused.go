package fleet

import (
	"net/http"

	"github.com/cplieger/access"
	"github.com/cplieger/access/gate"
	"github.com/cplieger/go/httpwire"
)

var _ httpwire.RefusalAuditor = (*Guard)(nil)

// publicRow is the gate row Refused records a refusal with no admitted
// principal on: it reads no credential, so its event names no principal.
var publicRow = gate.Route{Name: "row", Method: http.MethodGet, Path: "/{$}", Class: gate.Public}

// publicKey carries Admit's request on a Public row's context, so Refused
// hands Config.Audit the request Admit was given there too.
type publicKey struct{}

// Refused records e, a 403 after admission that neither Admit nor Person
// returned, as gate.Refuse records a handler's: one gate.forbidden event
// for Config.Audit, with the request Admit was given, naming the principal
// this Guard admitted, or none on a Public row or for a request it did not
// admit, its Reason e's code without auth_. It records the code alone,
// never e's reason or detail.
func (g *Guard) Refused(r *http.Request, _ string, e *httpwire.Error) {
	refusal := access.Error{Code: access.Code(e.Code)}
	if x, ok := httpwire.PrincipalOf(r.Context()).Ext().(ext); ok {
		refuseAdmitted(x, refusal)
		return
	}
	admitted, ok := r.Context().Value(publicKey{}).(*http.Request)
	if !ok {
		admitted = r
	}
	ad := &admission{r: admitted, record: &refusal}
	g.gateFor(&publicRow).ServeHTTP(headerWriter(http.Header{}), ad.request())
}
