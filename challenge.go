package access

import (
	"net/http"

	"github.com/cplieger/access/internal/failreason"
	"github.com/cplieger/access/internal/scopetoken"
)

// Challenge sets h's one WWW-Authenticate for refusal e, realm [Config.Realm],
// as RFC 6750 §3 and §3.1 give it: auth_key_invalid gets error="invalid_token";
// auth_scope_required gets error="insufficient_scope" and, when scope is set,
// scope="S"; bad_request with reason mixed_credentials gets
// error="invalid_request"; every other refusal whose Status is 401, and
// auth_key_required, gets the bare Bearer realm="R"; any other refusal
// leaves h unchanged. scope is empty
// or one RFC 6750 scope-token; any other panics, as a programming error.
func (a *Authenticator) Challenge(h http.Header, e Error, scope string) { //nolint:gocritic // hugeParam: the ErrorWriter takes the Error by value
	if scope != "" && !scopetoken.Valid(scope) {
		panic("access: Challenge: scope is not an RFC 6750 scope-token")
	}
	v := `Bearer realm="` + a.cfg.Realm + `"`
	switch code := e.Code; {
	case code == CodeKeyInvalid:
		v += `, error="invalid_token"`
	case code == CodeScopeRequired:
		v += `, error="insufficient_scope"`
		if scope != "" {
			v += `, scope="` + scope + `"`
		}
	case code == CodeBadRequest && e.Reason == failreason.MixedCredentials:
		v += `, error="invalid_request"`
	case code != CodeKeyRequired && e.Status != http.StatusUnauthorized:
		return
	default:
	}
	h.Set("WWW-Authenticate", v)
}
