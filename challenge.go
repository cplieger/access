package access

import (
	"net/http"

	"github.com/cplieger/access/internal/scopetoken"
)

// Challenge sets h's one WWW-Authenticate for refusal e, realm [Config.Realm],
// as RFC 6750 §3 and §3.1 give it: auth_key_invalid gets error="invalid_token";
// auth_right_required gets error="insufficient_scope" and the missing right,
// e.Right, as scope="S"; auth_mixed_credentials gets error="invalid_request"; every other refusal whose Status is 401, and
// auth_key_required, gets the bare Bearer realm="R"; any other refusal
// leaves h unchanged. A Right that is not one RFC 6750 scope-token panics, as
// a programming error.
func (a *Authenticator) Challenge(h http.Header, e Error) {
	if e.Right != "" && !scopetoken.Valid(e.Right) {
		panic("access: Challenge: Error.Right is not an RFC 6750 scope-token")
	}
	v := `Bearer realm="` + a.cfg.Realm + `"`
	switch code := e.Code; {
	case code == CodeKeyInvalid:
		v += `, error="invalid_token"`
	case code == CodeRightRequired:
		v += `, error="insufficient_scope"`
		if e.Right != "" {
			v += `, scope="` + e.Right + `"`
		}
	case code == CodeMixedCredentials:
		v += `, error="invalid_request"`
	case code != CodeKeyRequired && e.Status != http.StatusUnauthorized:
		return
	default:
	}
	h.Set("WWW-Authenticate", v)
}
