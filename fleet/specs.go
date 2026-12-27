package fleet

import (
	"net/http"

	"github.com/cplieger/access"
	"github.com/cplieger/go/errcode"
	"github.com/cplieger/go/httpwire"
)

// Specs is the catalog entry of every code a [Guard] answers, one of
// httpwire.NewCatalog's sets: access's status, its detail as the remediation
// and its retry delay, each PreLookup, since a guard refuses before anything
// runs, and each NoEffect but auth_invalid_credentials, which access's own
// routes answer too, for a wrong password they have counted. Each call answers
// a new map.
func Specs() map[errcode.Code]httpwire.Spec {
	out := map[errcode.Code]httpwire.Spec{}
	// Every Access answers a subset of these two rows' codes together: a
	// row naming no scheme takes every kind its class admits, a class's
	// codes grow with Scope and RecentAuth, and a Scoped row's are among
	// the two.
	for _, class := range []httpwire.Class{httpwire.Session, httpwire.Key} {
		a := httpwire.Access{Class: class, Scope: "scope", RecentAuth: httpwire.RecentStepUp}
		for _, code := range codes(a) {
			e := access.NewError(access.Code(code), "", nil)
			out[code] = httpwire.Spec{Status: access.StatusOf(e.Code), Remediation: e.Detail, RetryAfter: e.RetryAfter, NoEffect: code != errcode.Code(access.CodeInvalidCredentials), PreLookup: true}
		}
	}
	return out
}

// RouteSpecs is the catalog entry of every code only access's own routes
// answer ([Guard.Routes]), a set for httpwire.NewCatalog beside [Specs]:
// access's status and its detail as the remediation. A code httpwire or
// httpserver has too is left to them. No entry is NoEffect: a refused attempt
// is counted. Each call answers a new map.
func RouteSpecs() map[errcode.Code]httpwire.Spec {
	own, err := httpwire.NewCatalog(Specs())
	if err != nil {
		panic("fleet: RouteSpecs: httpwire refuses Specs: " + err.Error())
	}
	out := map[errcode.Code]httpwire.Spec{}
	for _, c := range access.Codes() {
		code := errcode.Code(c)
		if _, given := own.Lookup(code); given {
			continue
		}
		e := access.NewError(c, "", nil)
		spec := httpwire.Spec{Status: access.StatusOf(c), Remediation: e.Detail}
		if spec.Status == http.StatusTooManyRequests { // any other wait travels with its own error
			spec.RetryAfter = e.RetryAfter
		}
		out[code] = spec
	}
	return out
}
