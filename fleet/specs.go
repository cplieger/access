package fleet

import (
	"github.com/cplieger/access"
	"github.com/cplieger/go/errcode"
	"github.com/cplieger/go/httpwire"
)

// Specs is the catalog entry of every code a [Guard] answers, one of
// httpwire.NewCatalog's sets: access's status, its detail as the
// remediation and its retry delay, each NoEffect and PreLookup, since a
// guard refuses before anything runs. Each call answers a new map.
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
			out[code] = httpwire.Spec{Status: access.StatusOf(e.Code), Remediation: e.Detail, RetryAfter: e.RetryAfter, NoEffect: true, PreLookup: true}
		}
	}
	return out
}
