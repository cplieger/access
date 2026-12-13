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
	// A class's codes only grow with Scope and RecentAuth, so each class
	// with both set answers every code the class can.
	for _, class := range []httpwire.Class{httpwire.Session, httpwire.Key, httpwire.Scoped} {
		a := httpwire.Access{Class: class, Scope: "scope", RecentAuth: true, PersonOnly: class == httpwire.Session}
		for _, code := range codes(a) {
			e := access.NewError(access.Code(code), "", nil)
			out[code] = httpwire.Spec{Status: access.StatusOf(e.Code), Remediation: e.Detail, RetryAfter: e.RetryAfter, NoEffect: true, PreLookup: true}
		}
	}
	return out
}
