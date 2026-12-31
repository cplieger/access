package accesswire

import (
	"net/http"

	"github.com/cplieger/access"
	"github.com/cplieger/go/core/errcode"
	"github.com/cplieger/go/httpwire"
)

// builtIn holds the codes httpwire and httpserver have themselves.
var builtIn, _ = httpwire.NewCatalog() // refuses only what a set gives

// Specs is the catalog entry of every code a [Guard] answers, one of
// httpwire.NewCatalog's sets: access.CodeSpecs' entry, each PreLookup, since
// a guard refuses before anything runs. NoEffect holds for access's own
// routes too, which answer some of these codes after a write; for a code
// httpwire has too it is httpwire's. Each call answers a new map.
func Specs() map[errcode.Code]httpwire.Spec {
	specs, out := access.CodeSpecs(), map[errcode.Code]httpwire.Spec{}
	// Every Access answers a subset of these three rows' codes together: a
	// row naming no scheme takes every kind its class admits, and a class's
	// codes grow with Scope and RecentAuth.
	for _, class := range []httpwire.Class{httpwire.Session, httpwire.Key, httpwire.Scoped} {
		a := httpwire.Access{Class: class, Scope: "scope", RecentAuth: httpwire.RecentStepUp}
		for _, code := range codes(a) {
			spec := wireSpec(code, specs[code])
			spec.PreLookup = true
			out[code] = spec
		}
	}
	out[CodeSetupRefused] = httpwire.Spec{
		Status: http.StatusForbidden, NoEffect: true, PreLookup: true,
		Remediation: "Send the setup code that the app's command on the server prints. It works for one day, and the command prints a new one. After the setup, sign in instead.",
	}
	return out
}

// RouteSpecs is the catalog entry of every code only access's own routes
// answer ([Guard.Routes]), a set for httpwire.NewCatalog beside [Specs]:
// access.CodeSpecs' entry. A code httpwire or httpserver has too is left to
// them. Each call answers a new map.
func RouteSpecs() map[errcode.Code]httpwire.Spec {
	own, err := httpwire.NewCatalog(Specs())
	if err != nil {
		panic("accesswire: RouteSpecs: httpwire refuses Specs: " + err.Error())
	}
	out := map[errcode.Code]httpwire.Spec{}
	for code, s := range access.CodeSpecs() {
		if _, given := own.Lookup(code); !given {
			out[code] = wireSpec(code, s)
		}
	}
	return out
}

// wireSpec is access's entry s of code in httpwire's form. A 429 and a code
// that is safe to send again carry access's wait; any other wait travels with
// its own error.
func wireSpec(code errcode.Code, s errcode.Spec) httpwire.Spec {
	spec := httpwire.Spec{Status: s.Status, Remediation: s.Remediation, NoEffect: s.NoEffect}
	if fixed, ok := builtIn.Lookup(code); ok { // one meaning in the whole table
		spec.NoEffect = fixed.NoEffect
	}
	if s.NoEffect || s.Status == http.StatusTooManyRequests {
		spec.RetryAfter = access.NewError(code, "", nil).RetryAfter
	}
	return spec
}
