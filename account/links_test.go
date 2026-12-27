package account_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/cplieger/access/internal/golist"
)

const (
	accessModule   = "github.com/cplieger/access"
	webauthnPath   = accessModule + "/webauthn"
	oidcPath       = accessModule + "/oidc"
	accesshttpPath = accessModule + "/accesshttp"
	keylockModule  = "github.com/cplieger/go/keylock"
	sealedModule   = "github.com/cplieger/go/sealed/v2"
	filesafeModule = "github.com/cplieger/go/filesafe"
	oauth2Module   = "golang.org/x/oauth2"
)

// accountModules are the modules account links beside rootModules: keylock,
// and go/sealed with the filesafe it opens a key file through.
var accountModules = []string{keylockModule, sealedModule, filesafeModule}

// rootModules are the modules root access links; every profile may link
// them.
var rootModules = []string{"github.com/cplieger/go/masked", "golang.org/x/crypto", "golang.org/x/sync", "golang.org/x/sys", "golang.org/x/text"}

// linkProfile is what the program under testdata/links/<name> may link.
type linkProfile struct {
	modules []string // beyond access, the standard library and rootModules
	links   []string // packages it must link
	engines []string // the engines it wires; any other engine is refused
}

var linkProfiles = map[string]linkProfile{
	"gateonly": {links: []string{accessModule + "/gate", accessModule + "/ratelimit"}},
	"none":     {modules: accountModules, links: []string{accesshttpPath}},
	"passkeys": {modules: accountModules, links: []string{accesshttpPath}, engines: []string{webauthnPath}},
	"oidc":     {modules: slices.Concat(accountModules, []string{oauth2Module}), links: []string{accesshttpPath}, engines: []string{oidcPath}},
	"all": {
		modules: slices.Concat(accountModules, []string{oauth2Module}),
		links:   []string{accesshttpPath},
		engines: []string{webauthnPath, oidcPath},
	},
}

// refusals lists, sorted, each module of pkgs outside the profile's
// allowlist, each package of an engine the profile does not wire, and each
// package the profile must link or wire that pkgs lacks.
func (lp linkProfile) refusals(pkgs []golist.Package) []string {
	var out []string
	linked := map[string]bool{}
	for _, p := range pkgs {
		linked[p.ImportPath] = true
		if !p.Standard && p.Module != accessModule && !slices.Contains(rootModules, p.Module) && !slices.Contains(lp.modules, p.Module) {
			out = append(out, "links module "+p.Module)
		}
		for _, engine := range []string{webauthnPath, oidcPath} {
			if golist.Within(p.ImportPath, engine) && !slices.Contains(lp.engines, engine) {
				out = append(out, "links "+p.ImportPath)
			}
		}
	}
	for _, want := range slices.Concat(lp.links, lp.engines) {
		if !linked[want] {
			out = append(out, "does not link "+want)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// go help list, -deps: each program under testdata/links is an app wiring
// one set of sign-in methods, and its closure holds only that set's engines
// and modules. The programs on account mount every accesshttp route, so an
// engine reached from a route through any package fails them.
func TestLinks(t *testing.T) {
	t.Parallel()
	for name, lp := range linkProfiles {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got := lp.refusals(golist.Deps(t, "./testdata/links/"+name)); len(got) > 0 {
				t.Errorf("%s:\n%s", name, strings.Join(got, "\n"))
			}
		})
	}
}

// The passkeys profile refuses the oidc program on each of its counts, so no
// assertion of TestLinks passes vacuously.
func TestLinksRefuseAnotherProfile(t *testing.T) {
	t.Parallel()
	got := linkProfiles["passkeys"].refusals(golist.Deps(t, "./testdata/links/oidc"))
	for _, want := range []string{"links module " + oauth2Module, "links " + oidcPath, "does not link " + webauthnPath} {
		if !slices.Contains(got, want) {
			t.Errorf("the passkeys profile over the oidc program: %q missing from\n%s", want, strings.Join(got, "\n"))
		}
	}
}

// fleetModules are the cplieger application-layer modules core access never
// links: an app composes them around access, never through it.
var fleetModules = []string{
	"github.com/cplieger/go/httpwire", "github.com/cplieger/go/httpserver", "github.com/cplieger/go/ownersock",
	"github.com/cplieger/go/sse", "github.com/cplieger/go/attention", "github.com/cplieger/go/scheduler",
	"github.com/cplieger/bolttable",
}

// No profile's allowlist holds a fleet module, and each profile refuses a
// program that links one, so the allowlist cannot grow one unseen.
func TestLinksAllowNoFleetModule(t *testing.T) {
	t.Parallel()
	for name, lp := range linkProfiles {
		for _, m := range fleetModules {
			if slices.Contains(lp.modules, m) || slices.Contains(rootModules, m) {
				t.Errorf("%s allows the fleet module %s", name, m)
			}
			pkgs := []golist.Package{{ImportPath: m, Module: m}}
			if got := lp.refusals(pkgs); !slices.Contains(got, "links module "+m) {
				t.Errorf("%s over a program linking %s: refusals %v, want it named", name, m, got)
			}
		}
	}
}
