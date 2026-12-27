package oidc_test

import (
	"slices"
	"testing"

	"github.com/cplieger/access/internal/golist"
)

// go help list, -deps: the engine is a leaf. Its non-test closure holds
// access, access's internal packages, the engine's own subtree, the
// standard library, the modules root access links and golang.org/x/oauth2:
// no account, accesshttp or other engine.
func TestImportsAreALeaf(t *testing.T) {
	t.Parallel()
	const root = "github.com/cplieger/access"
	modules := []string{"github.com/cplieger/go/errcode", "github.com/cplieger/go/ssrf/v2", "github.com/cplieger/go/textsafe", "github.com/cplieger/go/urlform", "golang.org/x/crypto", "golang.org/x/oauth2", "golang.org/x/sync", "golang.org/x/sys", "golang.org/x/text"}
	for _, p := range golist.Deps(t, ".") {
		switch {
		case p.Standard, p.ImportPath == root, golist.Within(p.ImportPath, root+"/internal"), golist.Within(p.ImportPath, root+"/oidc"):
		case slices.Contains(modules, p.Module):
		default:
			t.Errorf("oidc's closure holds %s", p.ImportPath)
		}
	}
}
