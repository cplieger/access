package webauthn_test

import (
	"slices"
	"testing"

	"github.com/cplieger/access/internal/golist"
)

// go help list, -deps: the engine is a leaf. Its non-test closure holds
// access, access's internal packages, the engine's own subtree, the
// standard library and the modules root access links: no account,
// accesshttp or other engine.
func TestImportsAreALeaf(t *testing.T) {
	t.Parallel()
	const root = "github.com/cplieger/access"
	for _, p := range golist.Deps(t, ".") {
		switch {
		case p.Standard, p.ImportPath == root, golist.Within(p.ImportPath, root+"/internal"), golist.Within(p.ImportPath, root+"/webauthn"):
		case slices.Contains(golist.RootModules, p.Module):
		default:
			t.Errorf("webauthn's closure holds %s", p.ImportPath)
		}
	}
}
