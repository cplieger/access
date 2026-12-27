package webauthn_test

import (
	"slices"
	"testing"

	"github.com/cplieger/access/internal/golist"
)

// go help list, -deps: the engine is a leaf. Its non-test closure holds
// access, access's internal packages, the engine's own subtree, the
// standard library, the modules root access links and go/sealed with its
// own, which internal/wiring's flow sealer brings: no account, accesshttp or
// other engine.
func TestImportsAreALeaf(t *testing.T) {
	t.Parallel()
	const root = "github.com/cplieger/access"
	modules := []string{"github.com/cplieger/go/filesafe", "github.com/cplieger/go/masked", "github.com/cplieger/go/sealed/v2", "golang.org/x/crypto", "golang.org/x/sync", "golang.org/x/sys", "golang.org/x/text"}
	for _, p := range golist.Deps(t, ".") {
		switch {
		case p.Standard, p.ImportPath == root, golist.Within(p.ImportPath, root+"/internal"), golist.Within(p.ImportPath, root+"/webauthn"):
		case slices.Contains(modules, p.Module):
		default:
			t.Errorf("webauthn's closure holds %s", p.ImportPath)
		}
	}
}
