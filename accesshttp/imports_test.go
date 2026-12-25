package accesshttp

import (
	"slices"
	"testing"

	"github.com/cplieger/access/internal/golist"
)

// go help list, -deps: accesshttp's non-test closure holds neither engine,
// and accesshttp reaches the method carriers only through account.
func TestImportsNoEngine(t *testing.T) {
	t.Parallel()
	const (
		root = "github.com/cplieger/access"
		self = root + "/accesshttp"
	)
	listed := false
	for _, p := range golist.Deps(t, ".") {
		if golist.Within(p.ImportPath, root+"/webauthn") || golist.Within(p.ImportPath, root+"/oidc") {
			t.Errorf("accesshttp's closure holds %s", p.ImportPath)
		}
		if p.ImportPath == self {
			listed = true
			if slices.Contains(p.Imports, root+"/internal/wiring") {
				t.Errorf("accesshttp imports %s/internal/wiring", root)
			}
		}
	}
	if !listed {
		t.Errorf("go list -deps . holds no %s", self)
	}
}
