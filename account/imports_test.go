package account_test

import (
	"testing"

	"github.com/cplieger/access/internal/golist"
)

// go help list, -deps: account's non-test closure holds neither engine, so
// an app wiring no sign-in method links none of their parsers.
func TestImportsNoEngine(t *testing.T) {
	t.Parallel()
	for _, p := range golist.Deps(t, ".") {
		if golist.Within(p.ImportPath, webauthnPath) || golist.Within(p.ImportPath, oidcPath) {
			t.Errorf("account's closure holds %s", p.ImportPath)
		}
	}
}
