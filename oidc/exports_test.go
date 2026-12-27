package oidc_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/cplieger/access/internal/golist"
)

// The Go Programming Language Specification, "Exported identifiers": the
// package's API is its exported package-level names and the exported methods
// of its exported types. It is closed to configuring a provider, building
// it now or in the background, and handing it to Method; Error and Unwrap on a listed error type would be the error
// interface and errors.Unwrap's path, not new API.
func TestExportsAreClosed(t *testing.T) {
	t.Parallel()
	want := []string{
		"Config", "Config.Validate", "ErrConfigInvalid", "LazyProvider", "LazyProvider.Current",
		"LazyProvider.Err", "Method", "NewLazyProvider", "NewProvider", "Provider", "Provider.Issuer",
		"Provider.LogValue",
	}
	got := slices.DeleteFunc(golist.Exported(t, "github.com/cplieger/access/oidc"), func(name string) bool {
		typ, method, isMethod := strings.Cut(name, ".")
		return isMethod && (method == "Error" || method == "Unwrap") && slices.Contains(want, typ)
	})
	for _, name := range got {
		if !slices.Contains(want, name) {
			t.Errorf("exports %s, which the closed list does not name", name)
		}
	}
	for _, name := range want {
		if !slices.Contains(got, name) {
			t.Errorf("does not export %s", name)
		}
	}
}
