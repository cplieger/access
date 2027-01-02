package access_test

import (
	"testing"

	"github.com/cplieger/go/core/slogx/lognames"
)

// Every line has a name that stands in the guide, and its sentence in detail.
func TestLogNames(t *testing.T) {
	t.Parallel()
	lognames.Check(t, ".", "docs/log-lines.md")
}
