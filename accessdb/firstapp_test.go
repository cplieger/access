package accessdb_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	_ "github.com/cplieger/access/accessadmin" // for go.sum: the program on the page has it
)

// TestTheSmallAppBuilds compiles the program of docs/first-app.md as it is printed.
func TestTheSmallAppBuilds(t *testing.T) {
	t.Parallel()
	page, err := os.ReadFile("../docs/first-app.md")
	if err != nil {
		t.Fatal(err)
	}
	_, rest, _ := strings.Cut(string(page), "```go\n")
	program, _, found := strings.Cut(rest, "```")
	if !found || !strings.HasPrefix(program, "package main\n") {
		t.Fatalf("the page's first Go block is no program: %.80q", program)
	}
	dir := t.TempDir()
	file := filepath.Join(dir, "main.go")
	if err := os.WriteFile(file, []byte(program), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.CommandContext(t.Context(), "go", "build", "-o", filepath.Join(dir, "app"), file).CombinedOutput(); err != nil {
		t.Errorf("go build: %v\n%s", err, out)
	}
}
