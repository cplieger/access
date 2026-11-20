package account_test

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/cplieger/access/account"
)

// sealedBuild builds main.go, holding src, as the module example.com/sealed,
// outside access's import path and requiring access from this tree. It
// answers the go command's output and its error.
func sealedBuild(t *testing.T, src string) (string, error) {
	t.Helper()
	root, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}
	mod, err := os.ReadFile(filepath.Join(root, "go.mod"))
	if err != nil {
		t.Fatal(err)
	}
	_, rest, _ := strings.Cut(string(mod), "\ngo ")
	goLine, _, _ := strings.Cut(rest, "\n")
	sum, err := os.ReadFile(filepath.Join(root, "go.sum"))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	files := map[string]string{
		"go.mod": "module example.com/sealed\n\ngo " + goLine + "\n\nrequire " + accessModule +
			" v0.0.0\n\nreplace " + accessModule + " => " + root + "\n",
		"go.sum":  string(sum),
		"main.go": src,
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.CommandContext(t.Context(), "go", "build", "-o", os.DevNull, ".")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GOWORK=off", "GOFLAGS=-mod=mod", "GOPROXY=off", "GOTOOLCHAIN=local")
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err = cmd.Run()
	return out.String(), err
}

// carrier is one of the aliases an app wires a method with.
type carrier struct {
	name string // as account spells it
	typ  reflect.Type
}

var carriers = []carrier{
	{name: "PasskeyMethod", typ: reflect.TypeFor[account.PasskeyMethod]()},
	{name: "OIDCMethod", typ: reflect.TypeFor[account.OIDCMethod]()},
}

// An app's own module wires each method only through webauthn.Method and
// oidc.Method, and that build succeeds, so each attack's failure is its own.
func TestSealLetsAnAppWire(t *testing.T) {
	t.Parallel()
	out, err := sealedBuild(t, `package main

import (
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/oidc"
	"github.com/cplieger/access/webauthn"
)

func main() {
	_ = account.Config{Passkeys: webauthn.Method(nil), OIDC: oidc.Method(nil)}
	_, _ = account.PasskeyMethod{}, account.OIDCMethod{}
}
`)
	if err != nil {
		t.Fatalf("the app's build failed: %v\n%s", err, out)
	}
}

// go help internal, "Internal Directories", and The Go Programming Language
// Specification, "Composite literals" and "Selectors": a module outside
// access's import path cannot import the carriers' package, name or fill a
// carrier's field, or call a method on it, so it builds no carrier but the
// zero value and the engines' Method results. Each attack is built alone and
// fails with its own message at its own line.
func TestSealRefusesEveryAttack(t *testing.T) {
	t.Parallel()
	type attack struct{ name, body, want string }
	attacks := []attack{{
		name: "import_wiring",
		body: "import \"" + wiringPath + "\"\n\nfunc main() { _ = wiring.NewPasskeys(nil) }\n",
		want: "use of internal package " + wiringPath + " not allowed",
	}}
	for _, c := range carriers {
		use := "import \"" + accessModule + "/account\"\n\nfunc main() {\n\tvar m account." + c.name + "\n"
		nils := strings.TrimSuffix(strings.Repeat("nil, ", c.typ.NumField()), ", ")
		attacks = append(attacks,
			attack{name: c.name + "_positional", body: use + "\tm = account." + c.name + "{" + nils + "}\n\t_ = m\n}\n", want: "unexported field"},
			attack{name: c.name + "_method", body: use + "\tm.Resolve()\n}\n", want: "has no field or method Resolve"},
		)
		for sf := range c.typ.Fields() {
			f := sf.Name
			attacks = append(attacks,
				attack{name: c.name + "_keyed_" + f, body: use + "\tm = account." + c.name + "{" + f + ": nil}\n\t_ = m\n}\n", want: "unexported field"},
				attack{name: c.name + "_selector_" + f, body: use + "\t_ = m." + f + "\n}\n", want: "unexported field"},
			)
		}
	}
	for _, a := range attacks {
		t.Run(a.name, func(t *testing.T) {
			t.Parallel()
			out, err := sealedBuild(t, "package main\n\n"+a.body)
			if err == nil {
				t.Fatalf("the attack built:\n%s", a.body)
			}
			for line := range strings.SplitSeq(out, "\n") {
				if strings.Contains(line, "main.go:") && strings.Contains(line, a.want) {
					return
				}
			}
			t.Errorf("the build failed (%v) without %q at main.go:\n%s", err, a.want, out)
		})
	}
}

// reflect, Value.CanSet and Value.Set: a field reached through an unexported
// struct field is not settable, so a carrier's resolver cannot be forged at
// run time either; and neither carrier has a method an app could call.
func TestSealHoldsAtRunTime(t *testing.T) {
	t.Parallel()
	for _, c := range carriers {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			if n := reflect.PointerTo(c.typ).NumMethod(); n != 0 {
				t.Errorf("%s has %d methods, want none", c.name, n)
			}
			for sf, f := range reflect.New(c.typ).Elem().Fields() {
				if f.CanSet() {
					t.Errorf("%s.%s is settable", c.name, sf.Name)
				}
				forged := reflect.MakeFunc(f.Type(), func([]reflect.Value) []reflect.Value {
					var out []reflect.Value
					for typ := range f.Type().Outs() {
						out = append(out, reflect.New(typ).Elem())
					}
					return out
				})
				panicked := func() (msg any) {
					defer func() { msg = recover() }()
					f.Set(forged)
					return nil
				}()
				if s, _ := panicked.(string); !strings.Contains(s, "unexported field") {
					t.Errorf("Set on %s.%s: panic %v, want one naming the unexported field", c.name, sf.Name, panicked)
				}
			}
		})
	}
}
