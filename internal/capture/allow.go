package capture

import (
	"reflect"
	"strings"
	"testing"

	"github.com/cplieger/go/masked/maskedtest"
)

// Allow builds a maskedtest.Allow from names written as reflect.Type.String
// writes them: types ("time.Time") and fields, a struct type, a dot and a
// field name ("account.ticket.next"). Each name resolves to the one type of
// that spelling in roots' type graphs, so a test outside a package can allow
// a field of the package's unexported type. A name no type or two types match
// fails tb, so every entry keeps maskedtest's match by type identity.
func Allow(tb testing.TB, roots []reflect.Type, types, fields []string) maskedtest.Allow {
	tb.Helper()
	byName := graph(roots)
	resolve := func(name string) reflect.Type {
		if found := byName[name]; len(found) == 1 {
			return found[0]
		}
		tb.Fatalf("allow entry %s: %d types of that name in the roots' graphs, want 1", name, len(byName[name]))
		return nil
	}
	var a maskedtest.Allow
	for _, name := range types {
		a.Types = append(a.Types, resolve(name))
	}
	for _, name := range fields {
		typeName, field, ok := strings.CutLast(name, ".")
		if !ok {
			tb.Fatalf("allow entry %s: want a type, a dot and a field name", name)
			return a
		}
		in := resolve(typeName)
		if in.Kind() != reflect.Struct {
			tb.Fatalf("allow entry %s: %s is no struct", name, in)
		}
		a.Fields = append(a.Fields, maskedtest.Field{In: in, Name: field})
	}
	return a
}

// graph returns every type roots reach through struct fields, pointers,
// slices, arrays and maps, by reflect.Type.String.
func graph(roots []reflect.Type) map[string][]reflect.Type {
	byName := map[string][]reflect.Type{}
	seen := map[reflect.Type]bool{}
	queue := append([]reflect.Type(nil), roots...)
	for len(queue) > 0 {
		t := queue[0]
		queue = queue[1:]
		if seen[t] {
			continue
		}
		seen[t] = true
		byName[t.String()] = append(byName[t.String()], t)
		switch t.Kind() {
		case reflect.Struct:
			for f := range t.Fields() {
				queue = append(queue, f.Type)
			}
		case reflect.Pointer, reflect.Slice, reflect.Array:
			queue = append(queue, t.Elem())
		case reflect.Map:
			queue = append(queue, t.Key(), t.Elem())
		default:
		}
	}
	return byName
}
