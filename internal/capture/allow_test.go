package capture

import (
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/cplieger/go/masked/maskedtest"
)

type inner struct{ name string }

type outer struct {
	in   *inner
	list []map[string]inner
	at   time.Time
}

// failures is a testing.TB counting each Fatalf and stopping its goroutine.
type failures struct {
	testing.TB
	got int
}

func (f *failures) Fatalf(string, ...any) { f.got++; panic(f) }

// twoOfOneName returns two distinct struct types reflect.Type.String spells
// alike, "capture.dup".
func twoOfOneName() (a, b reflect.Type) {
	a = func() reflect.Type {
		type dup struct{ name string }
		return reflect.TypeFor[dup]()
	}()
	b = func() reflect.Type {
		type dup struct{ name string }
		return reflect.TypeFor[dup]()
	}()
	return a, b
}

// TestAllow: each name resolves to the one type of that spelling the roots
// reach, and maskedtest.Unmasked takes the entries as reached.
func TestAllow(t *testing.T) {
	t.Parallel()
	roots := []reflect.Type{reflect.TypeFor[*outer]()}
	got := Allow(t, roots, []string{"time.Time"}, []string{"capture.inner.name", "capture.outer.list"})
	wantFields := []maskedtest.Field{
		{In: reflect.TypeFor[inner](), Name: "name"},
		{In: reflect.TypeFor[outer](), Name: "list"},
	}
	if !slices.Equal(got.Fields, wantFields) || !slices.Equal(got.Types, []reflect.Type{reflect.TypeFor[time.Time]()}) {
		t.Errorf("Allow = %+v, want fields %v and time.Time", got, wantFields)
	}
	if found := maskedtest.Unmasked(got, roots...); len(found) > 0 {
		t.Errorf("Unmasked with the resolved entries reported %q", found)
	}
	a, b := twoOfOneName()
	if a == b || a.String() != b.String() {
		t.Fatalf("twoOfOneName = %v, %v, want two types of one spelling", a, b)
	}
	for _, c := range []struct {
		roots         []reflect.Type
		types, fields []string
	}{
		{roots: []reflect.Type{a, b}, fields: []string{"capture.dup.name"}},
		{fields: []string{"capture.absent.name"}},
		{fields: []string{"nodot"}},
		{fields: []string{"*capture.inner.name"}},
		{types: []string{"netip.Addr"}},
	} {
		f := &failures{TB: t}
		func() {
			defer func() { _ = recover() }()
			r := roots
			if c.roots != nil {
				r = c.roots
			}
			Allow(f, r, c.types, c.fields)
		}()
		if f.got != 1 {
			t.Errorf("Allow(%q, %q) failed %d times, want 1", c.types, c.fields, f.got)
		}
	}
}
