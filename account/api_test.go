package account_test

import (
	"go/types"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/cplieger/access/internal/golist"
)

const wiringPath = accessModule + "/internal/wiring"

// carrierNames are the wiring types account may name: the targets of
// PasskeyMethod and OIDCMethod.
var carrierNames = []string{"Passkeys", "OIDC"}

// apiReports walks pkg's exported API with go/types and reports each wiring
// type on it other than the carriers, and each access.OIDCIdentity a caller
// hands pkg, sorted. A value is handed in when it is a parameter of one of
// pkg's functions or methods, a field of one, a result of a func or of an
// interface method the caller supplies that way, or a parameter of a func
// pkg answers; the walk follows types declared in pkg, wiring and root, not
// access.User, which pkg re-reads from its store, and not the store
// interfaces, which the caller implements for pkg to call.
func apiReports(pkg *types.Package) []string {
	w := &apiWalk{pkg: pkg, stores: storeInterfaces(pkg), entered: map[*types.Named]bool{}}
	for _, name := range pkg.Scope().Names() {
		obj := pkg.Scope().Lookup(name)
		if !obj.Exported() {
			continue
		}
		tn, isType := obj.(*types.TypeName)
		named, isNamed := obj.Type().(*types.Named)
		switch {
		case !isType:
			w.wiring(name, obj.Type())
			if _, isFunc := obj.(*types.Func); isFunc {
				w.handIn(name, obj.Type(), false, map[handInKey]bool{})
			}
		case tn.IsAlias() || !isNamed:
			w.wiring(name, obj.Type())
		default:
			w.enter(name, named)
			if types.IsInterface(named) {
				continue
			}
			for m := range types.NewMethodSet(types.NewPointer(named)).Methods() {
				if m.Obj().Exported() {
					w.handIn(name+"."+m.Obj().Name(), m.Type(), false, map[handInKey]bool{})
				}
			}
		}
	}
	slices.Sort(w.reports)
	return slices.Compact(w.reports)
}

type apiWalk struct {
	pkg     *types.Package
	stores  map[*types.Named]bool
	entered map[*types.Named]bool // named types the wiring rule has walked
	reports []string
}

// handInKey is a named type reached in one direction: a type a caller hands
// in and one the package hands out are walked apart.
type handInKey struct {
	named *types.Named
	in    bool
}

// storeInterfaces answers pkg's Store, the Tx its Update and View hand in,
// and every interface either embeds.
func storeInterfaces(pkg *types.Package) map[*types.Named]bool {
	stores := map[*types.Named]bool{}
	var add func(types.Type)
	add = func(t types.Type) {
		named, isNamed := types.Unalias(t).(*types.Named)
		iface, isIface := t.Underlying().(*types.Interface)
		if !isNamed || !isIface || stores[named] {
			return
		}
		stores[named] = true
		for e := range iface.EmbeddedTypes() {
			add(e)
		}
	}
	for _, name := range []string{"Store", "Tx"} {
		if obj := pkg.Scope().Lookup(name); obj != nil {
			add(obj.Type())
		}
	}
	return stores
}

func (w *apiWalk) report(where, what string) { w.reports = append(w.reports, where+": "+what) }

// enter walks a named type's declaration and exported methods for the
// wiring rule, once.
func (w *apiWalk) enter(where string, named *types.Named) {
	w.entered[named] = true
	w.wiring(where, named.Underlying())
	if types.IsInterface(named) {
		return
	}
	for m := range types.NewMethodSet(types.NewPointer(named)).Methods() {
		if m.Obj().Exported() {
			w.wiring(where+"."+m.Obj().Name(), m.Type())
		}
	}
}

// wiring reports each wiring type but the carriers in t, entering the named
// types declared in access that the walk does not reach by name: pkg's
// unexported ones and every other access package's.
func (w *apiWalk) wiring(where string, t types.Type) {
	switch t := types.Unalias(t).(type) {
	case *types.Named:
		obj := t.Obj()
		switch {
		case obj.Pkg() == nil, w.entered[t]:
		case obj.Pkg().Path() == wiringPath:
			if !slices.Contains(carrierNames, obj.Name()) {
				w.report(where, "names wiring."+obj.Name())
			}
		case golist.Within(obj.Pkg().Path(), accessModule) && (obj.Pkg() != w.pkg || !obj.Exported()):
			w.enter(where, t)
		}
		for arg := range t.TypeArgs().Types() {
			w.wiring(where, arg)
		}
	case *types.Pointer:
		w.wiring(where, t.Elem())
	case *types.Slice:
		w.wiring(where+"[]", t.Elem())
	case *types.Array:
		w.wiring(where+"[]", t.Elem())
	case *types.Chan:
		w.wiring(where, t.Elem())
	case *types.Map:
		w.wiring(where+"[key]", t.Key())
		w.wiring(where+"[]", t.Elem())
	case *types.Signature:
		for i := range t.Params().Len() {
			w.wiring(where+" parameter "+strconv.Itoa(i), t.Params().At(i).Type())
		}
		for i := range t.Results().Len() {
			w.wiring(where+" result "+strconv.Itoa(i), t.Results().At(i).Type())
		}
	case *types.Struct:
		for f := range t.Fields() {
			if f.Exported() || f.Embedded() {
				w.wiring(where+"."+f.Name(), f.Type())
			}
		}
	case *types.Interface:
		for m := range t.Methods() {
			if m.Exported() {
				w.wiring(where+"."+m.Name(), m.Type())
			}
		}
	}
}

// handIn reports each access.OIDCIdentity in t that flows from the caller
// into pkg: in says which way t's value flows, and a func's or interface
// method's parameters flow the other way.
func (w *apiWalk) handIn(where string, t types.Type, in bool, seen map[handInKey]bool) {
	switch t := types.Unalias(t).(type) {
	case *types.Named:
		obj, key := t.Obj(), handInKey{named: t, in: in}
		switch {
		case obj.Pkg() == nil, w.stores[t], seen[key]:
			return
		case obj.Pkg().Path() == accessModule && obj.Name() == "OIDCIdentity":
			if in {
				w.report(where, "hands in access.OIDCIdentity")
			}
			return
		case obj.Pkg().Path() == accessModule && obj.Name() == "User":
			return
		case obj.Pkg() != w.pkg && obj.Pkg().Path() != accessModule && obj.Pkg().Path() != wiringPath:
			return
		}
		seen[key] = true
		w.handIn(where, t.Underlying(), in, seen)
	case *types.Pointer:
		w.handIn(where, t.Elem(), in, seen)
	case *types.Slice:
		w.handIn(where+"[]", t.Elem(), in, seen)
	case *types.Array:
		w.handIn(where+"[]", t.Elem(), in, seen)
	case *types.Chan:
		w.handIn(where, t.Elem(), in, seen)
	case *types.Map:
		w.handIn(where+"[key]", t.Key(), in, seen)
		w.handIn(where+"[]", t.Elem(), in, seen)
	case *types.Signature:
		for i := range t.Params().Len() {
			w.handIn(where+" parameter "+strconv.Itoa(i), t.Params().At(i).Type(), !in, seen)
		}
		for i := range t.Results().Len() {
			w.handIn(where+" result "+strconv.Itoa(i), t.Results().At(i).Type(), in, seen)
		}
	case *types.Struct:
		for f := range t.Fields() {
			if f.Exported() || f.Embedded() {
				w.handIn(where+"."+f.Name(), f.Type(), in, seen)
			}
		}
	case *types.Interface:
		for m := range t.Methods() {
			if m.Exported() {
				w.handIn(where+"."+m.Name(), m.Type(), in, seen)
			}
		}
	}
}

// The Go Programming Language Specification, "Function types", "Struct types"
// and "Interface types": the walk reports each case the fixture lists under
// it and none of the others, so it can fail both ways.
func TestAPIWalkReportsItsCases(t *testing.T) {
	t.Parallel()
	got := apiReports(golist.Types(t, "./testdata/apiwalk", accessModule+"/account/testdata/apiwalk"))
	want := []string{
		"Holder.Flow: names wiring.OIDCFlow",
		"Holder.OnClaims parameter 0: names wiring.OIDCClaims",
		"New parameter 0.Lookup result 0: hands in access.OIDCIdentity",
		"ReturnsWiring result 0: names wiring.OIDCFlow",
		"Service.Handler result 0 parameter 0: hands in access.OIDCIdentity",
		"Service.Link parameter 0: hands in access.OIDCIdentity",
		"TakesIdentity parameter 0: hands in access.OIDCIdentity",
		"TakesNested parameter 0.Mid.ID: hands in access.OIDCIdentity",
		"WithResolver parameter 0.Resolve result 0: hands in access.OIDCIdentity",
	}
	for _, r := range got {
		if !slices.Contains(want, r) {
			t.Errorf("reports %q, which the fixture does not list", r)
		}
	}
	for _, r := range want {
		if !slices.Contains(got, r) {
			t.Errorf("does not report %q", r)
		}
	}
}

// The Go Programming Language Specification, "Interface types": the only
// interfaces account exports are the Policy, the store, the first-owner
// hook and the Mailer an app supplies, so no seam joint is an interface an app could
// implement.
func TestAccountExportsNoSeamInterface(t *testing.T) {
	t.Parallel()
	pkg := golist.Types(t, ".", accessModule+"/account")
	stores := storeInterfaces(pkg)
	for _, name := range pkg.Scope().Names() {
		obj := pkg.Scope().Lookup(name)
		if _, isType := obj.(*types.TypeName); !isType || !obj.Exported() || !types.IsInterface(obj.Type()) {
			continue
		}
		if named, _ := types.Unalias(obj.Type()).(*types.Named); name != "Policy" && name != "FirstOwner" && name != "Mailer" && !stores[named] {
			t.Errorf("account exports the interface %s", name)
		}
	}
}

// The Go Programming Language Specification, "Exported identifiers": no
// exported function, method, struct field or func-typed field of account
// names a wiring type but the carriers, and no value a caller hands account
// holds an access.OIDCIdentity, so verified identity enters account only from
// an engine's flow.
func TestAccountAPIHandsInNoIdentity(t *testing.T) {
	t.Parallel()
	if got := apiReports(golist.Types(t, ".", accessModule+"/account")); len(got) > 0 {
		t.Errorf("account's API:\n%s", strings.Join(got, "\n"))
	}
}
