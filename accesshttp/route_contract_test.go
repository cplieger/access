package accesshttp

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/cplieger/access"
)

// expectationsConfig is the configuration testdata/route-expectations.json
// is read under: every key scope set, so every scoped route shows its key
// class.
var expectationsConfig = DescriptorConfig{
	Prefix: "/api/auth", OIDCPrefix: "/auth/oidc",
	AdminScope: "admin", ManageUsersScope: "manage_users", CreateKeysScope: "create_keys",
}

// routeFaults is what d leaves undescribed: a generator writing an API
// reference from Descriptors needs each of these.
func routeFaults(d *Descriptor) []string {
	var faults []string
	if d.Class == "" || d.Kind == "" || d.Doc == "" {
		faults = append(faults, "no class, kind or doc")
	}
	codes := make([]access.Code, len(d.Answers))
	for i, a := range d.Answers {
		codes[i] = a.Code
		if len(a.Reasons) == 0 && !a.Open {
			faults = append(faults, fmt.Sprintf("%s has no reason and is not open", a.Code))
		}
	}
	if !slices.Equal(codes, d.Codes) {
		faults = append(faults, fmt.Sprintf("Answers' codes %v are not Codes %v", codes, d.Codes))
	}
	var wildcards []string
	for seg := range strings.SplitSeq(d.Path, "/") {
		if name, ok := strings.CutPrefix(seg, "{"); ok {
			wildcards = append(wildcards, strings.TrimSuffix(name, "}"))
		}
	}
	var params []string
	for _, p := range d.Params {
		params = append(params, p.Name)
		if p.Type != ParamInteger && p.Type != ParamSessionID && p.Type != ParamInviteID {
			faults = append(faults, fmt.Sprintf("parameter %s has type %q", p.Name, p.Type))
		}
	}
	if !slices.Equal(params, wildcards) {
		faults = append(faults, fmt.Sprintf("Params %v, path wildcards %v", params, wildcards))
	}
	// RFC 9110 §9.2.2: GET is safe, so only a write has a resend to state.
	if (d.Resend == "") != (d.Method == http.MethodGet) {
		faults = append(faults, fmt.Sprintf("%s states resend class %q", d.Method, d.Resend))
	}
	if strings.Contains(d.Path, "passkey") && strings.HasSuffix(d.Path, "/finish") && d.Request == nil {
		faults = append(faults, "a passkey finish names no credential JSON")
	}
	if d.PersonOnly != (d.Class == ClassSession || d.Class == ClassRecentAuth) {
		faults = append(faults, fmt.Sprintf("PersonOnly %t under class %s", d.PersonOnly, d.Class))
	}
	if (len(d.Markers) > 0) != (d.Kind == KindRedirect && !d.WellKnown) {
		faults = append(faults, fmt.Sprintf("Markers %v on a %s route", d.Markers, d.Kind))
	}
	return faults
}

// TestEveryRouteDescribed: every route states its access level, its codes
// with their reasons, its path parameters' types, its request body and,
// for a write, what a resend does.
func TestEveryRouteDescribed(t *testing.T) {
	t.Parallel()
	for _, dc := range scopeConfigs {
		for _, d := range Descriptors(dc) {
			for _, f := range routeFaults(&d) {
				t.Errorf("%s: %s", d.Name, f)
			}
		}
	}
	t.Run("a_planted_gap_fails", func(t *testing.T) {
		d := specNamed(t, "authKeyRename").descriptor(&expectationsConfig)
		d.Resend, d.Params = "", nil
		if got := routeFaults(&d); len(got) != 2 {
			t.Errorf("faults %q, want the resend class and the parameter", got)
		}
	})
}

// routeExpectation is one row of testdata/route-expectations.json.
type routeExpectation struct {
	Name       string      `json:"name"`
	Class      Class       `json:"class"`
	Scope      string      `json:"scope"`
	Resend     ResendClass `json:"resend"`
	PersonOnly bool        `json:"person_only"`
}

// TestRouteExpectations holds every route's access level and resend class
// to testdata/route-expectations.json, a file a person edits: no updater
// writes it, so a new route or a changed row fails until someone reviews it.
func TestRouteExpectations(t *testing.T) {
	t.Parallel()
	b, err := os.ReadFile("testdata/route-expectations.json")
	if err != nil {
		t.Fatal(err)
	}
	var rows []routeExpectation
	if err := json.Unmarshal(b, &rows); err != nil {
		t.Fatal(err)
	}
	want := map[string]routeExpectation{}
	for i, r := range rows {
		if i > 0 && rows[i-1].Name >= r.Name {
			t.Errorf("row %s is not after %s: keep the file sorted by name", r.Name, rows[i-1].Name)
		}
		want[r.Name] = r
	}
	for _, d := range Descriptors(expectationsConfig) {
		w, ok := want[d.Name]
		if !ok {
			t.Errorf("%s: no row in testdata/route-expectations.json; add one after reviewing its class, scope, person_only and resend", d.Name)
			continue
		}
		delete(want, d.Name)
		got := routeExpectation{Name: d.Name, Class: d.Class, Scope: d.Scope, Resend: d.Resend, PersonOnly: d.PersonOnly}
		for field, pair := range map[string][2]any{
			"class": {got.Class, w.Class}, "scope": {got.Scope, w.Scope},
			"resend": {got.Resend, w.Resend}, "person_only": {got.PersonOnly, w.PersonOnly},
		} {
			if pair[0] != pair[1] {
				t.Errorf("%s %s = %v, the reviewed file says %v", d.Name, field, pair[0], pair[1])
			}
		}
	}
	for name := range want {
		t.Errorf("%s: a row for no route", name)
	}
}

// TestDescriptorAnswersReasons: a route's Answers carry each reason its
// operation can refuse with. A chosen password is refused for every
// PasswordRejection but the admin code one, which only the password an
// admin code's set-credential step sets can be, and unchanged, which only
// a change can be.
func TestDescriptorAnswersReasons(t *testing.T) {
	t.Parallel()
	reasonsOf := func(name string, code access.Code) []string {
		for _, a := range specNamed(t, name).descriptor(&expectationsConfig).Answers {
			if a.Code == code {
				return a.Reasons
			}
		}
		return nil
	}
	var chosen []string
	for _, r := range access.PasswordRejections() {
		if r != access.PasswordIsAdminCode && r != access.PasswordUnchanged {
			chosen = append(chosen, string(r))
		}
	}
	also := func(rs ...access.PasswordRejection) []string {
		out := slices.Clone(chosen)
		for _, r := range rs {
			out = append(out, string(r))
		}
		slices.Sort(out)
		return out
	}
	slices.Sort(chosen)
	for _, c := range []struct {
		route string
		code  access.Code
		want  []string
	}{
		{"authPasswordSet", access.CodePasswordRejected, also(access.PasswordUnchanged)},
		{"authRegisterPassword", access.CodePasswordRejected, chosen},
		{"authLoginSetPassword", access.CodePasswordRejected, also(access.PasswordIsAdminCode)},
	} {
		if got := reasonsOf(c.route, c.code); !slices.Equal(got, c.want) {
			t.Errorf("%s %s reasons %q, want %q", c.route, c.code, got, c.want)
		}
	}
	// A password change names its current password unless none is set.
	if got := reasonsOf("authPasswordSet", access.CodeInvalidBody); !slices.Contains(got, ReasonCurrentPasswordRequired) {
		t.Errorf("authPasswordSet invalid_body reasons %q lack %s", got, ReasonCurrentPasswordRequired)
	}
}

// engineFree reports whether typ, and every type it holds, is the standard
// library's or access's own outside its two engines.
func engineFree(typ reflect.Type, seen map[reflect.Type]bool) (bad reflect.Type) {
	for typ.Kind() == reflect.Pointer || typ.Kind() == reflect.Slice || typ.Kind() == reflect.Array || typ.Kind() == reflect.Map {
		typ = typ.Elem()
	}
	if seen[typ] {
		return nil
	}
	seen[typ] = true
	const root = "github.com/cplieger/access"
	pkg := typ.PkgPath()
	first, _, _ := strings.Cut(pkg, "/")
	switch {
	case pkg == "" || !strings.Contains(first, "."):
	case pkg == root, pkg == root+"/accesshttp", pkg == root+"/account":
	default:
		return typ
	}
	if typ.Kind() == reflect.Struct {
		for f := range typ.Fields() {
			if bad := engineFree(f.Type, seen); bad != nil {
				return bad
			}
		}
	}
	return nil
}

// TestDescriptorTypesNoEngine: every type a Descriptor names, at any depth,
// is the standard library's or access's own, so a generator reading
// Descriptors depends on neither engine's types.
func TestDescriptorTypesNoEngine(t *testing.T) {
	t.Parallel()
	seen := map[reflect.Type]bool{}
	for _, d := range Descriptors(expectationsConfig) {
		for _, typ := range []reflect.Type{d.Request, d.Query, d.Response} {
			if typ == nil {
				continue
			}
			if bad := engineFree(typ, seen); bad != nil {
				t.Errorf("%s names %s from %s", d.Name, bad, bad.PkgPath())
			}
		}
	}
}
