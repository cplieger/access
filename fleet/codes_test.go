package fleet_test

import (
	"fmt"
	"maps"
	"slices"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/fleet"
	"github.com/cplieger/go/errcode"
	"github.com/cplieger/go/httpwire"
)

// everyAccess is every Access httpwire.Derive accepts, up to the scope's
// value, with each set of the Guard's schemes a class may name.
func everyAccess() []httpwire.Access {
	var out []httpwire.Access
	for _, class := range []httpwire.Class{httpwire.Public, httpwire.Session, httpwire.Key, httpwire.Scoped} {
		for _, schemes := range schemeSets(class) {
			for _, scope := range []string{"", "read"} {
				for _, recent := range []httpwire.Recency{0, httpwire.RecentStepUp, httpwire.RecentFullSignIn} {
					for flags := range 4 {
						a := httpwire.Access{Class: class, Schemes: schemes, Scope: scope, RecentAuth: recent, PersonOnly: flags&1 != 0, Passive: flags&2 != 0}
						if derivable(a) {
							out = append(out, a)
						}
					}
				}
			}
		}
	}
	return out
}

func schemeSets(class httpwire.Class) [][]string {
	switch class {
	case httpwire.Public:
		return [][]string{nil}
	default:
		return [][]string{{fleet.SchemeSession, fleet.SchemeKey}, {fleet.SchemeSession}, {fleet.SchemeKey}}
	}
}

// derivable reports whether httpwire.Derive accepts a, by the rules of
// httpwire.Access's fields.
func derivable(a httpwire.Access) bool {
	switch {
	case a.PersonOnly && a.Class != httpwire.Session,
		a.Class == httpwire.Public && (a.RecentAuth != 0 || a.Passive || a.Scope != ""),
		a.Class == httpwire.Scoped && a.Scope == "",
		a.Class == httpwire.Session && !a.PersonOnly && a.Scope != "":
		return false
	}
	return true
}

func name(a httpwire.Access) string {
	return fmt.Sprintf("class=%d schemes=%v scope=%q recent=%v person=%v passive=%v", a.Class, a.Schemes, a.Scope, a.RecentAuth, a.PersonOnly, a.Passive)
}

// authenticating is what any row that reads a credential can answer:
// access.ErrorFor's codes for an Authenticate error.
var authenticating = []access.Code{
	access.CodeAuthRequired, access.CodeSessionExpired, access.CodeInvalidCredentials, access.CodeKeyInvalid,
	access.CodeHTTPSRequired, access.CodeAccountsUnavailable, access.CodeMixedCredentials,
}

// wantCodes is the code set each Access answers, as access's classes give
// it (docs/gate.md "The classes") for the kinds the row takes, those its
// class admits and its Schemes name, since httpwire's binder runs a row
// only on a principal admitted by one of its schemes: a row taking no key
// is decided as a Session row, which refuses a key person_required, a
// Scoped row taking only keys as a Key row, a row refuses a session it
// does not take auth_key_required, and only a row taking a session steps
// one up.
func wantCodes(a httpwire.Access) []access.Code {
	if a.Class == httpwire.Public {
		return nil
	}
	sessions := a.Class != httpwire.Key && slices.Contains(a.Schemes, fleet.SchemeSession)
	keys := a.Class != httpwire.Session && slices.Contains(a.Schemes, fleet.SchemeKey)
	class := a.Class
	switch {
	case !keys:
		class = httpwire.Session
	case class == httpwire.Scoped && !sessions:
		class = httpwire.Key
	}
	want := slices.Clone(authenticating)
	switch class {
	case httpwire.Session:
		want = append(want, access.CodePersonRequired)
		if a.Scope != "" && sessions {
			want = append(want, access.CodeForbidden)
		}
	case httpwire.Key:
		want = append(want, access.CodeKeyRequired)
		if a.Scope != "" {
			want = append(want, access.CodeScopeRequired)
		}
	case httpwire.Scoped:
		want = append(want, access.CodeScopeRequired, access.CodeForbidden)
	default:
	}
	if !sessions && class != httpwire.Key {
		want = append(want, access.CodeKeyRequired)
	}
	if a.RecentAuth != 0 && sessions {
		want = append(want, access.CodeRecentAuthRequired)
	}
	return want
}

// TestCodes holds each Access's code set to its class: the gate's
// refusals for the class deciding the row, the refusal of a kind the row
// does not take, the step-up refusal on a RecentAuth row taking a session
// and auth_forbidden for a session-only row's scope, in access.Codes
// order, and
// never the gate's routing or cross-origin refusals, which httpwire and the
// listener answer for a fleet row.
func TestCodes(t *testing.T) {
	order := access.Codes()
	g := new(fleet.Guard)
	for _, a := range everyAccess() {
		t.Run(name(a), func(t *testing.T) {
			var want []errcode.Code
			for _, c := range order {
				if slices.Contains(wantCodes(a), c) {
					want = append(want, errcode.Code(c))
				}
			}
			if got := g.Codes(a); !slices.Equal(got, want) {
				t.Errorf("Codes = %v, want %v", got, want)
			}
		})
	}
}

// TestSpecsCoverEveryCode holds Specs to Codes: it gives exactly the codes
// some Access answers, each from access's own table, NoEffect and
// PreLookup, and httpwire.NewCatalog builds with it.
func TestSpecsCoverEveryCode(t *testing.T) {
	specs := fleet.Specs()
	g := new(fleet.Guard)
	every := map[errcode.Code]bool{}
	for _, a := range everyAccess() {
		for _, c := range g.Codes(a) {
			every[c] = true
			if _, ok := specs[c]; !ok {
				t.Errorf("%s: code %s is not in Specs", name(a), c)
			}
		}
	}
	if len(every) == 0 {
		t.Fatal("no Access answers a code, so nothing holds Specs")
	}
	if got, want := slices.Sorted(maps.Keys(specs)), slices.Sorted(maps.Keys(every)); !slices.Equal(got, want) {
		t.Errorf("Specs gives %v, want exactly the codes Codes answers, %v", got, want)
	}
	for code, s := range specs {
		e := access.NewError(access.Code(code), "", nil)
		switch {
		case s.Status != access.StatusOf(access.Code(code)):
			t.Errorf("%s: Status %d, want access.StatusOf's %d", code, s.Status, access.StatusOf(access.Code(code)))
		case s.Remediation != e.Detail:
			t.Errorf("%s: Remediation %q, want access's detail %q", code, s.Remediation, e.Detail)
		case s.RetryAfter != e.RetryAfter:
			t.Errorf("%s: RetryAfter %v, want access's %v", code, s.RetryAfter, e.RetryAfter)
		case s.NoEffect == (code == "auth_invalid_credentials") || !s.PreLookup: // a wrong password is counted
			t.Errorf("%s: NoEffect %v PreLookup %v, want both, and no NoEffect for a wrong password alone", code, s.NoEffect, s.PreLookup)
		case s.Detail != nil:
			t.Errorf("%s: Detail %v, want none", code, s.Detail)
		}
	}
	cat, err := httpwire.NewCatalog(specs)
	if err != nil {
		t.Fatalf("NewCatalog(Specs()): %v", err)
	}
	for code := range specs {
		if !cat.PreLookup(code) {
			t.Errorf("%s: the catalog does not flag it PreLookup", code)
		}
	}
}

// TestSpecsIsTheCallersCopy holds Specs to a fresh map per call, so an
// app's edit of one never reaches another catalog.
func TestSpecsIsTheCallersCopy(t *testing.T) {
	a := fleet.Specs()
	clear(a)
	if len(fleet.Specs()) == 0 {
		t.Error("clearing one Specs map emptied the next")
	}
}
