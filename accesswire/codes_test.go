package accesswire_test

import (
	"fmt"
	"maps"
	"net/http"
	"slices"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesswire"
	"github.com/cplieger/go/core/errcode"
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
		return [][]string{{accesswire.SchemeSession, accesswire.SchemeKey}, {accesswire.SchemeSession}, {accesswire.SchemeKey}}
	}
}

// derivable reports whether httpwire.Derive accepts a, by the rules of
// httpwire.Access's fields.
func derivable(a httpwire.Access) bool {
	switch {
	case a.PersonOnly && a.Class != httpwire.Session,
		a.Class == httpwire.Public && (a.RecentAuth != 0 || a.Passive || a.Scope != ""),
		a.Class == httpwire.Scoped && a.Scope == "":
		return false
	}
	return true
}

func name(a httpwire.Access) string {
	return fmt.Sprintf("class=%d schemes=%v scope=%q recent=%v person=%v passive=%v", a.Class, a.Schemes, a.Scope, a.RecentAuth, a.PersonOnly, a.Passive)
}

// authenticating is what any row that reads a credential can answer:
// access.ErrorFor's codes for an Authenticate error.
var authenticating = []errcode.Code{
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
func wantCodes(a httpwire.Access) []errcode.Code {
	if a.Class == httpwire.Public {
		return nil
	}
	sessions := a.Class != httpwire.Key && slices.Contains(a.Schemes, accesswire.SchemeSession)
	keys := a.Class != httpwire.Session && slices.Contains(a.Schemes, accesswire.SchemeKey)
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
		if a.Scope != "" {
			want = append(want, access.CodeRightRequired)
		}
	case httpwire.Key:
		want = append(want, access.CodeKeyRequired)
		if a.Scope != "" {
			want = append(want, access.CodeRightRequired)
		}
	case httpwire.Scoped:
		want = append(want, access.CodeRightRequired, access.CodeForbidden)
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
// and auth_forbidden for a principal that is neither a session nor a key, in
// access.Codes order, and never the gate's routing or cross-origin refusals, which httpwire and the
// listener answer for an httpwire row.
func TestCodes(t *testing.T) {
	order := access.Codes()
	g := newFixture(t, setup{}).guard
	for _, a := range everyAccess() {
		t.Run(name(a), func(t *testing.T) {
			var want []errcode.Code
			for _, c := range order {
				if slices.Contains(wantCodes(a), c) {
					want = append(want, c)
				}
			}
			if got := g.Codes(a); !slices.Equal(got, want) {
				t.Errorf("Codes = %v, want %v", got, want)
			}
		})
	}
}

// TestSpecsCoverEveryCode holds Specs to Codes: it gives exactly the codes
// some Access answers, each access.CodeSpecs' entry and PreLookup, and httpwire.NewCatalog builds with it.
func TestSpecsCoverEveryCode(t *testing.T) {
	specs := accesswire.Specs()
	builtIn := map[errcode.Code]bool{}
	if c, err := httpwire.NewCatalog(); err != nil {
		t.Fatal(err)
	} else {
		for code := range specs {
			_, builtIn[code] = c.Lookup(code)
		}
	}
	g := newFixture(t, setup{}).guard
	every := map[errcode.Code]bool{}
	for _, a := range append(everyAccess(), accesswire.SetupAccess()) {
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
		want := access.CodeSpecs()[code]
		if code == accesswire.CodeSetupRefused { // accesswire's own
			want.Status, want.NoEffect, want.Remediation = http.StatusForbidden, true, s.Remediation
		}
		switch {
		case s.Status != want.Status || s.Remediation != want.Remediation || s.NoEffect != want.NoEffect && !builtIn[code]:
			t.Errorf("%s: %+v, want access's %+v", code, s, want)
		case !s.PreLookup:
			t.Errorf("%s: not PreLookup, but a guard refuses before anything runs", code)
		case s.RetryAfter != 0 && !s.NoEffect && s.Status != http.StatusTooManyRequests:
			t.Errorf("%s: a wait of %v for a request that may have written something", code, s.RetryAfter)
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
	a := accesswire.Specs()
	clear(a)
	if len(accesswire.Specs()) == 0 {
		t.Error("clearing one Specs map emptied the next")
	}
}

// TestCodesOfReaders: httpwire asks for the codes of an event's Readers too,
// which name no scheme, so a misspelt right there stops the start.
func TestCodesOfReaders(t *testing.T) {
	t.Parallel()
	f := newFixture(t, setup{})
	for _, class := range []httpwire.Class{httpwire.Session, httpwire.Key, httpwire.Scoped} {
		f.guard.Codes(httpwire.Access{Class: class, Scope: rightRead})
	}
	defer func() {
		if r := recover(); r == nil {
			t.Error("a right that is not in the list passed")
		}
	}()
	f.guard.Codes(httpwire.Access{Class: httpwire.Scoped, Scope: "raed"})
}
