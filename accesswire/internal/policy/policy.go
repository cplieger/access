// Package policy is how an accesswire Guard decides an httpwire row over
// access's gate, one decision accesswiretest's Expect shares.
package policy

import (
	"fmt"
	"net/http"
	"slices"

	"github.com/cplieger/access/gate"
	"github.com/cplieger/go/errcode"
	"github.com/cplieger/go/httpwire"
)

// The scheme names accesswire.SchemeSession and accesswire.SchemeKey export.
const (
	SchemeSession = "session"
	SchemeKey     = "key"
)

// fullSignInActions are the person-only actions that need a recent full
// sign-in: the security standard's rule 4.2 (how anyone signs in, who the
// app believes a client is, where a secret goes) and rule 3.4 (rotating a
// key), as account.Service.RotateAPIKey requires.
var fullSignInActions = []string{"sign_in_methods", "trusted_proxies", "secret_retarget", "key_rotate"}

// FullSignIn reports whether the person-only action needs a recent full
// sign-in, which a step-up by a code alone does not give.
func FullSignIn(action string) bool { return slices.Contains(fullSignInActions, action) }

// maxScopes bounds a scope vocabulary, since a Guard's Shapes answer every
// subset of it for each of a session and a key: 2^n shapes each.
const maxScopes = 12

// Scopes is the scope vocabulary in, sorted. It refuses more than
// maxScopes, a scope outside the code grammar and one listed twice.
func Scopes(in []string) ([]string, error) {
	scopes := slices.Sorted(slices.Values(in))
	if len(scopes) > maxScopes {
		return nil, fmt.Errorf("%d scopes, over %d", len(scopes), maxScopes)
	}
	for i, s := range scopes {
		switch {
		case !errcode.Code(s).Valid():
			return nil, fmt.Errorf("scope %q is outside the code grammar", s)
		case i > 0 && scopes[i-1] == s:
			return nil, fmt.Errorf("scope %q is listed twice", s)
		}
	}
	return scopes, nil
}

// Row is how a Guard decides a row: the gate row that runs first, then
// in Admit the kinds the row takes and, on a Session gate row, Scope.
type Row struct {
	// Scope is the Scope every principal admitted holds: the gate's own on
	// a Key or Scoped gate row, Allow's in Admit on a Session gate row,
	// whose class takes none.
	Scope string
	Gate  gate.Route
	// Sessions and Keys report whether a session and a key may be
	// admitted: the row's class takes it and its Schemes name its scheme
	// or name none.
	Sessions, Keys bool
}

// RowOf is how a Guard decides a row with Access a, false for a Public
// row, which reads no credential. The gate class follows the kinds the
// row takes: a Scoped row naming one scheme is a Session or Key gate row,
// and a row taking no key is a Session gate row, so the gate refuses a key
// there before it records the key's use.
func RowOf(a httpwire.Access) (Row, bool) {
	if a.Class == httpwire.Public {
		return Row{}, false
	}
	// Every served row names a scheme, but httpwire.Derive asks the guard's
	// codes for a row's PersonActions with an Access naming none.
	every := len(a.Schemes) == 0
	// A GET gate row, so the gate makes none of its own cross-origin check
	// and a Guard makes none: an app's httpserver gate checks a write that
	// carries the session cookie, and docs/accesswire.md names the writes no
	// layer checks.
	row := Row{
		Scope:    a.Scope,
		Gate:     gate.Route{Name: "row", Method: http.MethodGet, Path: "/{$}", Scope: a.Scope, Passive: a.Passive},
		Sessions: a.Class != httpwire.Key && (every || slices.Contains(a.Schemes, SchemeSession)),
		Keys:     a.Class != httpwire.Session && (every || slices.Contains(a.Schemes, SchemeKey)),
	}
	switch {
	case row.Sessions && row.Keys:
		row.Gate.Class = gate.Scoped
	case row.Keys:
		row.Gate.Class = gate.Key
	default:
		row.Gate.Class, row.Gate.Scope = gate.Session, ""
	}
	return row, true
}
