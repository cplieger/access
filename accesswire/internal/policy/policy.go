// Package policy is how an accesswire Guard decides an httpwire row over
// access's gate, one decision accesswiretest's Expect shares.
package policy

import (
	"net/http"
	"slices"

	"github.com/cplieger/access"
	"github.com/cplieger/access/gate"
	"github.com/cplieger/go/httpwire"
)

// The scheme names accesswire.SchemeSession and accesswire.SchemeKey export.
const (
	SchemeSession = "session"
	SchemeKey     = "key"
	SchemeSetup   = "setup"
)

// fullSignInActions are the person-only actions that need a recent full
// sign-in: the security standard's rule 4.2 (how anyone signs in, who the
// app believes a client is, where a secret goes), rule 3.4 (rotating a key, as
// account.Service.RotateAPIKey requires) and rule 8.4 (a save that deletes
// backups, as storewire's backupapi names it).
var fullSignInActions = []string{"sign_in_methods", "trusted_proxies", "secret_retarget", "key_rotate", "keep_fewer_backups"}

// FullSignIn reports whether the person-only action needs a recent full
// sign-in, which a step-up by a code alone does not give.
func FullSignIn(action string) bool { return slices.Contains(fullSignInActions, action) }

// ActionRight is the right an action takes in place of a person alone: an API key
// that has it may take the action, and a session without it may not. Empty is an
// action of people alone.
func ActionRight(action string) string {
	switch action {
	case "sign_in_methods", "trusted_proxies", "secret_retarget":
		return access.RightSignIn
	case "keep_fewer_backups":
		return access.RightBackups
	}
	return ""
}

// Row is how a Guard decides a row: the gate row that runs first, whose Right
// is the row's Scope, then in Admit the kinds the row takes.
type Row struct {
	Gate gate.Route
	// Sessions and Keys report whether a session and a key may be
	// admitted: the row's class takes it and its Schemes name its scheme
	// or name none.
	Sessions, Keys bool
}

// IsSetup reports whether a names the setup code, which a row takes alone.
func IsSetup(a httpwire.Access) bool { return slices.Contains(a.Schemes, SchemeSetup) }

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
		Gate:     gate.Route{Name: "row", Method: http.MethodGet, Path: "/{$}", Right: a.Scope, Passive: a.Passive},
		Sessions: a.Class != httpwire.Key && (every || slices.Contains(a.Schemes, SchemeSession)),
		Keys:     a.Class != httpwire.Session && (every || slices.Contains(a.Schemes, SchemeKey)),
	}
	switch {
	case row.Sessions && row.Keys:
		row.Gate.Class = gate.Either
	case row.Keys:
		row.Gate.Class = gate.Key
	default:
		row.Gate.Class = gate.Session
	}
	return row, true
}
