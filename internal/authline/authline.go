// Package authline writes the lines of the app's log about a request that access
// refuses. A sign-in that works, and every change of an account, has its line from
// package account.
package authline

import (
	"context"
	"log/slog"
	"slices"
	"strings"

	"github.com/cplieger/access"
	"github.com/cplieger/access/internal/failreason"
)

// Report writes the line of e, which the route named route sends to an app's Audit.
// A success has none here.
func Report(ctx context.Context, l *slog.Logger, route string, e *access.AuditEvent) {
	area, end := e.Kind, ""
	if i := strings.LastIndexByte(e.Kind, '.'); i >= 0 {
		area, end = e.Kind[:i], e.Kind[i+1:]
	}
	known := e.UserID != 0 || e.KeyID != 0 || e.SessionID != "" || e.Method != ""
	switch end {
	case "pending":
		l.InfoContext(ctx, "auth.sign_in.pending", attrs(route, e, false)...)
	case "failure", "rate_limited", endForbidden:
		switch {
		case known && (end == endForbidden || slices.Contains(forbidden, e.Reason)):
			l.InfoContext(ctx, "auth.request.forbidden", attrs(route, e, true)...)
		case end == endForbidden: // a handler on a route that asks nobody who they are
			refused(ctx, l, "", attrs(route, e, false))
		default:
			refused(ctx, l, area, attrs(route, e, area == "gate"))
		}
	}
}

// endForbidden ends the kind of a gate's refusal of a principal, and is the reason of a
// policy's.
const endForbidden = "forbidden"

// forbidden are the reasons that refuse somebody known what they asked for, and not
// who they are.
var forbidden = []string{"right_required", "person_required", "key_required", endForbidden, "recent_auth_required", failreason.FullSignIn}

func refused(ctx context.Context, l *slog.Logger, area string, attrs []any) {
	switch area {
	case "login", "oidc.callback", "oidc.create", "oidc.admin_link":
		l.InfoContext(ctx, "auth.sign_in.refused", attrs...)
	case "setup":
		l.InfoContext(ctx, "auth.setup.refused", attrs...)
	case "stepup":
		l.InfoContext(ctx, "auth.step_up.refused", attrs...)
	case "gate":
		l.InfoContext(ctx, "auth.credential.refused", attrs...)
	default:
		l.InfoContext(ctx, "auth.request.refused", attrs...)
	}
}

// Credential writes the line of e, a session or an API key that is no good.
func Credential(ctx context.Context, l *slog.Logger, route string, e *access.AuditEvent) {
	refused(ctx, l, "gate", attrs(route, e, true))
}

// Abandoned writes the line of e, a call whose visitor went away before its end. It is
// no refusal, but the try may count against an account, so its address stands there.
func Abandoned(ctx context.Context, l *slog.Logger, route string, e *access.AuditEvent) {
	l.InfoContext(ctx, "auth.request.abandoned", attrs(route, e, false)...)
}

// attrs names an API key by its ID alone. The method stands there only where it is that of
// the credential: a refused sign-in is told by its route, and the session it came with may
// have been made another way.
func attrs(route string, e *access.AuditEvent, method bool) (out []any) {
	add := func(key string, value any, known bool) {
		if known {
			out = append(out, key, value)
		}
	}
	add("reason", word(e.Reason), e.Reason != "")
	add("user_id", e.UserID, e.UserID != 0)
	add("username", e.Username, e.Username != "")                                 // an account's: a name that nobody has never comes here
	add("name_unknown", true, e.UnknownName && e.Reason == "invalid_credentials") // no other reason has looked it up
	add("api_key_id", e.KeyID, e.KeyID != 0)
	add("client_ip", e.IP, e.IP != "")
	add("method", e.Method, method && e.Method != "")
	add("route", route, route != "")
	return out
}

// word is reason where it is one, and else "other": the last guard against outside
// text, such as an error code of a provider. What an app's own hook gives as its reason
// never comes here: the caller puts the code of the refusal in its place.
func word(reason string) string {
	if len(reason) > 64 || strings.ContainsFunc(reason, func(c rune) bool {
		return (c < 'a' || c > 'z') && (c < '0' || c > '9') && !strings.ContainsRune("_.:-", c)
	}) {
		return "other"
	}
	return reason
}
