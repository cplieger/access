// Package authline writes the lines of the app's log about a request that access
// refuses. A sign-in that works, and every change of an account, has its line from
// package account.
package authline

import (
	"context"
	"log/slog"
	"strings"

	"github.com/cplieger/access"
)

// Report writes the line of e, which the route named route sends to an app's Audit.
// A success has none here.
func Report(ctx context.Context, l *slog.Logger, route string, e *access.AuditEvent) {
	area, end := e.Kind, ""
	if i := strings.LastIndexByte(e.Kind, '.'); i >= 0 {
		area, end = e.Kind[:i], e.Kind[i+1:]
	}
	switch end {
	case "pending":
		l.InfoContext(ctx, "auth.sign_in.pending", attrs(route, e)...)
	case "forbidden":
		l.InfoContext(ctx, "auth.request.forbidden", attrs(route, e)...)
	case "failure", "rate_limited":
		refused(ctx, l, area, attrs(route, e))
	}
}

func refused(ctx context.Context, l *slog.Logger, area string, attrs []any) {
	switch area {
	case "login":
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
	refused(ctx, l, "gate", attrs(route, e))
}

// attrs names people and API keys by their IDs alone.
func attrs(route string, e *access.AuditEvent) (out []any) {
	add := func(key string, value any, known bool) {
		if known {
			out = append(out, key, value)
		}
	}
	add("reason", e.Reason, e.Reason != "")
	add("user_id", e.UserID, e.UserID != 0)
	add("name_unknown", true, e.UnknownName)
	add("api_key_id", e.KeyID, e.KeyID != 0)
	add("client_ip", e.IP, e.IP != "")
	add("method", e.Method, e.Method != "")
	add("route", route, route != "")
	return out
}
