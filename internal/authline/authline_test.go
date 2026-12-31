package authline_test

import (
	"log/slog"
	"strings"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/internal/authline"
	"github.com/cplieger/access/internal/capture"
)

// TestReport: docs/log-lines.md. The kind and the reason of an event make the name of
// its line, and a success has none.
func TestReport(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, kind, reason, want string
		user                     int64
	}{
		{name: "a wrong password", kind: "login.failure", reason: "invalid_credentials", want: "auth.sign_in.refused"},
		{name: "too many tries", kind: "login.rate_limited", reason: "rate_limited", want: "auth.sign_in.refused"},
		{name: "the login service refuses", kind: "oidc.callback.failure", reason: "provider_error:access_denied", want: "auth.sign_in.refused"},
		{name: "a wrong temporary password at a link", kind: "oidc.admin_link.failure", reason: "invalid_credentials", want: "auth.sign_in.refused"},
		{name: "a wrong setup token", kind: "setup.failure", reason: "setup_token_invalid", want: "auth.setup.refused"},
		{name: "a wrong confirmation", kind: "stepup.failure", reason: "invalid_credentials", user: 7, want: "auth.step_up.refused"},
		{name: "a dead invitation", kind: "invite.accept.failure", reason: "invite_invalid", want: "auth.request.refused"},
		{name: "an API key that ran out", kind: "gate.failure", reason: "key_expired", want: "auth.credential.refused"},
		{name: "no right at a gate row", kind: "gate.forbidden", reason: "right_required", user: 7, want: "auth.request.forbidden"},
		{name: "no right at a route of access", kind: "authAdminUsers.failure", reason: "right_required", user: 7, want: "auth.request.forbidden"},
		{name: "a refusal of nobody", kind: "gate.forbidden", reason: "app_closed", want: "auth.request.refused"},
		{name: "a password that was right", kind: "login.pending", want: "auth.sign_in.pending"},
		{name: "a sign-in", kind: "login.success", user: 7},
		{name: "a new password", kind: "login.credential_set", user: 7},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			logger, rec := capture.New()
			authline.Report(t.Context(), logger, "route", &access.AuditEvent{Kind: tc.kind, Reason: tc.reason, UserID: tc.user, Username: "alice@home", IP: "192.0.2.7"})
			lines := rec.Records("")
			if tc.want == "" {
				if len(lines) != 0 {
					t.Errorf("%d lines, want none: its own line comes from the change", len(lines))
				}
				return
			}
			if len(lines) != 1 || lines[0].Message != tc.want || lines[0].Level != slog.LevelInfo {
				t.Fatalf("lines = %v, want one %s at INFO", lines, tc.want)
			}
			named := ""
			lines[0].Attrs(func(a slog.Attr) bool {
				if a.Key == "username" {
					named = a.Value.String()
				}
				return true
			})
			if named != "alice@home" {
				t.Errorf("username = %q, want the account's", named)
			}
		})
	}
}

// TestWhatALineLeavesOut: what an app's hook says is written only where it is a word,
// and a name is called unknown only where somebody looked it up.
func TestWhatALineLeavesOut(t *testing.T) {
	t.Parallel()
	fields := func(e access.AuditEvent) map[string]string {
		logger, rec := capture.New()
		authline.Report(t.Context(), logger, "", &e)
		out := map[string]string{}
		rec.Records("")[0].Attrs(func(a slog.Attr) bool { out[a.Key] = a.Value.String(); return true })
		return out
	}
	for _, said := range []string{"upstream said: token abc is wrong", "Closed", "line\nbreak", strings.Repeat("a", 65)} {
		if got := fields(access.AuditEvent{Kind: "login.failure", Reason: said})["reason"]; got != "other" {
			t.Errorf("reason %q is written as %q, want other", said, got)
		}
	}
	if got := fields(access.AuditEvent{Kind: "login.rate_limited", Reason: "rate_limited", UnknownName: true}); got["name_unknown"] != "" {
		t.Error("a name nobody looked up is called unknown")
	}
	if got := fields(access.AuditEvent{Kind: "stepup.failure", Reason: "invalid_credentials", UserID: 7, Method: access.MethodPasskey}); got["method"] != "" {
		t.Errorf("a wrong password is called %q, the way of the session before it", got["method"])
	}
	if got := fields(access.AuditEvent{Kind: "gate.failure", Reason: "key_expired", KeyID: 3, Method: access.MethodAPIKey}); got["method"] != string(access.MethodAPIKey) || got["api_key_id"] != "3" {
		t.Errorf("a dead API key = %v, want its method and its number", got)
	}
}
