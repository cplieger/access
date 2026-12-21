package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestControlRefusalsEchoNoInput: a control request the fixture refuses
// answers a fixed text naming the member at fault, never a value the
// request sent.
func TestControlRefusalsEchoNoInput(t *testing.T) {
	const canary = "canary-7f3a"
	h, err := newHost(t.Context(), spec{name: "test", policy: multiUser, origin: "http://127.0.0.1:1", rpOrigin: "http://localhost:1"})
	if err != nil {
		t.Fatalf("newHost: %v", err)
	}
	for _, tc := range []struct{ name, method, target, body, want string }{
		{"unknown_policy", http.MethodPost, "/__control/reset", `{"policy":"` + canary + `"}`, "unknown policy"},
		{"unknown_credential_kind", http.MethodPost, "/__control/credential", `{"kind":"` + canary + `","user":"root"}`, "unknown kind"},
		{"unknown_object_kind", http.MethodPost, "/__control/object", `{"kind":"` + canary + `","user":"root"}`, "unknown kind"},
		{"unknown_user", http.MethodPost, "/__control/credential", `{"kind":"session","user":"` + canary + `"}`, "no user"},
		{"unknown_snapshot_user", http.MethodPost, "/__control/snapshot?user=" + canary, "", "no user"},
		{"malformed_body", http.MethodPost, "/__control/user", `{"name":` + canary, "the body"},
		{"mistyped_body", http.MethodPost, "/__control/object", `{"kind":["` + canary + `"]}`, "the body"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			h.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), tc.method, "http://127.0.0.1:1"+tc.target, strings.NewReader(tc.body)))
			got := w.Body.String()
			if w.Code != http.StatusInternalServerError || !strings.Contains(got, tc.want) || strings.Contains(got, canary) {
				t.Errorf("answered %d %q, want 500 naming %q without the request's value", w.Code, got, tc.want)
			}
		})
	}
}
