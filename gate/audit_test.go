package gate_test

import (
	"cmp"
	"context"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/gate"
	"github.com/cplieger/go/core/errcode"
)

// auditLog records the events a gate's Audit hook receives.
type auditLog struct {
	mu     sync.Mutex
	events []access.AuditEvent
}

func (l *auditLog) record(_ *http.Request, e access.AuditEvent) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.events = append(l.events, e)
}

func (l *auditLog) all() []access.AuditEvent {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.events)
}

// httptest.NewRequest's RemoteAddr, which the default ClientAddr reads.
const testIP = "192.0.2.1"

// TestAudit: one audit event per refusal of a presented credential, with
// its kind, reason and fields, and none for a request with no credential, a
// 503, an admitted request, a route miss or a cross-origin refusal, which
// the standard's rule 10.5 leaves to the request log.
func TestAudit(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	failure := func(reason string, method access.Method, keyID int64) *access.AuditEvent {
		return &access.AuditEvent{Kind: "gate.failure", Reason: reason, Method: method, KeyID: keyID, IP: testIP}
	}
	forbidden := func(reason string, method access.Method, userID, keyID int64) *access.AuditEvent {
		name := map[int64]string{f.userID: "alice", 900: "agent"}[userID]
		return &access.AuditEvent{Kind: "gate.forbidden", Reason: reason, Method: method, UserID: userID, Username: name, KeyID: keyID, IP: testIP}
	}
	// Standard rule 10.5: a refused session is named by its ID too.
	inSession := func(e *access.AuditEvent) *access.AuditEvent {
		e.SessionID = "full"
		return e
	}
	for _, tc := range []struct {
		want   *access.AuditEvent
		name   string
		method string
		path   string
		creds  []cred
		bypass bool
	}{
		{name: "key_unknown", path: "/key", creds: []cred{unknownKey}, want: failure("key_unknown", access.MethodAPIKey, 0)},
		{name: "key_expired", path: "/key", creds: []cred{expiredKey}, want: failure("key_expired", access.MethodAPIKey, f.keyExpiredID)},
		{name: "key_retired", path: "/key", creds: []cred{retiredKey}, want: failure("key_retired", access.MethodAPIKey, f.keyRetiredID)},
		{name: "key_account_disabled", path: "/key", creds: []cred{disabledKey}, want: failure("account_disabled", access.MethodAPIKey, f.keyDisabledID)},
		{name: "session_expired", path: "/sess", creds: []cred{expiredCred}, want: failure("session_expired", "", 0)},
		{name: "session_unknown", path: "/sess", creds: []cred{goneCred}, want: failure("session_unknown", "", 0)},
		{name: "session_account_disabled", path: "/sess", creds: []cred{disabledCred}, want: failure("account_disabled", "", 0)},
		{name: "credential_invalid", path: "/scoped", creds: []cred{withAgent("bad")}, want: failure("credential_invalid", agentMethod, 0)},
		{name: "person_required", path: "/sess", creds: []cred{keyReadCred}, want: forbidden("person_required", access.MethodAPIKey, f.userID, f.keyID)},
		{name: "key_required", path: "/key", creds: []cred{sessionCred}, want: inSession(forbidden("key_required", "", f.userID, 0))},
		{name: "key_required_agent", path: "/key", creds: []cred{agentCred}, want: forbidden("key_required", agentMethod, 900, 0)},
		{name: "key_required_bypass", path: "/key", bypass: true, want: forbidden("key_required", access.MethodBypass, 0, 0)},
		{name: "right_required", path: "/key/read", creds: []cred{keyNoneCred}, want: forbidden("right_required", access.MethodAPIKey, f.userID, f.keyNoneID)},
		{name: "right_required_agent", path: "/scoped", creds: []cred{agentCred}, want: forbidden("right_required", agentMethod, 900, 0)},
		{name: "none_bypass", path: "/scoped", bypass: true},
		{name: "none_cross_origin", method: http.MethodPost, path: "/sess", creds: []cred{sessionCred, crossSite}},
		{name: "none_cross_origin_neither_header", method: http.MethodPost, path: "/scoped", creds: []cred{sessionCred, nonBrowser}},
		{name: "none_mixed_credentials", path: "/key", creds: []cred{sessionCred, keyReadCred}},
		{name: "none_no_credential", path: "/sess", creds: []cred{noCred}},
		{name: "none_store_down", path: "/sess", creds: []cred{withAgent("down")}},
		{name: "none_https_required", path: "/sess", creds: []cred{withAgent("clear")}},
		{name: "none_unmapped", path: "/sess", creds: []cred{withAgent("boom")}},
		{name: "none_admitted", path: "/sess", creds: []cred{sessionCred}},
		{name: "none_public", path: "/pub", creds: []cred{unknownKey}},
		{name: "none_not_found", path: "/nothing", creds: []cred{unknownKey}},
		{name: "none_method_not_allowed", method: http.MethodDelete, path: "/sess", creds: []cred{unknownKey}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			log := &auditLog{}
			authn := f.authn
			if tc.bypass {
				authn = f.bypass
			}
			logs := &syncBuffer{}
			g := mustGate(t, gate.Config{Authenticator: authn, Audit: log.record, Logger: slog.New(slog.NewTextHandler(logs, nil))}, classRoutes, &served{})
			method := cmp.Or(tc.method, http.MethodGet)
			a := do(t, f, g, method, tc.path, tc.creds...)
			got := log.all()
			if tc.want == nil {
				if len(got) != 0 {
					t.Errorf("%s %s = %d %q, audit %+v, want no event", method, tc.path, a.status, a.code, got)
				}
				if out := logs.String(); strings.Contains(out, "msg=auth.") {
					t.Errorf("the log says %q, want no line where Audit gets no event", out)
				}
				return
			}
			if len(got) != 1 || got[0] != *tc.want {
				t.Errorf("%s %s = %d %q, audit %+v, want [%+v]", method, tc.path, a.status, a.code, got, *tc.want)
			}
			name := map[string]string{"gate.failure": "auth.credential.refused", "gate.forbidden": "auth.request.forbidden"}[tc.want.Kind]
			want := fmt.Sprintf("level=INFO msg=%s reason=%s ", name, tc.want.Reason)
			if out := logs.String(); strings.Count(out, "msg=auth.") != 1 || !strings.Contains(out, want) || !strings.Contains(out, " client_ip="+testIP) || !strings.Contains(out, " route=") {
				t.Errorf("the log says %q, want one line with %q, the address and the route", out, want)
			}
		})
	}
	t.Run("before_errors", func(t *testing.T) {
		t.Parallel()
		var (
			mu  sync.Mutex
			seq []string
		)
		note := func(s string) {
			mu.Lock()
			defer mu.Unlock()
			seq = append(seq, s)
		}
		cfg := gate.Config{
			Authenticator: f.authn,
			Audit:         func(*http.Request, access.AuditEvent) { note("audit") },
			Errors: func(w http.ResponseWriter, r *http.Request, e access.Error) {
				note("errors")
				writeError(w, r, e)
			},
		}
		g := mustGate(t, cfg, classRoutes, &served{})
		do(t, f, g, http.MethodGet, "/key", unknownKey)
		do(t, f, g, http.MethodGet, "/key", sessionCred)
		mu.Lock()
		defer mu.Unlock()
		if want := []string{"audit", "errors", "audit", "errors"}; !slices.Equal(seq, want) {
			t.Errorf("calls = %q, want %q", seq, want)
		}
	})
}

// TestKeyRefusalsIdentical: an unknown key, an expired key and a previous
// secret past its overlap get byte-identical answers, so a refusal never
// tells a key holder which keys exist; only the audit event names the
// reason.
func TestKeyRefusalsIdentical(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	unstored, err := access.GenerateAPIKey("ak_")
	if err != nil {
		t.Fatal(err)
	}
	log := &auditLog{}
	g := mustGate(t, gate.Config{Authenticator: f.authn, Audit: log.record}, classRoutes, &served{})
	answers := map[string]answer{
		"key_unknown": do(t, f, g, http.MethodGet, "/key", withBearer(func(*fixture) string { return unstored.Plaintext.Reveal() })),
		"key_expired": do(t, f, g, http.MethodGet, "/key", expiredKey),
		"key_retired": do(t, f, g, http.MethodGet, "/key", retiredKey),
	}
	first := answers["key_unknown"]
	if first.status != http.StatusUnauthorized || first.code != access.CodeKeyInvalid {
		t.Fatalf("unknown key = %d %q, want 401 %s", first.status, first.code, access.CodeKeyInvalid)
	}
	for name, a := range answers {
		if a.status != first.status || a.body != first.body || !maps.EqualFunc(a.header, first.header, slices.Equal) {
			t.Errorf("%s answered %d %v %q, want the unknown key's %d %v %q", name, a.status, a.header, a.body, first.status, first.header, first.body)
		}
	}
	var reasons []string
	for _, e := range log.all() {
		reasons = append(reasons, e.Reason)
	}
	slices.Sort(reasons)
	if want := []string{"key_expired", "key_retired", "key_unknown"}; !slices.Equal(reasons, want) {
		t.Errorf("audit reasons = %q, want %q", reasons, want)
	}
	if !strings.Contains(first.body, `"reason":""`) {
		t.Errorf("body %q, want an empty reason", first.body)
	}
}

// countingClient answers the client 203.0.113.n on its nth call, so a
// reader that resolves again reads another address.
func countingClient(calls *atomic.Int32) func(*http.Request) access.ClientAddr {
	return func(*http.Request) access.ClientAddr {
		n := calls.Add(1)
		return access.ClientAddr{Peer: netip.MustParseAddr("10.0.0.1"), Forwarded: netip.AddrFrom4([4]byte{203, 0, 113, byte(n)}), Secure: true}
	}
}

// RFC 7239 §5.2 and access.Config.ClientAddr: one request has one client.
// The gate resolves it once, and its admission, its audit event, the app's
// ErrorWriter and the row's handler all read that one answer.
func TestGateResolvesClientOnce(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	const first = "203.0.113.1"
	for _, tc := range []struct {
		name   string
		method string
		path   string
		creds  []cred
		status int
		audit  bool
	}{
		{name: "admitted", path: "/sess", creds: []cred{sessionCred}, status: http.StatusOK},
		{name: "forbidden", path: "/key", creds: []cred{sessionCred}, status: http.StatusForbidden, audit: true},
		{name: "refused_credential", path: "/key", creds: []cred{unknownKey}, status: http.StatusUnauthorized, audit: true},
		{name: "cross_origin", method: http.MethodPost, path: "/sess", creds: []cred{sessionCred, crossSite}, status: http.StatusForbidden},
		{name: "public", path: "/pub", status: http.StatusOK},
		{name: "not_found", path: "/nothing", status: http.StatusNotFound},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var calls atomic.Int32
			authn, err := access.New(f.store, access.Config{ClientAddr: countingClient(&calls), Logger: f.logger(), Cookie: f.authn.Cookie()})
			if err != nil {
				t.Fatal(err)
			}
			var seen []string
			var mu sync.Mutex
			read := func(who string, r *http.Request) {
				mu.Lock()
				defer mu.Unlock()
				seen = append(seen, who+"="+authn.ClientAddr(r).IP().String())
			}
			log := &auditLog{}
			cfg := gate.Config{
				Authenticator: authn,
				Audit:         log.record,
				Errors: func(w http.ResponseWriter, r *http.Request, e access.Error) {
					read("errors", r)
					writeError(w, r, e)
				},
			}
			handlers := map[string]http.Handler{}
			for _, rt := range classRoutes {
				handlers[rt.Name] = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					read("handler", r)
					_, _ = w.Write([]byte("ok"))
				})
			}
			g, err := gate.New(cfg, classRoutes, handlers)
			if err != nil {
				t.Fatal(err)
			}
			a := do(t, f, g, cmp.Or(tc.method, http.MethodGet), tc.path, tc.creds...)
			if a.status != tc.status {
				t.Fatalf("status %d %q, want %d", a.status, a.code, tc.status)
			}
			events := log.all()
			if tc.audit && (len(events) != 1 || events[0].IP != first) {
				t.Errorf("audit %+v, want one event from %s", events, first)
			}
			mu.Lock()
			defer mu.Unlock()
			for _, s := range seen {
				if !strings.HasSuffix(s, "="+first) {
					t.Errorf("%s, want every reader to see %s", s, first)
				}
			}
			if n := calls.Load(); n != 1 {
				t.Errorf("resolver called %d times (readers %v), want 1", n, seen)
			}
		})
	}
}

// driverError is a store driver's error, its text holding a connection
// string with its credentials.
type driverError struct{}

func (driverError) Error() string { return "pq: dial postgres://access:hunter2@db.internal/auth" } // gitleaks:allow (test fixture)

// driverVerifier fails as a verifier over a database does: "down" is a store
// outage, "ctx" the request's own ended context, anything else an error
// access does not map.
type driverVerifier struct{}

func (driverVerifier) Verify(ctx context.Context, r *http.Request) (access.Principal, bool, error) {
	switch r.Header.Get(agentHeader) {
	case "down":
		return access.Principal{}, false, fmt.Errorf("%w: %w", access.ErrAuthBackend, driverError{})
	case "ctx":
		return access.Principal{}, false, fmt.Errorf("%w: %w", driverError{}, ctx.Err())
	default:
		return access.Principal{}, false, driverError{}
	}
}

// OWASP Logging Cheat Sheet, "Data to exclude": a verifier's failure is
// logged by its class, never by its text, which a driver fills with
// connection strings, at every level the gate logs it.
func TestGateLogsNoErrorText(t *testing.T) {
	for _, tc := range []struct {
		agent, level, class string
		ended               bool
	}{
		{agent: "boom", level: "level=ERROR", class: "error_type=gate_test.driverError"},
		{agent: "down", level: "level=WARN", class: "error_type=gate_test.driverError"},
		{agent: "ctx", level: "level=DEBUG", class: "error_type=context_canceled", ended: true},
	} {
		t.Run(tc.agent, func(t *testing.T) {
			logs := &syncBuffer{}
			logger := slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
			authn, err := access.New(accesstest.Direct(accesstest.NewMemStore()), access.Config{Verifier: driverVerifier{}, Logger: logger})
			if err != nil {
				t.Fatal(err)
			}
			g := mustGate(t, gate.Config{Authenticator: authn, Logger: logger}, classRoutes, &served{})
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if tc.ended {
				cancel()
			}
			r := httptest.NewRequestWithContext(ctx, http.MethodGet, "https://example.com/sess", nil)
			r.Header.Set(agentHeader, tc.agent)
			if a := serve(t, g, r); a.status != http.StatusServiceUnavailable {
				t.Errorf("status %d, want 503", a.status)
			}
			out := logs.String()
			var line string
			for l := range strings.Lines(out) {
				if strings.Contains(l, "route=sess") {
					line = l
				}
			}
			if !strings.Contains(line, tc.level) || !strings.Contains(line, tc.class) || strings.Contains(out, "hunter2") {
				t.Errorf("logs = %q, want the route's line at %s with %s and no driver text", out, tc.level, tc.class)
			}
		})
	}
}

// Standard rule 10.5 and ASVS 5.0 V16.3.2: a handler's own refusal of an
// authorization is recorded like the gate's, with the method and every
// internal ID of the principal its row admitted, in the call that answers
// it, before the ErrorWriter runs and through the refusal headers.
func TestRefuseAuditsAndAnswers(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	routes := []gate.Route{
		{Name: "file", Method: http.MethodGet, Path: "/file", Class: gate.Session},
		{Name: "export", Method: http.MethodGet, Path: "/export", Class: gate.Key},
		{Name: "invite", Method: http.MethodGet, Path: "/invite", Class: gate.Public},
	}
	refusals := map[string]access.Error{
		"file":   access.NewError(access.CodeForbidden, "not_your_file", nil),
		"export": access.NewError(access.CodeRightRequired, "", nil),
		"invite": access.NewError(access.CodeNotFound, "", nil),
	}
	handlers := map[string]http.Handler{}
	for name, e := range refusals {
		handlers[name] = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { gate.Refuse(w, r, e) })
	}
	forbidden := func(e access.AuditEvent) access.AuditEvent {
		e.Kind, e.IP = "gate.forbidden", testIP
		return e
	}
	for _, tc := range []struct {
		name      string
		path      string
		creds     []cred
		code      errcode.Code
		challenge string
		want      access.AuditEvent
		status    int
		noAudit   bool
	}{
		{
			name: "session", path: "/file", creds: []cred{sessionCred}, status: http.StatusForbidden, code: access.CodeForbidden,
			want: forbidden(access.AuditEvent{Reason: "not_your_file", UserID: f.userID, Username: "alice", SessionID: "full"}),
		},
		{
			name: "key", path: "/export", creds: []cred{keyReadCred}, status: http.StatusForbidden, code: access.CodeRightRequired,
			challenge: `Bearer realm="access", error="insufficient_scope"`,
			want:      forbidden(access.AuditEvent{Reason: "right_required", Method: access.MethodAPIKey, UserID: f.userID, Username: "alice", KeyID: f.keyID}),
		},
		{
			name: "public", path: "/invite", status: http.StatusNotFound, code: access.CodeNotFound,
			want: forbidden(access.AuditEvent{Reason: "not_found"}),
		},
		{name: "no_audit_hook", path: "/file", creds: []cred{sessionCred}, status: http.StatusForbidden, code: access.CodeForbidden, noAudit: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var (
				mu  sync.Mutex
				seq []string
				got []access.AuditEvent
			)
			logs := &syncBuffer{}
			cfg := gate.Config{
				Authenticator: f.authn,
				Logger:        slog.New(slog.NewTextHandler(logs, nil)),
				Audit: func(_ *http.Request, e access.AuditEvent) {
					mu.Lock()
					defer mu.Unlock()
					seq, got = append(seq, "audit"), append(got, e)
				},
				Errors: func(w http.ResponseWriter, r *http.Request, e access.Error) {
					mu.Lock()
					seq = append(seq, "errors")
					mu.Unlock()
					writeError(w, r, e)
				},
			}
			if tc.noAudit {
				cfg.Audit = nil
			}
			g, err := gate.New(cfg, routes, handlers)
			if err != nil {
				t.Fatal(err)
			}
			a := do(t, f, g, http.MethodGet, tc.path, tc.creds...)
			if a.status != tc.status || a.code != tc.code {
				t.Errorf("answer %d %q, want %d %s", a.status, a.code, tc.status, tc.code)
			}
			if cc := a.header.Get("Cache-Control"); cc != "no-store" {
				t.Errorf("Cache-Control %q, want no-store", cc)
			}
			if ch := a.header.Get("WWW-Authenticate"); ch != tc.challenge {
				t.Errorf("WWW-Authenticate %q, want %q", ch, tc.challenge)
			}
			if want := refusals[strings.TrimPrefix(tc.path, "/")].Reason; !strings.Contains(a.body, `"reason":"`+want+`"`) {
				t.Errorf("body %q, want the handler's reason %q", a.body, want)
			}
			said, code := refusals[strings.TrimPrefix(tc.path, "/")].Reason, strings.TrimPrefix(string(tc.code), "auth_")
			if out := logs.String(); !strings.Contains(out, " reason="+code+" ") || said != "" && said != code && strings.Contains(out, said) {
				t.Errorf("the log says %q, want the code %s as the reason and not the handler's words %q", out, code, said)
			}
			mu.Lock()
			defer mu.Unlock()
			if tc.noAudit {
				if !slices.Equal(seq, []string{"errors"}) {
					t.Errorf("calls %q, want the ErrorWriter alone", seq)
				}
				return
			}
			if len(got) != 1 || got[0] != tc.want {
				t.Errorf("audit %+v, want [%+v]", got, tc.want)
			}
			if !slices.Equal(seq, []string{"audit", "errors"}) {
				t.Errorf("calls %q, want the audit before the ErrorWriter", seq)
			}
		})
	}
}

// gate.Refuse's contract: a request no gate row served has no gate to
// answer through, which is a wiring fault the first request shows.
func TestRefuseOutsideGatePanics(t *testing.T) {
	t.Parallel()
	defer func() {
		if recover() == nil {
			t.Error("Refuse outside a gate row returned, want a panic")
		}
	}()
	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://example.com/file", nil)
	gate.Refuse(httptest.NewRecorder(), r, access.NewError(access.CodeForbidden, "", nil))
}
