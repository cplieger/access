package accesshttp

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/gate"
	"github.com/cplieger/access/internal/capture"
	"github.com/cplieger/go/core/errcode"
)

// twinHeader drives twinVerifier: "bad" refuses the credential, "down" is
// its store failing, "boom" an error access does not map, "recent" a
// refusal no verifier may return, and "ctx" the request's own context
// error.
const twinHeader = "X-Twin"

type twinVerifier struct{}

func (twinVerifier) Verify(ctx context.Context, r *http.Request) (access.Principal, bool, error) {
	switch r.Header.Get(twinHeader) {
	case "bad":
		return access.Principal{}, false, &access.InvalidCredentialError{Method: "twin"}
	case "down":
		return access.Principal{}, false, fmt.Errorf("%w: twin store down", access.ErrAuthBackend)
	case "boom":
		return access.Principal{}, false, errors.New("twin: verifier broke")
	case "recent":
		return access.Principal{}, false, fmt.Errorf("twin: %w", access.ErrRecentAuthRequired)
	case "ctx":
		return access.Principal{}, false, fmt.Errorf("twin: %w", ctx.Err())
	default:
		return access.Principal{}, false, nil
	}
}

// treeAnswer is what one tree answered one request: the status, the
// code, the challenge and Retry-After headers, the events Audit got, and
// the levels of the lines it logged.
type treeAnswer struct {
	code       errcode.Code
	challenge  string
	retryAfter string
	levels     []slog.Level
	audits     []access.AuditEvent
	status     int
}

// TestOnePredicateBothTrees is the standard's rule 3.8 (one authenticator
// admits every route of the app): an app's gate.Session row and the auth
// tree's session route, over one Authenticator, answer each principal and
// each verifier failure alike, in status, code, challenge, Retry-After,
// audit and log level (rule 12.2: an outage is no failed sign-in).
func TestOnePredicateBothTrees(t *testing.T) {
	t.Parallel()
	type twin struct {
		e      *env
		g      *gate.Gate
		glogs  *capture.Recorder
		gaudit *recorded[access.AuditEvent]
		bearer string // the case's key, minted once so both trees see the same one
	}
	build := func(t *testing.T, bypass bool) *twin {
		t.Helper()
		e := newEnv(t, envOptions{
			authn: func(_ *env, c *access.Config) {
				c.Verifier = twinVerifier{}
				if bypass {
					c.Bypass = func() bool { return true }
				}
			},
			writer: func(*env) access.ErrorWriter { return writeCode },
		})
		e.createUser(t, "alice@home", userRights)
		logger, logs := capture.New()
		tw := &twin{e: e, glogs: logs, gaudit: &recorded[access.AuditEvent]{}}
		g, err := gate.New(gate.Config{
			Authenticator: e.authn,
			Errors:        writeCode,
			Audit:         func(_ *http.Request, ev access.AuditEvent) { tw.gaudit.add(ev) },
			Logger:        logger,
		}, []gate.Route{{Name: "sess", Method: http.MethodGet, Path: "/sess", Class: gate.Session}},
			map[string]http.Handler{"sess": http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })})
		if err != nil {
			t.Fatalf("gate.New: %v", err)
		}
		tw.g = g
		return tw
	}
	key := func(t *testing.T, tw *twin, rights ...string) string {
		t.Helper()
		if tw.bearer != "" {
			return tw.bearer
		}
		e := tw.e
		gen, err := access.GenerateAPIKey("ak_")
		if err != nil {
			t.Fatalf("GenerateAPIKey: %v", err)
		}
		k := &access.Key{UserID: e.user(t, "alice@home").ID, Label: "twin", Rights: rights, KeyHash: gen.Hash, KeyPrefix: gen.DisplayPrefix, KeySuffix: gen.DisplaySuffix, CreatedAt: time.Now()}
		if err := e.mem.CreateAPIKey(t.Context(), k); err != nil {
			t.Fatalf("CreateAPIKey: %v", err)
		}
		tw.bearer = gen.Plaintext.Reveal()
		return tw.bearer
	}
	unknown, err := access.GenerateAPIKey("ak_")
	if err != nil {
		t.Fatalf("GenerateAPIKey: %v", err)
	}
	for _, tc := range []struct {
		name   string
		bypass bool
		ended  bool
		cred   func(t *testing.T, tw *twin, r *http.Request)
	}{
		{name: "none", cred: func(*testing.T, *twin, *http.Request) {}},
		{name: "session", cred: func(t *testing.T, tw *twin, r *http.Request) { r.AddCookie(tw.e.sessionCookie(t, "alice@home")) }},
		{name: "stale_session", cred: func(t *testing.T, tw *twin, r *http.Request) { r.AddCookie(tw.e.staleSession(t, "alice@home")) }},
		{name: "key_scoped", cred: func(t *testing.T, tw *twin, r *http.Request) {
			r.Header.Set("Authorization", "Bearer "+key(t, tw, "read"))
		}},
		{name: "key_unscoped", cred: func(t *testing.T, tw *twin, r *http.Request) { r.Header.Set("Authorization", "Bearer "+key(t, tw)) }},
		{name: "key_refused", cred: func(_ *testing.T, _ *twin, r *http.Request) {
			r.Header.Set("Authorization", "Bearer "+unknown.Plaintext.Reveal())
		}},
		{name: "bypass", bypass: true, cred: func(*testing.T, *twin, *http.Request) {}},
		{name: "verifier_refused", cred: func(_ *testing.T, _ *twin, r *http.Request) { r.Header.Set(twinHeader, "bad") }},
		{name: "verifier_down", cred: func(_ *testing.T, _ *twin, r *http.Request) { r.Header.Set(twinHeader, "down") }},
		{name: "verifier_unmapped", cred: func(_ *testing.T, _ *twin, r *http.Request) { r.Header.Set(twinHeader, "boom") }},
		{name: "verifier_recent_auth", cred: func(_ *testing.T, _ *twin, r *http.Request) { r.Header.Set(twinHeader, "recent") }},
		{name: "request_ended", ended: true, cred: func(_ *testing.T, _ *twin, r *http.Request) { r.Header.Set(twinHeader, "ctx") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tw := build(t, tc.bypass)
			rt := tw.e.route(t, "authSessions")
			at := func(h http.Handler, target string, logs func() []slog.Level, audits func() []access.AuditEvent) treeAnswer {
				ctx := t.Context()
				if tc.ended {
					ended, cancel := context.WithCancel(ctx)
					cancel()
					ctx = ended
				}
				r := httptest.NewRequestWithContext(ctx, http.MethodGet, testOrigin+target, nil)
				r.Header.Set("Sec-Fetch-Site", "same-origin")
				tc.cred(t, tw, r)
				w := httptest.NewRecorder()
				h.ServeHTTP(w, r)
				return treeAnswer{
					status: w.Code, code: errcode.Code(w.Header().Get("X-Code")),
					challenge: w.Header().Get("WWW-Authenticate"), retryAfter: w.Header().Get("Retry-After"),
					levels: logs(), audits: audits(),
				}
			}
			levels := func(rec *capture.Recorder) func() []slog.Level {
				return func() []slog.Level {
					var out []slog.Level
					for _, r := range rec.Records("") {
						if r.Level >= slog.LevelWarn || r.Level == slog.LevelDebug {
							out = append(out, r.Level)
						}
					}
					return out
				}
			}
			before := len(tw.e.logs.Records(""))
			auth := at(rt.Handler, rt.Path,
				func() []slog.Level { return levels(tw.e.logs)()[min(before, len(levels(tw.e.logs)())):] },
				tw.e.audits.all)
			app := at(tw.g, "/sess", levels(tw.glogs), tw.gaudit.all)
			if auth.status != app.status || auth.code != app.code || auth.challenge != app.challenge || auth.retryAfter != app.retryAfter {
				t.Errorf("auth tree %d %q challenge %q Retry-After %q; gate row %d %q challenge %q Retry-After %q",
					auth.status, auth.code, auth.challenge, auth.retryAfter, app.status, app.code, app.challenge, app.retryAfter)
			}
			if len(auth.audits) != len(app.audits) {
				t.Errorf("auth tree audited %+v, gate row %+v", auth.audits, app.audits)
			}
			for i := range min(len(auth.audits), len(app.audits)) {
				a, g := auth.audits[i], app.audits[i]
				if a.Reason != g.Reason || a.Method != g.Method || a.KeyID != g.KeyID || a.UserID != g.UserID || a.SessionID != g.SessionID || a.IP != g.IP {
					t.Errorf("auth tree audited %+v, gate row %+v: want the same reason, method, IDs and IP", a, g)
				}
			}
			if !slices.Equal(auth.levels, app.levels) {
				t.Errorf("auth tree logged %v, gate row %v", auth.levels, app.levels)
			}
		})
	}
}

// writeCode writes e's status with its code in X-Code.
func writeCode(w http.ResponseWriter, _ *http.Request, e access.Error) {
	w.Header().Set("X-Code", string(e.Code))
	w.WriteHeader(e.Status)
}
