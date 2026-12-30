package accesswire_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesswire"
	"github.com/cplieger/access/gate"
	"github.com/cplieger/go/core/errcode"
	"github.com/cplieger/go/httpserver/v3"
	"github.com/cplieger/go/httpwire"
)

const (
	codeLocked errcode.Code = "item_locked"
	codeBusy   errcode.Code = "item_busy"
	codeHeld   errcode.Code = "item_held"
	codeFrozen errcode.Code = "item_frozen"
)

// refusingAPI serves guard, over f's Guard, on rows that refuse after
// admission: by their handlers, by httpwire's RequirePerson, by the hold of
// a Held row, whose handler would answer 200, and by a Keyed row, which
// keeps its refusal. runs counts the runs of those two rows' handlers.
func refusingAPI(t *testing.T, f *fixture, guard httpwire.Guard, runs *rowRuns) *httpwire.API {
	t.Helper()
	catalog, err := httpwire.NewCatalog(accesswire.Specs(), map[errcode.Code]httpwire.Spec{
		codeLocked: {Status: http.StatusForbidden, Remediation: "Unlock the item first."},
		codeBusy:   {Status: http.StatusConflict, Remediation: "Try again once the item is free."},
		codeHeld:   {Status: http.StatusForbidden, Remediation: "Wait for the item's watch to end.", NoEffect: true, PreLookup: true},
		codeFrozen: {Status: http.StatusForbidden, Remediation: "Thaw the item first.", NoEffect: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	read := httpwire.Access{Class: httpwire.Scoped, Schemes: both, Scope: rightRead}
	refuse := func(code errcode.Code) httpwire.Handler[httpwire.None, httpwire.None, httpwire.None, httpwire.None, httpwire.None] {
		return func(context.Context, call) (httpwire.None, error) {
			return httpwire.None{}, &httpwire.Error{Code: code}
		}
	}
	archive := func(ctx context.Context, _ call) (httpwire.None, error) {
		return httpwire.None{}, httpwire.RequirePerson(ctx, "archive")
	}
	watch := func(context.Context, call) (httpwire.None, error) {
		runs.watch.Add(1)
		return httpwire.None{}, nil
	}
	freeze := func(context.Context, call) (httpwire.None, error) {
		runs.freeze.Add(1)
		return httpwire.None{}, &httpwire.Error{Code: codeFrozen}
	}
	table := &httpwire.Table{Catalog: catalog, Prefix: "/api", Schemes: f.guard.Schemes(), Endpoints: []httpwire.Endpoint{
		{Name: "open.locked", Method: http.MethodGet, Path: "/open/locked", Summary: "Read a locked item", Description: "Reads a locked item.", Access: httpwire.Access{Class: httpwire.Public}, Codes: []errcode.Code{codeLocked}},
		{Name: "open.lock", Method: http.MethodPost, Path: "/open/lock", Summary: "Lock an item", Description: "Locks an item.", Access: httpwire.Access{Class: httpwire.Public}, Codes: []errcode.Code{codeLocked}},
		{Name: "items.locked", Method: http.MethodGet, Path: "/items/locked", Summary: "Read a locked item", Description: "Reads a locked item.", Access: read, Codes: []errcode.Code{codeLocked}},
		{Name: "items.busy", Method: http.MethodGet, Path: "/items/busy", Summary: "Read a busy item", Description: "Reads a busy item.", Access: read, Codes: []errcode.Code{codeBusy}},
		{Name: "items.archive", Method: http.MethodPost, Path: "/items/archive", Summary: "Archive an item", Description: "Archives an item.", Access: read, PersonActions: []string{"archive"}},
		{Name: "items.purge", Method: http.MethodPost, Path: "/items/purge", Summary: "Purge an item", Description: "Purges an item.", Access: httpwire.Access{Class: httpwire.Session, Schemes: sessionOnly, PersonOnly: true}, PersonActions: []string{"archive"}},
		{Name: "items.watch", Method: http.MethodGet, Path: "/items/watch", Summary: "Watch an item", Description: "Watches an item.", Access: read, Held: true, Codes: []errcode.Code{codeHeld}},
		{Name: "items.freeze", Method: http.MethodPost, Path: "/items/freeze", Summary: "Freeze an item", Description: "Freezes an item.", Access: httpwire.Access{Class: httpwire.Scoped, Schemes: sessionOnly, Scope: rightRead}, Keyed: true, Codes: []errcode.Code{codeFrozen}},
	}}
	table.Areas = areas(table.Endpoints)
	keyRate, err := httpserver.NewKeyedRateLimiter(httpserver.KeyedRate{})
	if err != nil {
		t.Fatal(err)
	}
	api, err := httpwire.New(table, []httpwire.Binding{
		httpwire.Bind("open.locked", refuse(codeLocked)), httpwire.Bind("open.lock", refuse(codeLocked)), httpwire.Bind("items.locked", refuse(codeLocked)),
		httpwire.Bind("items.busy", refuse(codeBusy)), httpwire.Bind("items.archive", archive), httpwire.Bind("items.purge", refuse(codeLocked)),
		httpwire.Bind("items.watch", watch), httpwire.Bind("items.freeze", freeze),
	}, httpwire.WithGuard(guard), httpwire.WithSchema([]byte(refusingDoc)), httpwire.WithKeyRate(keyRate),
		httpwire.WithCursorOwner(func(p httpwire.Principal) string { return p.Credential() }),
		httpwire.WithHold(func(*http.Request) (func(), *httpwire.Error) { return nil, &httpwire.Error{Code: codeHeld} }),
		httpwire.WithIdempotency(httpwire.IdempotencyOptions{Store: &memIdempotency{kept: map[[32]byte]httpwire.KeptAnswer{}}}))
	if err != nil {
		t.Fatal(err)
	}
	return api
}

// rowRuns counts how often refusingAPI's Held and Keyed handlers ran.
type rowRuns struct{ watch, freeze atomic.Int32 }

// admitRecorder is a Guard that keeps the last request httpwire handed
// its Admit.
type admitRecorder struct {
	*accesswire.Guard
	last *http.Request
}

func (g *admitRecorder) Admit(r *http.Request, row string, a httpwire.Access, holds bool) httpwire.Admission {
	g.last = r
	return g.Guard.Admit(r, row, a, holds)
}

type memIdempotency struct {
	kept map[[32]byte]httpwire.KeptAnswer
	mu   sync.Mutex
}

func (m *memIdempotency) Load(_ context.Context, k httpwire.IdempotencyKey) (httpwire.KeptAnswer, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	a, ok := m.kept[k.Sum()]
	return a, ok && time.Now().Before(a.Expires), nil
}

func (m *memIdempotency) Confirm(_ context.Context, k httpwire.IdempotencyKey, a httpwire.KeptAnswer, insert bool) (httpwire.KeptAnswer, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if got, ok := m.kept[k.Sum()]; ok && time.Now().Before(got.Expires) {
		return got, true, nil
	}
	if !insert {
		return httpwire.KeptAnswer{}, false, nil
	}
	m.kept[k.Sum()] = a
	return a, true, nil
}

const refusingDoc = `{"openapi":"3.1.0"}`

// clientIP is the client address the X-Forwarded-For of every TestRefused
// request names, which forwardedClient resolves.
const clientIP = "198.51.100.7"

// gateRefusal is the event a standalone gate's Config.Audit gets when its
// route of class admits c's request and its handler refuses it with code
// through gate.Refuse, the record the Guard's Refused must match.
func (f *fixture) gateRefusal(t *testing.T, class gate.Class, right string, c credential, code errcode.Code) access.AuditEvent {
	t.Helper()
	var got []access.AuditEvent
	rt := gate.Route{Name: "row", Method: http.MethodGet, Path: "/{$}", Class: class, Right: right}
	refuse := func(w http.ResponseWriter, r *http.Request) { gate.Refuse(w, r, access.Error{Code: code}) }
	g, err := gate.New(gate.Config{
		Authenticator: f.authn, Errors: func(http.ResponseWriter, *http.Request, access.Error) {},
		Audit: func(_ *http.Request, e access.AuditEvent) { got = append(got, e) },
	}, []gate.Route{rt}, map[string]http.Handler{rt.Name: http.HandlerFunc(refuse)})
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://example.com/", http.NoBody)
	c.apply(f, r)
	r.Header.Set("X-Forwarded-For", clientIP)
	g.ServeHTTP(httptest.NewRecorder(), r)
	if len(got) != 1 {
		t.Fatalf("the standalone gate recorded %d events, want 1: %+v", len(got), got)
	}
	return got[0]
}

// TestRefused holds the Guard to httpwire's RefusalAuditor: each 403 a
// handler, httpwire or a hold answers after admission is one gate.forbidden
// event for Config.Audit, naming the admitted principal as gate.Refuse
// names it, or no principal on a Public row whatever the request carried.
// Config.Audit gets the request Admit was given, so the event's address is
// the client the resolver reads from it. A replay of a kept refusal and any
// other status record nothing; neither a held row's handler nor a replay
// runs.
func TestRefused(t *testing.T) {
	f := newFixture(t, setup{forwarded: true})
	guard, runs := &admitRecorder{Guard: f.guard}, &rowRuns{}
	api := refusingAPI(t, f, guard, runs)
	anonymous := access.AuditEvent{Kind: gate.KindForbidden, Reason: string(codeLocked), IP: clientIP}
	session := f.gateRefusal(t, gate.Either, rightRead, credentialNamed("admin"), codeLocked)
	key := f.gateRefusal(t, gate.Either, rightRead, credentialNamed("key read"), codeLocked)
	keyPerson := f.gateRefusal(t, gate.Either, rightRead, credentialNamed("key read"), pr)
	stalePerson := f.gateRefusal(t, gate.Session, "", credentialNamed("admin stale"), ra)
	held := f.gateRefusal(t, gate.Either, rightRead, credentialNamed("admin"), codeHeld)
	frozen := f.gateRefusal(t, gate.Either, rightRead, credentialNamed("admin"), codeFrozen)
	hint := f.hintOf(t, "/me", credentialNamed("admin"))
	// write is a write by one of alice's sessions, naming her account, and
	// on a Keyed row the API's Wire-Version and one idempotency key.
	write := func(name string, keyed bool) credential {
		return credential{name: name, apply: func(f *fixture, r *http.Request) {
			cookie(name).apply(f, r)
			r.Header.Set("Account-Expect", strconv.Quote(hint))
			if keyed {
				r.Header.Set("Wire-Version", "1.0")
				r.Header.Set("Idempotency-Key", strconv.Quote("accesswire-keyed-write-1"))
			}
		}}
	}
	for _, c := range []struct {
		name, method, path string
		cred               credential
		status             int
		code               errcode.Code
		want               []access.AuditEvent
	}{
		{"public", http.MethodGet, "/open/locked", credentialNamed("none"), http.StatusForbidden, codeLocked, []access.AuditEvent{anonymous}},
		{"public write with a session", http.MethodPost, "/open/lock", cookie("admin"), http.StatusForbidden, codeLocked, []access.AuditEvent{anonymous}},
		{"session", http.MethodGet, "/items/locked", credentialNamed("admin"), http.StatusForbidden, codeLocked, []access.AuditEvent{session}},
		{"key", http.MethodGet, "/items/locked", credentialNamed("key read"), http.StatusForbidden, codeLocked, []access.AuditEvent{key}},
		{"conflict", http.MethodGet, "/items/busy", credentialNamed("admin"), http.StatusConflict, codeBusy, nil},
		{"person required for a key", http.MethodPost, "/items/archive", credentialNamed("key read"), http.StatusForbidden, pr, []access.AuditEvent{keyPerson}},
		{"Person's own refusal", http.MethodPost, "/items/purge", write("admin stale", false), http.StatusForbidden, ra, []access.AuditEvent{stalePerson}},
		{"hold", http.MethodGet, "/items/watch", credentialNamed("admin"), http.StatusForbidden, codeHeld, []access.AuditEvent{held}},
		{"keyed", http.MethodPost, "/items/freeze", write("admin", true), http.StatusForbidden, codeFrozen, []access.AuditEvent{frozen}},
		{"keyed replay", http.MethodPost, "/items/freeze", write("admin", true), http.StatusForbidden, codeFrozen, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := httptest.NewRequestWithContext(gated(t, api), c.method, "https://example.com/api"+c.path, http.NoBody)
			c.cred.apply(f, r)
			r.Header.Set("X-Forwarded-For", clientIP)
			if strings.HasPrefix(c.path, "/open/") {
				r.Header.Set(onlyRequestHeader, c.method+" /api"+c.path)
			}
			f.audits, guard.last = nil, nil
			before := len(f.logs.String())
			rec := httptest.NewRecorder()
			api.ServeHTTP(rec, r)
			if env, _ := httpwire.DecodeEnvelope(rec.Body.Bytes()); rec.Code != c.status || env.Code != c.code {
				t.Fatalf("answered %d %s, want %d %s; log:\n%s", rec.Code, rec.Body.String(), c.status, c.code, f.logs.String())
			}
			if len(f.audits) != len(c.want) {
				t.Fatalf("Config.Audit got %d events, want %d: %+v", len(f.audits), len(c.want), f.audits)
			}
			lines := f.logs.String()[before:]
			if n := strings.Count(lines, "msg=auth."); n != len(c.want) {
				t.Errorf("%d lines for %d events:\n%s", n, len(c.want), lines)
			}
			for _, e := range c.want {
				name := "auth.request.forbidden"
				if e == anonymous {
					name = "auth.request.refused"
				}
				if !strings.Contains(lines, "level=INFO msg="+name+" reason="+e.Reason+" ") || !strings.Contains(lines, "client_ip="+clientIP) || !strings.Contains(lines, "route=") {
					t.Errorf("the log says %s, want %s with reason %s, the address and the route", lines, name, e.Reason)
				}
			}
			for i, a := range f.audits {
				if a.event != c.want[i] || a.req == nil || a.req != guard.last {
					t.Errorf("Config.Audit got %+v with request %p, want %+v with Admit's request %p", a.event, a.req, c.want[i], guard.last)
				}
			}
		})
	}
	if w, fr := runs.watch.Load(), runs.freeze.Load(); w != 0 || fr != 1 {
		t.Errorf("the held row's handler ran %d times and the Keyed row's %d, want 0 and 1", w, fr)
	}
}

// TestRefusedOutsideAdmission holds a call to Refused with a request no
// Guard admitted, shaped as httpwire's audit request, to an event naming
// no principal, its Reason the code without auth_, handed to Config.Audit
// with that request; with no Config.Audit it records nothing.
func TestRefusedOutsideAdmission(t *testing.T) {
	f := newFixture(t, setup{})
	auditor, ok := any(f.guard).(httpwire.RefusalAuditor)
	if !ok {
		t.Fatal("the Guard is not an httpwire.RefusalAuditor")
	}
	r := (&http.Request{Method: http.MethodGet, URL: &url.URL{}, Header: http.Header{}, Body: http.NoBody, RemoteAddr: "192.0.2.1:1234"}).WithContext(t.Context())
	for _, c := range []struct {
		code   errcode.Code
		reason string
	}{{codeLocked, string(codeLocked)}, {fb, "forbidden"}} {
		f.audits = nil
		auditor.Refused(r, "items.locked", &httpwire.Error{Code: c.code, Reason: "ignored"})
		want := audited{req: r, method: http.MethodGet, event: access.AuditEvent{Kind: gate.KindForbidden, Reason: c.reason, IP: "192.0.2.1"}}
		if len(f.audits) != 1 || f.audits[0] != want {
			t.Errorf("Config.Audit got %+v, want one %+v", f.audits, want)
		}
	}
	silent, err := accesswire.New(accesswire.Config{Accounts: f.accounts})
	if err != nil {
		t.Fatal(err)
	}
	silent.Refused(r, "items.locked", &httpwire.Error{Code: codeLocked})
}
