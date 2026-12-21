package fleet_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/fleet"
	"github.com/cplieger/access/gate"
	"github.com/cplieger/go/errcode"
	"github.com/cplieger/go/httpserver/v3"
	"github.com/cplieger/go/httpwire"
)

const (
	codeLocked errcode.Code = "item_locked"
	codeBusy   errcode.Code = "item_busy"
)

// refusingAPI serves f's Guard over rows whose handlers refuse after
// admission.
func refusingAPI(t *testing.T, f *fixture) *httpwire.API {
	t.Helper()
	catalog, err := httpwire.NewCatalog(fleet.Specs(), map[errcode.Code]httpwire.Spec{
		codeLocked: {Status: http.StatusForbidden, Remediation: "Unlock the item first."},
		codeBusy:   {Status: http.StatusConflict, Remediation: "Try again once the item is free."},
	})
	if err != nil {
		t.Fatal(err)
	}
	read := httpwire.Access{Class: httpwire.Scoped, Schemes: both, Scope: scopeRead}
	refuse := func(code errcode.Code) httpwire.Handler[httpwire.None, httpwire.None, httpwire.None, httpwire.None, httpwire.None] {
		return func(context.Context, call) (httpwire.None, error) {
			return httpwire.None{}, &httpwire.Error{Code: code}
		}
	}
	archive := func(ctx context.Context, _ call) (httpwire.None, error) {
		return httpwire.None{}, httpwire.RequirePerson(ctx, "archive")
	}
	table := &httpwire.Table{Catalog: catalog, Prefix: "/api", Schemes: f.guard.Schemes(), Endpoints: []httpwire.Endpoint{
		{Name: "open.locked", Method: http.MethodGet, Path: "/open/locked", Summary: "Read a locked item", Description: "Reads a locked item.", Access: httpwire.Access{Class: httpwire.Public}, Codes: []errcode.Code{codeLocked}},
		{Name: "items.locked", Method: http.MethodGet, Path: "/items/locked", Summary: "Read a locked item", Description: "Reads a locked item.", Access: read, Codes: []errcode.Code{codeLocked}},
		{Name: "items.busy", Method: http.MethodGet, Path: "/items/busy", Summary: "Read a busy item", Description: "Reads a busy item.", Access: read, Codes: []errcode.Code{codeBusy}},
		{Name: "items.archive", Method: http.MethodPost, Path: "/items/archive", Summary: "Archive an item", Description: "Archives an item.", Access: read, PersonActions: []string{"archive"}},
		{Name: "items.purge", Method: http.MethodPost, Path: "/items/purge", Summary: "Purge an item", Description: "Purges an item.", Access: httpwire.Access{Class: httpwire.Session, Schemes: sessionOnly, PersonOnly: true}, PersonActions: []string{"archive"}},
	}}
	table.Areas = areas(table.Endpoints)
	keyRate, err := httpserver.NewKeyedRateLimiter(httpserver.KeyedRate{})
	if err != nil {
		t.Fatal(err)
	}
	api, err := httpwire.New(table, []httpwire.Binding{
		httpwire.Bind("open.locked", refuse(codeLocked)), httpwire.Bind("items.locked", refuse(codeLocked)),
		httpwire.Bind("items.busy", refuse(codeBusy)), httpwire.Bind("items.archive", archive), httpwire.Bind("items.purge", refuse(codeLocked)),
	}, httpwire.WithGuard(f.guard), httpwire.WithSchema([]byte(`{"openapi":"3.1.0"}`)), httpwire.WithKeyRate(keyRate),
		httpwire.WithCursorOwner(func(p httpwire.Principal) string { return p.Credential() }))
	if err != nil {
		t.Fatal(err)
	}
	return api
}

// gateRefusal is the event a standalone gate's Config.Audit gets when its
// route of class admits c's request and its handler refuses it with code
// through gate.Refuse, the record the Guard's Refused must match.
func (f *fixture) gateRefusal(t *testing.T, class gate.Class, scope string, c credential, code errcode.Code) access.AuditEvent {
	t.Helper()
	var got []access.AuditEvent
	rt := gate.Route{Name: "row", Method: http.MethodGet, Path: "/{$}", Class: class, Scope: scope}
	refuse := func(w http.ResponseWriter, r *http.Request) { gate.Refuse(w, r, access.Error{Code: access.Code(code)}) }
	g, err := gate.New(gate.Config{
		Authenticator: f.authn, Allow: appAllow, Errors: func(http.ResponseWriter, *http.Request, access.Error) {},
		Audit: func(_ *http.Request, e access.AuditEvent) { got = append(got, e) },
	}, []gate.Route{rt}, map[string]http.Handler{rt.Name: http.HandlerFunc(refuse)})
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://example.com/", http.NoBody)
	c.apply(f, r)
	g.ServeHTTP(httptest.NewRecorder(), r)
	if len(got) != 1 {
		t.Fatalf("the standalone gate recorded %d events, want 1: %+v", len(got), got)
	}
	return got[0]
}

// TestRefused holds the Guard to httpwire's RefusalAuditor: each 403 a
// handler or httpwire answers after admission is one gate.forbidden event
// for Config.Audit, with the request Admit was given, naming the admitted
// principal as gate.Refuse names it, or no principal on a Public row; any
// other status records nothing.
func TestRefused(t *testing.T) {
	f := newFixture(t, setup{})
	api := refusingAPI(t, f)
	anonymous := access.AuditEvent{Kind: gate.KindForbidden, Reason: string(codeLocked), IP: "192.0.2.1"}
	session := f.gateRefusal(t, gate.Scoped, scopeRead, credentialNamed("admin"), codeLocked)
	key := f.gateRefusal(t, gate.Scoped, scopeRead, credentialNamed("key read"), codeLocked)
	keyPerson := f.gateRefusal(t, gate.Scoped, scopeRead, credentialNamed("key read"), pr)
	stalePerson := f.gateRefusal(t, gate.Session, "", credentialNamed("admin stale"), ra)
	hint := f.hintOf(t, "/me", credentialNamed("admin"))
	staleWrite := credential{name: "admin stale", apply: func(f *fixture, r *http.Request) {
		cookie("admin stale").apply(f, r)
		r.Header.Set("Account-Expect", strconv.Quote(hint))
	}}
	for _, c := range []struct {
		name, method, path string
		cred               credential
		status             int
		want               []access.AuditEvent
	}{
		{"public", http.MethodGet, "/open/locked", credentialNamed("none"), http.StatusForbidden, []access.AuditEvent{anonymous}},
		{"session", http.MethodGet, "/items/locked", credentialNamed("admin"), http.StatusForbidden, []access.AuditEvent{session}},
		{"key", http.MethodGet, "/items/locked", credentialNamed("key read"), http.StatusForbidden, []access.AuditEvent{key}},
		{"conflict", http.MethodGet, "/items/busy", credentialNamed("admin"), http.StatusConflict, nil},
		{"person required for a key", http.MethodPost, "/items/archive", credentialNamed("key read"), http.StatusForbidden, []access.AuditEvent{keyPerson}},
		{"Person's own refusal", http.MethodPost, "/items/purge", staleWrite, http.StatusForbidden, []access.AuditEvent{stalePerson}},
	} {
		t.Run(c.name, func(t *testing.T) {
			f.audits = nil
			r := httptest.NewRequestWithContext(context.WithValue(gated(t, api), markKey{}, c.name), c.method, "https://example.com/api"+c.path, http.NoBody)
			c.cred.apply(f, r)
			rec := httptest.NewRecorder()
			api.ServeHTTP(rec, r)
			if rec.Code != c.status {
				t.Fatalf("answered %d %s, want %d; log:\n%s", rec.Code, rec.Body.String(), c.status, f.logs.String())
			}
			if len(f.audits) != len(c.want) {
				t.Fatalf("Config.Audit got %d events, want %d: %+v", len(f.audits), len(c.want), f.audits)
			}
			for i, a := range f.audits {
				if a.event != c.want[i] || a.mark != c.name || a.method != c.method || a.path != "/api"+c.path {
					t.Errorf("Config.Audit got %v %s %s %+v, want the request served, %s /api%s %+v", a.mark, a.method, a.path, a.event, c.method, c.path, c.want[i])
				}
			}
		})
	}
}

// TestRefusedOutsideAdmission holds a call to Refused with a request no
// Guard admitted, shaped as httpwire's audit request, to an event naming
// no principal, handed to Config.Audit with that request.
func TestRefusedOutsideAdmission(t *testing.T) {
	f := newFixture(t, setup{})
	auditor, ok := any(f.guard).(httpwire.RefusalAuditor)
	if !ok {
		t.Fatal("the Guard is not an httpwire.RefusalAuditor")
	}
	f.audits = nil
	r := (&http.Request{Method: http.MethodGet, URL: &url.URL{}, Header: http.Header{}, Body: http.NoBody, RemoteAddr: "192.0.2.1:1234"}).WithContext(context.WithValue(t.Context(), markKey{}, "outside"))
	auditor.Refused(r, "items.locked", &httpwire.Error{Code: codeLocked, Reason: "ignored"})
	want := audited{mark: "outside", method: http.MethodGet, event: access.AuditEvent{Kind: gate.KindForbidden, Reason: string(codeLocked), IP: "192.0.2.1"}}
	if len(f.audits) != 1 || f.audits[0] != want {
		t.Errorf("Config.Audit got %+v, want one %+v", f.audits, want)
	}
}
