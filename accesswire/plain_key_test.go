package accesswire_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesshttp"
	"github.com/cplieger/access/accesswire"
	"github.com/cplieger/go/httpserver/v3"
	"github.com/cplieger/go/httpwire"
)

// TestAKeyInClearChangesNoSecret: the standard's rule 5.1. A key that the app takes over
// plain HTTP at home writes there, but on no row whose request can hold a secret: httpwire
// finds that in the types of the row. Over HTTPS it writes both.
func TestAKeyInClearChangesNoSecret(t *testing.T) {
	t.Parallel()
	f := newFixture(t, setup{plainKeys: true})
	f.addKey(t, "key write", rightWrite)
	type mark struct {
		Seen bool `json:"seen"`
	}
	type provider struct {
		Token httpwire.Secret `json:"token"`
	}
	write := httpwire.Access{Class: httpwire.Scoped, Schemes: both, Scope: rightWrite}
	catalog, err := httpwire.NewCatalog(accesswire.Specs())
	if err != nil {
		t.Fatal(err)
	}
	table := &httpwire.Table{Catalog: catalog, Prefix: "/api", Schemes: f.guard.Schemes(), Endpoints: []httpwire.Endpoint{
		{Name: "mark.set", Method: http.MethodPost, Path: "/mark/set", Summary: "Mark", Description: "Marks what was seen.", Request: reflect.TypeFor[mark](), Access: write},
		{Name: "provider.set", Method: http.MethodPost, Path: "/provider/set", Summary: "Connect", Description: "Connects a provider.", Request: reflect.TypeFor[provider](), Access: write},
	}}
	table.Areas = areas(table.Endpoints)
	var ran []string
	keyRate, err := httpserver.NewKeyedRateLimiter(httpserver.KeyedRate{})
	if err != nil {
		t.Fatal(err)
	}
	api, err := httpwire.New(table, []httpwire.Binding{
		httpwire.Bind("mark.set", func(context.Context, httpwire.Call[httpwire.None, httpwire.None, mark, httpwire.None]) (httpwire.None, error) {
			ran = append(ran, "mark")
			return httpwire.None{}, nil
		}),
		httpwire.Bind("provider.set", func(context.Context, httpwire.Call[httpwire.None, httpwire.None, provider, httpwire.None]) (httpwire.None, error) {
			ran = append(ran, "provider")
			return httpwire.None{}, nil
		}),
	}, httpwire.WithGuard(f.guard), httpwire.WithSchema([]byte(`{"openapi":"3.1.0"}`)), httpwire.WithKeyRate(keyRate),
		httpwire.WithCursorOwner(func(p httpwire.Principal) string { return p.Credential() }))
	if err != nil {
		t.Fatal(err)
	}
	ask := func(url, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequestWithContext(gated(t, api), http.MethodPost, url, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		bearer("key write").apply(f, r)
		rec := httptest.NewRecorder()
		api.ServeHTTP(rec, r)
		return rec
	}
	for _, tc := range []struct {
		url, body string
		status    int
	}{
		{"http://example.com/api/mark/set", `{"seen":true}`, http.StatusNoContent},
		{"https://example.com/api/provider/set", `{"token":"0123456789abcdef"}`, http.StatusNoContent},
		{"http://example.com/api/provider/set", `{"token":"0123456789abcdef"}`, http.StatusForbidden},
	} {
		rec := ask(tc.url, tc.body)
		if rec.Code != tc.status {
			t.Errorf("POST %s = %d %s, want %d", tc.url, rec.Code, rec.Body, tc.status)
		}
		if tc.status != http.StatusForbidden {
			continue
		}
		var e struct{ Code, Reason, Message string }
		if err := json.Unmarshal(rec.Body.Bytes(), &e); err != nil || e.Code != string(access.CodeHTTPSRequired) || e.Reason != accesshttp.ReasonSecretInClear || !strings.Contains(e.Message, "change it") {
			t.Errorf("the refusal is %s, want %s with %s and what to do", rec.Body, access.CodeHTTPSRequired, accesshttp.ReasonSecretInClear)
		}
	}
	if len(ran) != 2 {
		t.Errorf("%q ran, want the mark in clear and the provider over HTTPS", ran)
	}
}
