package accesswire_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesshttp"
	"github.com/cplieger/access/accesswire"
	"github.com/cplieger/go/httpserver/v3"
	"github.com/cplieger/go/httpwire"
)

// TestAKeyInClearChangesNoSecret: the standard's rule 5.1. A key that the app takes over
// plain HTTP at home writes there, but on no row whose request can hold a secret, a public
// one included: httpwire finds that in the types of the row. Nor does it on a row that asks
// people for a recent sign-in. Over HTTPS it writes all of them. Where the app takes no key
// in clear the public row is as it was.
func TestAKeyInClearChangesNoSecret(t *testing.T) {
	t.Parallel()
	for _, takes := range []bool{true, false} {
		t.Run(fmt.Sprintf("taken_%t", takes), func(t *testing.T) {
			t.Parallel()
			testKeyInClear(t, takes)
		})
	}
}

func testKeyInClear(t *testing.T, takes bool) {
	f := newFixture(t, setup{plainKeys: takes})
	f.addKey(t, "key write", rightWrite)
	type mark struct {
		Seen bool `json:"seen"`
	}
	type provider struct {
		Token httpwire.Secret `json:"token"`
	}
	write := httpwire.Access{Class: httpwire.Scoped, Schemes: both, Scope: rightWrite}
	recent := write
	recent.RecentAuth = httpwire.RecentStepUp
	catalog, err := httpwire.NewCatalog(accesswire.Specs())
	if err != nil {
		t.Fatal(err)
	}
	table := &httpwire.Table{Catalog: catalog, Prefix: "/api", Schemes: f.guard.Schemes(), Endpoints: []httpwire.Endpoint{
		{Name: "mark.set", Method: http.MethodPost, Path: "/mark/set", Summary: "Mark", Description: "Marks what was seen.", Request: reflect.TypeFor[mark](), Access: write},
		{Name: "provider.set", Method: http.MethodPost, Path: "/provider/set", Summary: "Connect", Description: "Connects a provider.", Request: reflect.TypeFor[provider](), Access: write},
		{Name: "share.open", Method: http.MethodPost, Path: "/share/open", Summary: "Open", Description: "Opens a share by its password.", Request: reflect.TypeFor[provider](), Access: httpwire.Access{Class: httpwire.Public}},
		{Name: "name.set", Method: http.MethodPost, Path: "/name/set", Summary: "Rename", Description: "Renames the app.", Request: reflect.TypeFor[mark](), Access: recent},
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
		httpwire.Bind("share.open", func(context.Context, httpwire.Call[httpwire.None, httpwire.None, provider, httpwire.None]) (httpwire.None, error) {
			ran = append(ran, "share")
			return httpwire.None{}, nil
		}),
		httpwire.Bind("name.set", func(context.Context, httpwire.Call[httpwire.None, httpwire.None, mark, httpwire.None]) (httpwire.None, error) {
			ran = append(ran, "name")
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
	if !takes {
		if rec := ask("http://example.com/api/share/open", `{"token":"0123456789abcdef"}`); rec.Code != http.StatusNoContent {
			t.Errorf("POST in clear to the public row = %d %s, want it served", rec.Code, rec.Body)
		}
		if rec := ask("http://example.com/api/mark/set", `{"seen":true}`); rec.Code != http.StatusForbidden {
			t.Errorf("POST in clear with a key = %d %s, want it refused", rec.Code, rec.Body)
		}
		return
	}
	for _, tc := range []struct {
		url, body string
		status    int
		reason    string
	}{
		{"http://example.com/api/mark/set", `{"seen":true}`, http.StatusNoContent, ""},
		{"https://example.com/api/provider/set", `{"token":"0123456789abcdef"}`, http.StatusNoContent, ""},
		{"http://example.com/api/provider/set", `{"token":"0123456789abcdef"}`, http.StatusForbidden, accesshttp.ReasonSecretInClear},
		{"https://example.com/api/share/open", `{"token":"0123456789abcdef"}`, http.StatusNoContent, ""},
		{"http://example.com/api/share/open", `{"token":"0123456789abcdef"}`, http.StatusForbidden, accesshttp.ReasonSecretInClear},
		{"https://example.com/api/name/set", `{"seen":true}`, http.StatusNoContent, ""},
		{"http://example.com/api/name/set", `{"seen":true}`, http.StatusForbidden, ""},
	} {
		rec := ask(tc.url, tc.body)
		if rec.Code != tc.status {
			t.Errorf("POST %s = %d %s, want %d", tc.url, rec.Code, rec.Body, tc.status)
		}
		if tc.status != http.StatusForbidden {
			continue
		}
		var e struct{ Code, Reason, Message string }
		if err := json.Unmarshal(rec.Body.Bytes(), &e); err != nil || e.Code != string(access.CodeHTTPSRequired) || e.Reason != tc.reason || strings.Contains(e.Message, "change it") != (tc.reason != "") {
			t.Errorf("POST %s is refused with %s, want %s, the reason %q and what to do", tc.url, rec.Body, access.CodeHTTPSRequired, tc.reason)
		}
	}
	if want := []string{"mark", "provider", "share", "name"}; !slices.Equal(ran, want) {
		t.Errorf("%q ran, want %q: the mark in clear, and the others over HTTPS alone", ran, want)
	}
}
