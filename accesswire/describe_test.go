package accesswire_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/cplieger/access/accesswire"
	"github.com/cplieger/go/httpwire"
	"github.com/cplieger/go/wiregen/v3"
)

// TestRoutesAreDescribed: the generator writes an app's document and client
// from a table that has every one of access's routes.
func TestRoutesAreDescribed(t *testing.T) {
	t.Parallel()
	f := newFixture(t, setup{edit: keyRights})
	catalog, err := httpwire.NewCatalog(accesswire.Specs(), accesswire.RouteSpecs())
	if err != nil {
		t.Fatal(err)
	}
	a, err := f.guard.Routes(accesswire.RoutesConfig{Catalog: catalog, KeyRate: &budget{spent: map[string]int{}}, Prefix: "/api"})
	if err != nil {
		t.Fatal(err)
	}
	use := httpwire.AdapterUse{Adapter: a, Admits: true}
	for i := range a.Endpoints {
		use.Mount = append(use.Mount, a.Endpoints[i].Name)
	}
	table, err := httpwire.Derive(&httpwire.Table{Catalog: catalog, Prefix: "/api", Schemes: f.guard.Schemes(), Adapters: []httpwire.AdapterUse{use}}, f.guard.Codes)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	r := wiregen.Registry{Table: table, Enums: []wiregen.EnumRef{wiregen.StringEnum[accesswire.LogOrder]()}, OpenAPI: wiregen.OpenAPIInfo{Title: "An app"}}
	err = r.Generate(t.Context(), wiregen.WithTSDir(filepath.Join(dir, "wire")), wiregen.WithOpenAPIFiles(filepath.Join(dir, "openapi.json")),
		wiregen.WithReferenceFiles(filepath.Join(dir, "reference.html"), filepath.Join(dir, "reference.md")))
	if err != nil {
		t.Fatal(err)
	}
}

// TestSignalsAreDescribed holds PasskeySignals to what the passkey engine
// writes, member for member.
func TestSignalsAreDescribed(t *testing.T) {
	t.Parallel()
	written, err := os.ReadFile("../web/testdata/wire/Signals.json")
	if errors.Is(err, fs.ErrNotExist) {
		t.Skip("the module cache holds no web/")
	}
	if err != nil {
		t.Fatal(err)
	}
	var signals accesswire.PasskeySignals
	d := json.NewDecoder(bytes.NewReader(written))
	d.DisallowUnknownFields()
	if err := d.Decode(&signals); err != nil {
		t.Fatal(err)
	}
	again, err := json.Marshal(signals)
	if err != nil {
		t.Fatal(err)
	}
	var want, got any
	if err := errors.Join(json.Unmarshal(written, &want), json.Unmarshal(again, &got)); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("PasskeySignals writes %s, the engine %s", again, written)
	}
}
