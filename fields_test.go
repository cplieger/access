package access_test

import (
	"encoding/json"
	"reflect"
	"strconv"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/go/errcode"
)

// TestFieldsOnTheWire: an error body's "fields" item is {path, code,
// message, range?: {min?, max?, of}}; a nil bound and a nil range are left
// out, and a field failing errcode's Field.Valid is not written.
func TestFieldsOnTheWire(t *testing.T) {
	maxRunes := int64(128)
	fs := errcode.FieldErrors{
		{Path: "label", Code: errcode.FieldRange, Range: &errcode.Range{Max: &maxRunes, Of: errcode.RangeCharacters}},
		{Path: "a-b", Code: errcode.FieldUnknown},
		{Path: "ticket", Code: errcode.FieldRequired},
		{Path: "code", Code: errcode.Code(access.CodeCodeInvalid)},
	}
	b, err := json.Marshal(access.FieldViews(fs))
	if err != nil {
		t.Fatal(err)
	}
	var got []map[string]any
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	want := []map[string]any{
		{"path": "label", "code": "range", "message": access.FieldMessage(errcode.FieldRange), "range": map[string]any{"max": 128.0, "of": "characters"}},
		{"path": "ticket", "code": "required", "message": access.FieldMessage(errcode.FieldRequired)},
		{"path": "code", "code": "auth_code_invalid", "message": "That code is not right."},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("FieldViews = %s, want %v", b, want)
	}
	if access.FieldViews(nil) != nil || access.FieldViews(errcode.FieldErrors{{Path: "1", Code: errcode.FieldUnknown}}) != nil {
		t.Error("FieldViews of no valid field is not nil, so an ErrorWriter would write an empty fields list")
	}
}

// TestFieldViewsCap: an error body carries at most access.MaxFields fields,
// the first ones.
func TestFieldViewsCap(t *testing.T) {
	var fs errcode.FieldErrors
	for i := range access.MaxFields + 5 {
		fs = append(fs, errcode.Field{Path: "m" + strconv.Itoa(i), Code: errcode.FieldUnknown})
	}
	got := access.FieldViews(fs)
	if len(got) != access.MaxFields || got[access.MaxFields-1].Path != "m99" {
		t.Errorf("FieldViews kept %d fields, want the first %d", len(got), access.MaxFields)
	}
}

// TestFieldMessages: each of errcode's eight field codes has its own
// sentence, and a code outside both lists none.
func TestFieldMessages(t *testing.T) {
	seen := map[string]bool{}
	for _, c := range []errcode.Code{
		errcode.FieldMalformed, errcode.FieldRequired, errcode.FieldUnknown, errcode.FieldEnum,
		errcode.FieldUnion, errcode.FieldRange, errcode.FieldPattern, errcode.FieldDuplicate,
	} {
		m := access.FieldMessage(c)
		if m == "" || seen[m] {
			t.Errorf("FieldMessage(%s) = %q, want a sentence of its own", c, m)
		}
		seen[m] = true
	}
	if m := access.FieldMessage("app_own"); m != "" {
		t.Errorf("FieldMessage(app_own) = %q, want none", m)
	}
}
