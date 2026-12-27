package access

import (
	"bytes"
	"encoding"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"log/slog"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/cplieger/access/internal/capture"
	"github.com/cplieger/go/masked"
	"github.com/cplieger/go/masked/maskedtest"
)

// redacted is what go/masked's README says every printing route of a
// non-zero masked.Secret writes.
const redacted = "[redacted]"

// runtimeVerb builds a format string at run time, so go vet's printf check
// cannot see the verb the call uses.
func runtimeVerb(verb rune) string { return "%" + string(verb) }

// maskedVerbs are the verbs every masked value and its holders are printed
// with; %p is added separately, through runtimeVerb.
var maskedVerbs = []string{"%v", "%+v", "%#v", "%s", "%q", "%x"}

// maskedRenderings returns v printed through every route a masked value
// must survive, keyed by route. The %p route is fmt's bad-verb path for a
// non-pointer, which prints the fields by reflection without calling Format.
func maskedRenderings(t *testing.T, v any) map[string]string {
	t.Helper()
	out := make(map[string]string)
	for _, verb := range maskedVerbs {
		out[verb] = fmt.Sprintf(verb, v)
	}
	out["%p"] = fmt.Sprintf(runtimeVerb('p'), v)
	var text, js bytes.Buffer
	slog.New(slog.NewTextHandler(&text, nil)).Info("msg", "v", v)
	slog.New(slog.NewJSONHandler(&js, nil)).Info("msg", "v", v)
	out["slog.TextHandler"] = text.String()
	out["slog.JSONHandler"] = js.String()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("json.Marshal(%T) error = %v", v, err)
	}
	out["json.Marshal"] = string(b)
	return out
}

// checkMasked requires that no rendering of v contains a leak form of text
// and that every route fmt or a codec hands to the masked type's own methods
// renders "[redacted]".
func checkMasked(t *testing.T, v any, text string) {
	t.Helper()
	for route, got := range maskedRenderings(t, v) {
		if maskedtest.Leak(got, text) {
			t.Errorf("%s printed the text: %s", route, got)
		}
		if route != "%p" && !strings.Contains(got, redacted) {
			t.Errorf("%s = %s, want it to contain %q", route, got, redacted)
		}
	}
}

// checkTypes requires that every field of roots' type graphs that can carry
// text is a masked.Secret or one of the reviewed non-secret fields and types.
func checkTypes(t *testing.T, fields []string, types []reflect.Type, roots ...reflect.Type) {
	t.Helper()
	allow := capture.Allow(t, roots, nil, fields)
	allow.Types = types
	for _, line := range maskedtest.Unmasked(allow, roots...) {
		t.Error(line)
	}
}

func TestHash(t *testing.T) {
	t.Parallel()
	const text = "$argon2id$v=19$m=19456,t=2,p=1$c2FsdA$a2V5"
	t.Run("zero", func(t *testing.T) {
		t.Parallel()
		for name, z := range map[string]Hash{"literal": {}, "empty": NewHash("")} {
			if !z.IsZero() {
				t.Errorf("%s: IsZero() = false, want true", name)
			}
			if got := z.Reveal(); got != "" {
				t.Errorf("%s: Reveal() = %q, want empty", name, got)
			}
		}
	})
	t.Run("reveal", func(t *testing.T) {
		t.Parallel()
		h := NewHash(text)
		if h.IsZero() {
			t.Error("IsZero() = true for a non-empty text, want false")
		}
		if got := h.Reveal(); got != text {
			t.Errorf("Reveal() = %q, want %q", got, text)
		}
	})
	t.Run("equal", func(t *testing.T) {
		t.Parallel()
		first := "X" + text[1:]
		last := text[:len(text)-1] + "X"
		longerSalt := strings.Replace(text, "$c2FsdA$", "$c2FsdAB$", 1)
		cases := []struct {
			a, b Hash
			name string
			want bool
		}{
			{name: "same_text", a: NewHash(text), b: NewHash(text), want: true},
			{name: "first_byte_differs", a: NewHash(text), b: NewHash(first), want: false},
			{name: "last_byte_differs", a: NewHash(text), b: NewHash(last), want: false},
			{name: "unequal_length", a: NewHash("a"), b: NewHash("aa"), want: false},
			{name: "phc_extra_salt_byte", a: NewHash(text), b: NewHash(longerSalt), want: false},
			{name: "two_zero", a: Hash{}, b: NewHash(""), want: true},
			{name: "zero_and_non_zero", a: Hash{}, b: NewHash(text), want: false},
			{name: "non_zero_and_zero", a: NewHash(text), b: Hash{}, want: false},
		}
		for _, tc := range cases {
			if got := tc.a.Equal(tc.b); got != tc.want {
				t.Errorf("%s: Equal() = %t, want %t", tc.name, got, tc.want)
			}
		}
	})
	t.Run("deep_equal", func(t *testing.T) {
		t.Parallel()
		if !reflect.DeepEqual(NewHash(text), NewHash(text)) {
			t.Error("reflect.DeepEqual of two NewHash of one text = false, want true")
		}
		if reflect.DeepEqual(NewHash(text), NewHash(text+"X")) {
			t.Error("reflect.DeepEqual of two NewHash of different texts = true, want false")
		}
	})
	t.Run("types", func(t *testing.T) {
		t.Parallel()
		ht, st := reflect.TypeFor[Hash](), reflect.TypeFor[masked.Secret]()
		if ht.Comparable() {
			t.Error("Hash is comparable, want == not to compile")
		}
		if ht.ConvertibleTo(st) || st.ConvertibleTo(ht) {
			t.Error("Hash and masked.Secret convert to each other")
		}
		want := []reflect.Type{reflect.TypeFor[[0]func()](), st}
		if got := fieldTypes(ht); !slices.Equal(got, want) {
			t.Errorf("Hash field types = %v, want %v", got, want)
		}
	})
}

// fieldTypes returns the types of typ's fields in order.
func fieldTypes(typ reflect.Type) []reflect.Type {
	out := make([]reflect.Type, typ.NumField())
	for i := range out {
		out[i] = typ.Field(i).Type
	}
	return out
}

// hashHolder is a plain struct with no printing methods of its own.
type hashHolder struct {
	Label  string
	Value  Hash
	hidden Hash
}

func TestHashPrinting(t *testing.T) {
	t.Parallel()
	const known = "kn0wn-st0red-h4sh-0451"
	h := NewHash(known)
	holder := hashHolder{Label: "lbl", Value: h, hidden: h}
	values := map[string]any{
		"value":             h,
		"pointer":           &h,
		"holder":            holder,
		"pointer_to_holder": &holder,
	}
	for name, v := range values {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			checkMasked(t, v, known)
		})
	}
	t.Run("type_graph", func(t *testing.T) {
		t.Parallel()
		checkTypes(t, []string{"access.hashHolder.Label"}, nil, reflect.TypeFor[*hashHolder]())
	})
	t.Run("zero", func(t *testing.T) {
		t.Parallel()
		var zero Hash
		for _, verb := range maskedVerbs {
			if got := fmt.Sprintf(verb, zero); got != "" {
				t.Errorf("Sprintf(%s, zero) = %q, want empty", verb, got)
			}
			if got := fmt.Sprintf(verb, &zero); got != "" {
				t.Errorf("Sprintf(%s, &zero) = %q, want empty", verb, got)
			}
		}
		if got := zero.LogValue().String(); got != "" {
			t.Errorf("zero.LogValue() = %q, want empty", got)
		}
		b, err := json.Marshal(zero)
		if err != nil {
			t.Fatalf("json.Marshal(zero) error = %v", err)
		}
		if got := string(b); got != `""` {
			t.Errorf("json.Marshal(zero) = %s, want \"\"", got)
		}
	})
}

func TestHashKey(t *testing.T) {
	t.Parallel()
	// At most 32 bytes, so a Key that copied the text's leading bytes would
	// hold the whole text, which the leak subtest looks for.
	const text = "kn0wn-st0red-h4sh-0451"
	other := "X" + text[1:]
	shared := strings.Repeat("s", 32)
	t.Run("same_text", func(t *testing.T) {
		t.Parallel()
		a, b := NewHash(text), NewHash(text)
		if a.Key() != b.Key() {
			t.Error("two NewHash of one text give different keys")
		}
	})
	t.Run("different_text", func(t *testing.T) {
		t.Parallel()
		if NewHash(text).Key() == NewHash(other).Key() {
			t.Error("two NewHash of different texts give one key")
		}
	})
	t.Run("zero", func(t *testing.T) {
		t.Parallel()
		for name, z := range map[string]Hash{"literal": {}, "empty": NewHash("")} {
			if z.Key() != (HashKey{}) {
				t.Errorf("%s: Key() = %x, want the zero HashKey", name, z.Key())
			}
		}
		if NewHash(text).Key() == (HashKey{}) {
			t.Error("a non-zero Hash gives the zero HashKey")
		}
	})
	t.Run("agrees_with_equal", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			a, b Hash
			name string
			want bool
		}{
			{name: "same_text", a: NewHash(text), b: NewHash(text), want: true},
			{name: "first_byte_differs", a: NewHash(text), b: NewHash(other), want: false},
			{name: "unequal_length", a: NewHash("a"), b: NewHash("aa"), want: false},
			{name: "shared_32_byte_prefix", a: NewHash(shared + strings.Repeat("a", 32)), b: NewHash(shared + strings.Repeat("b", 32)), want: false},
			{name: "two_zero", a: Hash{}, b: NewHash(""), want: true},
			{name: "zero_and_non_zero", a: Hash{}, b: NewHash(text), want: false},
		}
		for _, tc := range cases {
			if got := tc.a.Equal(tc.b); got != tc.want {
				t.Errorf("%s: Equal() = %t, want %t", tc.name, got, tc.want)
			}
			if got := tc.a.Key() == tc.b.Key(); got != tc.want {
				t.Errorf("%s: Key() == Key() is %t, want %t", tc.name, got, tc.want)
			}
		}
	})
	t.Run("is_masked_tag", func(t *testing.T) {
		t.Parallel()
		// The tag is keyed per process; an unkeyed digest of the text would
		// fingerprint the hash across processes.
		if got, want := NewHash(text).Key(), HashKey(masked.NewSecret(text).Key()); got != want {
			t.Errorf("Key() = %x, want the masked.Secret's tag %x", got, want)
		}
	})
	t.Run("map_key", func(t *testing.T) {
		t.Parallel()
		m := map[HashKey]int{NewHash(text).Key(): 7}
		if got, ok := m[NewHash(text).Key()]; !ok || got != 7 {
			t.Errorf("map lookup by a fresh NewHash = (%d, %t), want (7, true)", got, ok)
		}
		if _, ok := m[NewHash(other).Key()]; ok {
			t.Error("map lookup by another text's key found a value")
		}
	})
	t.Run("leak", func(t *testing.T) {
		t.Parallel()
		k := NewHash(text).Key()
		for _, verb := range []string{"%x", "%s"} {
			if got := fmt.Sprintf(verb, k); maskedtest.Leak(got, text) {
				t.Errorf("Sprintf(%s, Key()) printed the text: %s", verb, got)
			}
		}
	})
}

func TestHashHasNoDecoder(t *testing.T) {
	t.Parallel()
	const known = "kn0wn-st0red-h4sh-0451"
	for _, typ := range []reflect.Type{reflect.TypeFor[Hash](), reflect.TypeFor[*Hash]()} {
		for _, codec := range []reflect.Type{
			reflect.TypeFor[json.Unmarshaler](),
			reflect.TypeFor[encoding.TextUnmarshaler](),
		} {
			if typ.Implements(codec) {
				t.Errorf("%s implements %s", typ, codec)
			}
		}
	}
	var h Hash
	err := unmarshalInto(&h, `"`+known+`"`)
	switch {
	case err == nil:
		t.Error("json.Unmarshal(string) into a Hash error = nil, want an error")
	case strings.Contains(err.Error(), known):
		t.Errorf("json.Unmarshal(string) into a Hash error %q holds the input", err)
	}
	for _, in := range []string{`"` + known + `"`, "null", `{"s":"` + known + `"}`} {
		var z Hash
		_ = unmarshalInto(&z, in)
		if !z.IsZero() {
			t.Errorf("json.Unmarshal(%s) set the Hash, want it left zero", in)
		}
	}
}

// unmarshalInto decodes in into v. The generic indirection keeps staticcheck
// from reading the concrete struct's lack of a decoder as a dead call: that
// absence is exactly what the caller asserts.
func unmarshalInto[T any](v *T, in string) error { return json.Unmarshal([]byte(in), v) }

// TestTokenPrinting: the token generators hand out a masked.Secret and an
// access.Hash that no printing route shows (go/masked README, "Why use it").
func TestTokenPrinting(t *testing.T) {
	t.Parallel()
	session, sessionHash := GenerateSessionToken()
	opaque, opaqueHash := GenerateOpaqueToken()
	for name, tok := range map[string]masked.Secret{"session_token": session, "opaque_token": opaque} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			text := tok.Reveal()
			checkMasked(t, tok, text)
			checkMasked(t, &tok, text)
		})
	}
	for name, h := range map[string]Hash{"session_hash": sessionHash, "opaque_hash": opaqueHash} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			text := h.Reveal()
			checkMasked(t, h, text)
			checkMasked(t, &h, text)
		})
	}
}

// go/masked v1.1.0-dev.3's README: a set Secret's String, MarshalText and
// AppendText write its redacted rendering, so a text encoder such as
// encoding/xml tells a set value from the zero one and writes neither's
// text. A Hash encodes exactly as the masked.Secret it holds.
func TestHashTextEncoders(t *testing.T) {
	t.Parallel()
	const known = "kn0wn-st0red-h4sh-0451"
	type hashDoc struct {
		XMLName xml.Name `xml:"d"`
		H       Hash     `xml:"h"`
	}
	type secretDoc struct {
		XMLName xml.Name      `xml:"d"`
		H       masked.Secret `xml:"h"`
	}
	for name, tc := range map[string]struct{ hash, secret any }{
		"set":  {hashDoc{H: NewHash(known)}, secretDoc{H: masked.NewSecret(known)}},
		"zero": {hashDoc{}, secretDoc{}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := xml.Marshal(tc.hash)
			if err != nil {
				t.Fatalf("xml.Marshal(Hash): %v", err)
			}
			want, err := xml.Marshal(tc.secret)
			if err != nil {
				t.Fatalf("xml.Marshal(masked.Secret): %v", err)
			}
			if !bytes.Equal(got, want) {
				t.Errorf("a Hash encodes as %s, its masked.Secret as %s", got, want)
			}
			if bytes.Contains(got, []byte(known)) {
				t.Errorf("xml.Marshal wrote the hash text: %s", got)
			}
		})
	}
	h := NewHash(known)
	if s, ok := any(h).(fmt.Stringer); !ok || s.String() != masked.NewSecret(known).String() {
		t.Error("Hash's String is not its masked.Secret's")
	}
	if a, ok := any(h).(encoding.TextAppender); !ok {
		t.Error("Hash is no encoding.TextAppender")
	} else if b, err := a.AppendText([]byte("x")); err != nil || string(b) != "x"+redacted {
		t.Errorf("AppendText = %q, %v; want x%s", b, err, redacted)
	}
}
